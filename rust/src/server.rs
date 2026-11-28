use crate::config::Config;
use crate::dns::*;
use crate::rules::parse_subscription_text;
use crate::util::{b64_decode, b64_encode, datetime_now, hms_now, now_secs};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

pub type UpstreamFn = Arc<dyn Fn(&[u8], &str, f64) -> Result<Vec<u8>, String> + Send + Sync>;

pub fn udp_forward(packet: &[u8], server: &str, timeout: f64) -> Result<Vec<u8>, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs_f64(timeout))).map_err(|e| e.to_string())?;
    sock.connect(server).map_err(|e| e.to_string())?;
    sock.send(packet).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65535];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(buf)
}

/// Shared DoH agents, one per SOCKS5 setting. Each Agent owns a connection
/// pool, so TLS connections are reused across queries instead of paying a
/// fresh handshake per query. ureq speaks HTTP/1.1 with keep-alive (it has
/// no HTTP/2 support); pooled connections stay open until the server closes
/// them or the pool evicts them, i.e. well beyond a 60s idle window.
fn doh_agent(socks5: &str) -> Result<ureq::Agent, String> {
    static AGENTS: OnceLock<Mutex<HashMap<String, ureq::Agent>>> = OnceLock::new();
    let agents = AGENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = agents.lock().unwrap();
    if let Some(agent) = map.get(socks5) {
        return Ok(agent.clone());
    }
    let mut builder = ureq::AgentBuilder::new()
        .max_idle_connections(100)
        .max_idle_connections_per_host(8);
    if !socks5.is_empty() {
        let proxy = ureq::Proxy::new(format!("socks5://{socks5}")).map_err(|e| e.to_string())?;
        builder = builder.proxy(proxy);
    }
    let agent = builder.build();
    map.insert(socks5.to_string(), agent.clone());
    Ok(agent)
}

pub fn doh_query(packet: &[u8], url: &str, socks5: &str, timeout: f64) -> Result<Vec<u8>, String> {
    let agent = doh_agent(socks5)?;
    let resp = agent
        .post(url)
        .timeout(Duration::from_secs_f64(timeout))
        .set("Content-Type", "application/dns-message")
        .set("Accept", "application/dns-message")
        .send_bytes(packet)
        .map_err(|e| e.to_string())?;
    // Read the body fully so the connection returns to the pool for reuse.
    let mut body = Vec::new();
    resp.into_reader().read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

/// Stable partition: Google DoH endpoints first, others keep their order.
pub fn order_google_first(urls: &[String]) -> Vec<String> {
    let is_google = |u: &str| {
        let host = u.split("://").nth(1).unwrap_or(u).split('/').next().unwrap_or("");
        let host = host.split('@').last().unwrap_or(host).split(':').next().unwrap_or("");
        host.eq_ignore_ascii_case("dns.google")
    };
    let mut out: Vec<String> = urls.iter().filter(|u| is_google(u)).cloned().collect();
    out.extend(urls.iter().filter(|u| !is_google(u)).cloned());
    out
}

pub fn fetch_text(url: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build();
    let resp = agent.get(url).set("User-Agent", "localdns-clone/2").call().map_err(|e| e.to_string())?;
    resp.into_string().map_err(|e| e.to_string())
}

#[derive(Clone)]
pub struct LogEntry {
    pub time: String,
    pub client: String,
    pub name: String,
    pub qtype: String,
    pub list: String,
    pub decision: String,
}

type CacheKey = (String, String, u16, bool);

pub struct Server {
    pub cfg: RwLock<Config>,
    cache: Mutex<HashMap<CacheKey, (f64, Vec<u8>)>>,
    pub started_at: f64,
    pub query_count: AtomicU64,
    pub cache_hits: AtomicU64,
    pub query_log: Mutex<VecDeque<LogEntry>>,
    pub sessions: Mutex<HashSet<String>>,
    health: Mutex<HashMap<(String, String), (u32, f64)>>,
    refreshing: Mutex<HashSet<CacheKey>>,
    /// Injectable upstream functions (tests substitute stubs).
    pub udp_fn: RwLock<UpstreamFn>,
    pub doh_fn: RwLock<Arc<dyn Fn(&[u8], &str, &str, f64) -> Result<Vec<u8>, String> + Send + Sync>>,
}

impl Server {
    pub fn new(cfg: Config) -> Arc<Server> {
        let srv = Arc::new(Server {
            cfg: RwLock::new(cfg),
            cache: Mutex::new(HashMap::new()),
            started_at: now_secs(),
            query_count: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            query_log: Mutex::new(VecDeque::with_capacity(500)),
            sessions: Mutex::new(HashSet::new()),
            health: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(HashSet::new()),
            udp_fn: RwLock::new(Arc::new(udp_forward)),
            doh_fn: RwLock::new(Arc::new(doh_query)),
        });
        srv.load_cache();
        srv
    }

    // ----- cache persistence -----
    fn load_cache(&self) {
        let (path, stale_ttl) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.cache_file.clone(), cfg.stale_ttl as f64)
        };
        if path.is_empty() || !std::path::Path::new(&path).exists() {
            return;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { return };
        let Ok(entries) = serde_json::from_str::<Vec<Value>>(&text) else { return };
        let now = now_secs();
        let mut cache = self.cache.lock().unwrap();
        for e in entries {
            let expiry = e["expiry"].as_f64().unwrap_or(0.0);
            // Keep recently-expired entries so optimistic/serve-stale can use them.
            if expiry + stale_ttl > now {
                if let Some(resp) = e["resp"].as_str().and_then(b64_decode) {
                    let key = (
                        e["route"].as_str().unwrap_or("").to_string(),
                        e["name"].as_str().unwrap_or("").to_string(),
                        e["qtype"].as_u64().unwrap_or(0) as u16,
                        e["listed"].as_bool().unwrap_or(false),
                    );
                    cache.insert(key, (expiry, resp));
                }
            }
        }
    }

    pub fn save_cache(&self) {
        let (path, stale_ttl) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.cache_file.clone(), cfg.stale_ttl as f64)
        };
        if path.is_empty() {
            return;
        }
        let now = now_secs();
        let entries: Vec<Value> = self
            .cache
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, v)| v.0 + stale_ttl > now)
            .map(|(k, v)| json!({"route": k.0, "name": k.1, "qtype": k.2, "listed": k.3, "expiry": v.0, "resp": b64_encode(&v.1)}))
            .collect();
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, serde_json::to_string(&entries).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    pub fn reload(&self) {
        let path = self.cfg.read().unwrap().path.clone();
        if let Ok(new_cfg) = Config::load(&path) {
            *self.cfg.write().unwrap() = new_cfg;
            self.cache.lock().unwrap().clear();
            self.load_cache();
        }
    }

    // ----- upstream selection with health tracking -----
    fn record_health(&self, kind: &str, candidate: &str, ok: bool) {
        let mut health = self.health.lock().unwrap();
        if ok {
            health.insert((kind.to_string(), candidate.to_string()), (0, 0.0));
        } else {
            let h = health.entry((kind.to_string(), candidate.to_string())).or_insert((0, 0.0));
            h.0 += 1;
            if h.0 >= 3 {
                h.1 = now_secs() + 60.0;
            }
        }
    }

    fn try_group(
        self: &Arc<Self>,
        kind: &str,
        group: &[String],
        parallel: bool,
        f: &Arc<dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync>,
    ) -> Result<Vec<u8>, String> {
        if group.is_empty() {
            return Err("empty upstream group".to_string());
        }
        if !parallel || group.len() == 1 {
            let mut last_err = String::new();
            for c in group {
                match f(c) {
                    Ok(resp) => {
                        self.record_health(kind, c, true);
                        return Ok(resp);
                    }
                    Err(e) => {
                        last_err = e;
                        self.record_health(kind, c, false);
                    }
                }
            }
            return Err(last_err);
        }
        // Parallel: race all candidates, first success wins. Workers update
        // health themselves so late failures still count after we return.
        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, String>>();
        for c in group {
            let tx = tx.clone();
            let f = f.clone();
            let srv = self.clone();
            let kind = kind.to_string();
            let c = c.clone();
            std::thread::spawn(move || {
                let result = f(&c);
                srv.record_health(&kind, &c, result.is_ok());
                let _ = tx.send(result);
            });
        }
        drop(tx);
        let mut last_err = String::new();
        for result in rx {
            match result {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn try_upstreams(
        self: &Arc<Self>,
        kind: &str,
        candidates: &[String],
        f: Arc<dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync>,
    ) -> Result<Vec<u8>, String> {
        if candidates.is_empty() {
            return Err(format!("no {kind} upstreams configured"));
        }
        let parallel = self.cfg.read().unwrap().upstream_mode == "parallel";
        let now = now_secs();
        let (mut healthy, mut cooling) = (Vec::new(), Vec::new());
        {
            let health = self.health.lock().unwrap();
            for c in candidates {
                match health.get(&(kind.to_string(), c.clone())) {
                    Some((_, until)) if *until > now => cooling.push(c.clone()),
                    _ => healthy.push(c.clone()),
                }
            }
        }
        // Healthy group first; cooling ones are the half-open fallback.
        match self.try_group(kind, &healthy, parallel, &f) {
            Ok(resp) => Ok(resp),
            Err(e1) => {
                if cooling.is_empty() {
                    Err(format!("all {kind} upstreams failed: {e1}"))
                } else {
                    self.try_group(kind, &cooling, parallel, &f)
                        .map_err(|e2| format!("all {kind} upstreams failed: {e2}"))
                }
            }
        }
    }

    pub fn query_proxy(self: &Arc<Self>, packet: &[u8]) -> Result<Vec<u8>, String> {
        let (ups, timeout, f) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.proxy_upstreams.clone(), cfg.timeout, self.udp_fn.read().unwrap().clone())
        };
        let packet = Arc::new(packet.to_vec());
        self.try_upstreams("proxy", &ups, Arc::new(move |up: &str| f(&packet, up, timeout)))
    }

    pub fn query_direct(self: &Arc<Self>, packet: &[u8]) -> Result<Vec<u8>, String> {
        let (ups, timeout, f) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.direct_upstreams.clone(), cfg.timeout, self.udp_fn.read().unwrap().clone())
        };
        let packet = Arc::new(packet.to_vec());
        self.try_upstreams("direct", &ups, Arc::new(move |up: &str| f(&packet, up, timeout)))
    }

    pub fn query_doh(self: &Arc<Self>, packet: &[u8]) -> Result<Vec<u8>, String> {
        self.query_doh_prefer(packet, false)
    }

    /// DoH with optional Google-first ordering (realip names) and ECS.
    pub fn query_doh_prefer(self: &Arc<Self>, packet: &[u8], prefer_google: bool) -> Result<Vec<u8>, String> {
        let (mut urls, socks5, timeout, ecs, f) = {
            let cfg = self.cfg.read().unwrap();
            (
                cfg.doh_urls.clone(),
                cfg.socks5.clone(),
                cfg.timeout,
                cfg.ecs_subnet.clone(),
                self.doh_fn.read().unwrap().clone(),
            )
        };
        if prefer_google {
            urls = order_google_first(&urls);
        }
        let packet = Arc::new(append_ecs(packet, &ecs));
        self.try_upstreams("doh", &urls, Arc::new(move |url: &str| f(&packet, url, &socks5, timeout)))
    }

    fn log(&self, client: &str, qname: &str, qtype: u16, matched: &str, decision: &str) {
        self.query_count.fetch_add(1, Ordering::Relaxed);
        let mut log = self.query_log.lock().unwrap();
        log.push_front(LogEntry {
            time: hms_now(),
            client: client.to_string(),
            name: qname.to_string(),
            qtype: qtype_name(qtype),
            list: matched.to_string(),
            decision: decision.to_string(),
        });
        log.truncate(500);
    }

    fn store_cache(&self, key: CacheKey, resp: &[u8]) {
        let ttl = min_ttl(resp);
        let neg = if ttl.is_none() { negative_ttl(resp) } else { None };
        if ttl.is_none() && neg.is_none() {
            return;
        }
        let (min_ttl_cfg, cache_max_ttl) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.min_ttl, cfg.cache_max_ttl)
        };
        let store_ttl = ttl
            .map(|t| effective_cache_ttl(t, min_ttl_cfg, cache_max_ttl))
            .unwrap_or_else(|| effective_negative_ttl(neg.unwrap(), min_ttl_cfg));
        self.cache.lock().unwrap().insert(key, (now_secs() + store_ttl as f64, resp.to_vec()));
        self.save_cache();
    }

    /// Fetch from the route's upstream group, applying IP-range filtering.
    /// Returns (response, final_route, final_matched_label).
    fn fetch_upstream(
        self: &Arc<Self>,
        packet: &[u8],
        route: &str,
        matched: &str,
        qtype: u16,
        listed: bool,
    ) -> Result<(Vec<u8>, String, String), String> {
        let (direct_nets, foreign_nets, prefer_google) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.direct_nets.clone(), cfg.foreign_nets.clone(), cfg.realip_prefer_google)
        };
        let mut route = route.to_string();
        let mut matched = matched.to_string();
        let mut resp = match route.as_str() {
            "realip" => self.query_doh_prefer(packet, prefer_google)?,
            "proxy" => self.query_proxy(packet)?,
            _ => self.query_direct(packet)?,
        };
        // IP-range filtering on A/AAAA answers.
        if (qtype == QTYPE_A || qtype == QTYPE_AAAA) && (!direct_nets.is_empty() || !foreign_nets.is_empty()) {
            let ips = parse_response(&resp).ips;
            let in_direct = ips.iter().any(|ip| direct_nets.iter().any(|n| n.contains(ip)));
            if (route == "proxy" || route == "realip") && in_direct {
                // Answer IP is in 直连IP段: force direct regardless of lists.
                if let Ok(direct_resp) = self.query_direct(packet) {
                    resp = direct_resp;
                    route = "direct".to_string();
                    matched = "直连IP段".to_string();
                }
            } else if route == "direct"
                && !ips.is_empty()
                && !in_direct
                && !foreign_nets.is_empty()
                && ips.iter().all(|ip| foreign_nets.iter().any(|n| n.contains(ip)))
            {
                // Direct answer contains only 国外IP段 IPs: treat as polluted.
                if listed {
                    if let Ok(doh_resp) = self.query_doh(packet) {
                        resp = doh_resp;
                        matched = "国外IP段(污染重试)".to_string();
                    } // keep original direct answer on DoH failure
                }
            }
        }
        Ok((resp, route, matched))
    }

    fn spawn_refresh(
        self: &Arc<Self>,
        key: CacheKey,
        packet: Vec<u8>,
        route: String,
        matched: String,
        qtype: u16,
        listed: bool,
    ) {
        {
            let mut refreshing = self.refreshing.lock().unwrap();
            if !refreshing.insert(key.clone()) {
                return; // a refresh for this key is already running
            }
        }
        let srv = self.clone();
        std::thread::spawn(move || {
            if let Ok((resp, _, _)) = srv.fetch_upstream(&packet, &route, &matched, qtype, listed) {
                srv.store_cache(key.clone(), &resp);
            }
            srv.refreshing.lock().unwrap().remove(&key);
        });
    }

    pub fn resolve(self: &Arc<Self>, packet: &[u8], client_ip: &str) -> Option<Vec<u8>> {
        let (qname, qtype, _qclass, qend) = parse_question(packet)?;
        let cfg = self.cfg.read().unwrap();
        let f = cfg.features;
        // Redirects
        if let Some(ip) = cfg.redirect_map.get(&qname).cloned() {
            if qtype == QTYPE_A || qtype == QTYPE_AAAA {
                let is6 = ip.contains(':');
                if (qtype == QTYPE_AAAA) == is6 {
                    self.log(client_ip, &qname, qtype, "重定向", "redirect");
                    return build_answer_ip(packet, qend, qtype, &ip, 60);
                }
                self.log(client_ip, &qname, qtype, "重定向", "empty");
                return Some(build_empty_response(packet, qend, 0));
            }
        }
        // PCDN semantics
        if f.request_block {
            if qtype == QTYPE_A && cfg.pcdn_ipv4_hit(&qname) {
                self.log(client_ip, &qname, qtype, "PCDN IPv4规则", "empty-A");
                return Some(build_empty_response(packet, qend, 0));
            }
            if qtype == QTYPE_AAAA && cfg.pcdn_ipv6_hit(&qname) {
                self.log(client_ip, &qname, qtype, "PCDN IPv6规则", "empty-AAAA");
                return Some(build_empty_response(packet, qend, 0));
            }
        }
        if qtype == QTYPE_AAAA && f.block_aaaa {
            self.log(client_ip, &qname, qtype, "IPv6屏蔽", "empty-AAAA");
            return Some(build_empty_response(packet, qend, 0));
        }
        let (route0, matched0) = cfg.decide(client_ip, &qname);
        let (mut route, mut matched) = (route0.to_string(), matched0.to_string());
        if route == "block" {
            self.log(client_ip, &qname, qtype, &matched, "blocked");
            return Some(build_empty_response(packet, qend, 0));
        }
        if f.type_block && (qtype == QTYPE_SVCB || qtype == QTYPE_HTTPS) && route == "proxy" {
            self.log(client_ip, &qname, qtype, "类型屏蔽", "empty-HTTPS");
            return Some(build_empty_response(packet, qend, 0));
        }
        let no_cache = matched == "DDNS名单";
        let listed = cfg.client_ips.contains(client_ip);
        let key: CacheKey = (route.clone(), qname.clone(), qtype, listed);
        let optimistic = cfg.optimistic_cache;
        let stale_ttl = cfg.stale_ttl as f64;
        let mut stale: Option<Vec<u8>> = None;
        if f.cache && !no_cache {
            let hit = self.cache.lock().unwrap().get(&key).cloned();
            if let Some((expiry, resp)) = hit {
                let now = now_secs();
                if expiry > now {
                    let mut resp = resp;
                    resp[0..2].copy_from_slice(&packet[0..2]);
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    self.log(client_ip, &qname, qtype, &matched, &format!("{route} (cache)"));
                    return Some(resp);
                }
                if expiry + stale_ttl > now {
                    stale = Some(resp);
                }
            }
        }
        drop(cfg);

        // Optimistic cache: answer stale immediately, refresh in background.
        if optimistic {
            if let Some(stale_resp) = &stale {
                self.spawn_refresh(key.clone(), packet.to_vec(), route.clone(), matched.clone(), qtype, listed);
                let mut resp = stale_resp.clone();
                resp[0..2].copy_from_slice(&packet[0..2]);
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.log(client_ip, &qname, qtype, &matched, &format!("{route} (stale-refresh)"));
                return Some(resp);
            }
        }

        let result = self.fetch_upstream(packet, &route, &matched, qtype, listed);
        let resp = match result {
            Ok((r, final_route, final_matched)) => {
                route = final_route;
                matched = final_matched;
                r
            }
            Err(e) => {
                eprintln!("[warn] {qname} route={route}: {e}");
                if f.serve_stale {
                    if let Some(stale_resp) = stale {
                        let mut resp = stale_resp;
                        resp[0..2].copy_from_slice(&packet[0..2]);
                        self.log(client_ip, &qname, qtype, &matched, &format!("{route} (stale)"));
                        return Some(resp);
                    }
                }
                self.log(client_ip, &qname, qtype, &matched, "SERVFAIL");
                return Some(build_empty_response(packet, qend, 2));
            }
        };
        if f.cache && !no_cache {
            self.store_cache(key, &resp);
        }
        self.log(client_ip, &qname, qtype, &matched, &route);
        Some(resp)
    }

    pub fn serve_udp(self: &Arc<Self>) {
        let (listen, port) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.listen.clone(), cfg.port)
        };
        let sock = Arc::new(UdpSocket::bind((listen.as_str(), port)).expect("UDP bind"));
        println!("UDP {listen}:{port}");
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, addr)) = sock.recv_from(&mut buf) else { continue };
            let data = buf[..n].to_vec();
            let srv = self.clone();
            let sock = sock.clone();
            std::thread::spawn(move || {
                if let Some(resp) = srv.resolve(&data, &addr.ip().to_string()) {
                    let _ = sock.send_to(&resp, addr);
                }
            });
        }
    }

    pub fn serve_tcp(self: &Arc<Self>) {
        let (listen, port) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.listen.clone(), cfg.port)
        };
        let listener = TcpListener::bind((listen.as_str(), port)).expect("TCP bind");
        println!("TCP {listen}:{port}");
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let srv = self.clone();
            std::thread::spawn(move || {
                let addr = conn.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                let mut hdr = [0u8; 2];
                if conn.read_exact(&mut hdr).is_err() {
                    return;
                }
                let n = u16::from_be_bytes(hdr) as usize;
                let mut data = vec![0u8; n];
                if conn.read_exact(&mut data).is_err() {
                    return;
                }
                if let Some(resp) = srv.resolve(&data, &addr) {
                    let _ = conn.write_all(&(resp.len() as u16).to_be_bytes());
                    let _ = conn.write_all(&resp);
                }
            });
        }
    }
}

pub fn update_subscription(srv: &Server, idx: usize) -> Result<usize, String> {
    let url = {
        let cfg = srv.cfg.read().unwrap();
        cfg.raw["subscriptions"][idx]["url"].as_str().unwrap_or("").to_string()
    };
    let text = fetch_text(&url)?;
    let rules = parse_subscription_text(&text);
    let n = rules.len();
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.raw["subscriptions"][idx]["rules"] = json!(rules);
        cfg.raw["subscriptions"][idx]["last_update"] = json!(datetime_now());
        cfg.save()?;
    }
    Ok(n)
}

pub fn auto_update_loop(srv: Arc<Server>) {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
        let indices: Vec<usize> = {
            let cfg = srv.cfg.read().unwrap();
            cfg.raw["subscriptions"]
                .as_array()
                .map(|subs| {
                    subs.iter()
                        .enumerate()
                        .filter(|(_, s)| {
                            s["enabled"].as_bool().unwrap_or(true) && s["auto_update"].as_bool().unwrap_or(false)
                        })
                        .map(|(i, _)| i)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut changed = false;
        for i in indices {
            match update_subscription(&srv, i) {
                Ok(_) => changed = true,
                Err(e) => eprintln!("[warn] sub update {i}: {e}"),
            }
        }
        if changed {
            srv.reload();
        }
    }
}
