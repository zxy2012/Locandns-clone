use crate::config::{parse_dot_upstream, Config};
use crate::dns::*;
use crate::rules::parse_subscription_text;
use crate::util::{b64_decode, b64_encode, b64url_encode, datetime_now, hms_now, now_secs};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

pub type UpstreamFn = Arc<dyn Fn(&[u8], &str, f64) -> Result<Vec<u8>, String> + Send + Sync>;

/// Resolve an upstream and pick a local bind address of the same family
/// (an IPv4 socket cannot talk to an IPv6 upstream).
pub fn udp_target_and_bind(server: &str) -> Result<(std::net::SocketAddr, std::net::SocketAddr), String> {
    let addr = server
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("cannot resolve upstream {server}"))?;
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    Ok((addr, bind))
}

pub fn udp_forward(packet: &[u8], server: &str, timeout: f64) -> Result<Vec<u8>, String> {
    let (addr, bind) = udp_target_and_bind(server)?;
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs_f64(timeout))).map_err(|e| e.to_string())?;
    sock.connect(addr).map_err(|e| e.to_string())?;
    sock.send(packet).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65535];
    let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(buf)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DohMethod {
    Post,
    Get,
}

impl DohMethod {
    pub fn from_config(s: &str) -> DohMethod {
        if s.eq_ignore_ascii_case("GET") {
            DohMethod::Get
        } else {
            DohMethod::Post
        }
    }
}

#[derive(Clone, Default)]
pub struct DohOptions {
    pub method: DohMethod,
    pub socks5: String,
    pub socks5_username: String,
    pub socks5_password: String,
}

impl Default for DohMethod {
    fn default() -> Self {
        DohMethod::Post
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn socks5_proxy_url(options: &DohOptions) -> Option<String> {
    let host = options.socks5.trim();
    if host.is_empty() {
        return None;
    }
    if options.socks5_username.is_empty() {
        Some(format!("socks5h://{host}"))
    } else {
        Some(format!(
            "socks5h://{}:{}@{host}",
            percent_encode(&options.socks5_username),
            percent_encode(&options.socks5_password)
        ))
    }
}

/// Shared reqwest clients, one per SOCKS5 setting. reqwest negotiates
/// HTTP/2 over HTTPS via ALPN and multiplexes concurrent DoH requests over
/// pooled TLS connections; HTTP/1.1 keep-alive remains the fallback.
fn doh_client(options: &DohOptions) -> Result<reqwest::blocking::Client, String> {
    static CLIENTS: OnceLock<Mutex<HashMap<String, reqwest::blocking::Client>>> = OnceLock::new();
    let proxy_url = socks5_proxy_url(options).unwrap_or_default();
    let clients = CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = clients.lock().unwrap();
    if let Some(client) = map.get(&proxy_url) {
        return Ok(client.clone());
    }
    let mut builder = reqwest::blocking::Client::builder()
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_keepalive(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none());
    if !proxy_url.is_empty() {
        let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| e.to_string())?;
        builder = builder.proxy(proxy);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    map.insert(proxy_url, client.clone());
    Ok(client)
}

pub fn doh_query_with_options(
    packet: &[u8],
    url: &str,
    options: &DohOptions,
    timeout: f64,
) -> Result<Vec<u8>, String> {
    let client = doh_client(options)?;
    let timeout = Duration::from_secs_f64(timeout.max(0.1));
    let request = match options.method {
        DohMethod::Post => client
            .post(url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(packet.to_vec()),
        DohMethod::Get => {
            let mut parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
            parsed.query_pairs_mut().append_pair("dns", &b64url_encode(packet));
            client.get(parsed).header("Accept", "application/dns-message")
        }
    };
    let resp = request.timeout(timeout).send().map_err(|e| e.to_string())?.error_for_status().map_err(|e| e.to_string())?;
    resp.bytes().map(|b| b.to_vec()).map_err(|e| e.to_string())
}

pub fn doh_query(packet: &[u8], url: &str, socks5: &str, timeout: f64) -> Result<Vec<u8>, String> {
    doh_query_with_options(
        packet,
        url,
        &DohOptions { method: DohMethod::Post, socks5: socks5.to_string(), ..Default::default() },
        timeout,
    )
}

fn dot_root_store(ca_file: &str) -> Result<Arc<rustls::RootCertStore>, String> {
    static ROOTS: OnceLock<Mutex<HashMap<String, Arc<rustls::RootCertStore>>>> = OnceLock::new();
    let cache_key = if ca_file.is_empty() {
        String::new()
    } else {
        let meta = std::fs::metadata(ca_file).map_err(|e| format!("dot_ca_file {ca_file}: {e}"))?;
        let modified = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        format!("{ca_file}|{}|{modified}", meta.len())
    };
    let roots = ROOTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = roots.lock().unwrap();
    if let Some(store) = map.get(&cache_key) {
        return Ok(store.clone());
    }
    let mut store = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    if store.is_empty() && !native.errors.is_empty() {
        return Err(format!("loading native root certificates failed: {:?}", native.errors[0]));
    }
    if !ca_file.is_empty() {
        let file = std::fs::File::open(ca_file).map_err(|e| format!("dot_ca_file {ca_file}: {e}"))?;
        let mut reader = std::io::BufReader::new(file);
        let mut added = 0usize;
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| format!("dot_ca_file {ca_file}: {e}"))?;
            store.add(cert).map_err(|e| format!("dot_ca_file {ca_file}: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!("dot_ca_file {ca_file} contains no certificates"));
        }
    }
    let store = Arc::new(store);
    map.insert(cache_key, store.clone());
    Ok(store)
}

pub fn dot_query_with_root_store(
    packet: &[u8],
    server: &str,
    timeout: f64,
    roots: Arc<rustls::RootCertStore>,
) -> Result<Vec<u8>, String> {
    let (host, port) = parse_dot_upstream(server).ok_or_else(|| format!("invalid DoT upstream: {server}"))?;
    let timeout = Duration::from_secs_f64(timeout.max(0.1));
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates((*roots).clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    if addrs.is_empty() {
        return Err(format!("cannot resolve DoT upstream {host}"));
    }
    let mut last_err = String::new();
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let stream = stream.ok_or(last_err)?;
    stream.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let mut tls = rustls::StreamOwned::new(conn, stream);
    tls.write_all(&(packet.len() as u16).to_be_bytes()).map_err(|e| e.to_string())?;
    tls.write_all(packet).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let mut hdr = [0u8; 2];
    tls.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let n = u16::from_be_bytes(hdr) as usize;
    if n == 0 {
        return Err("empty DoT response".to_string());
    }
    let mut resp = vec![0u8; n];
    tls.read_exact(&mut resp).map_err(|e| e.to_string())?;
    Ok(resp)
}

pub fn dot_query(packet: &[u8], server: &str, timeout: f64) -> Result<Vec<u8>, String> {
    dot_query_with_ca_file(packet, server, timeout, "")
}

pub fn dot_query_with_ca_file(packet: &[u8], server: &str, timeout: f64, ca_file: &str) -> Result<Vec<u8>, String> {
    dot_query_with_root_store(packet, server, timeout, dot_root_store(ca_file)?)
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
    let client = doh_client(&DohOptions::default())?;
    client
        .get(url)
        .header("User-Agent", "localdns-clone/2")
        .timeout(Duration::from_secs(20))
        .send()
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .text()
        .map_err(|e| e.to_string())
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

/// (route, name, qtype, qclass, listed, dnssec_ok, checking_disabled)
type CacheKey = (String, String, u16, u16, bool, bool, bool);

struct CacheEntry {
    expiry: f64,
    stored_at: f64,
    resp: Vec<u8>,
    last_access: u64,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    next_access: u64,
}

#[derive(Clone, Default)]
pub struct UpstreamStats {
    pub successes: u64,
    pub failures: u64,
    pub last_latency_ms: f64,
    pub ewma_latency_ms: f64,
    pub last_error: String,
}

pub struct Session {
    pub expires_at: f64,
    pub csrf: String,
}

type CoalesceResult = Result<(Vec<u8>, String, String), String>;

type Job = Box<dyn FnOnce() + Send + 'static>;

/// Bounded, dynamically sized worker pool. Workers are started lazily up to
/// the configured target and retire when the target is lowered. Separate
/// request and upstream pools prevent request workers that wait for parallel
/// upstream jobs from deadlocking those jobs.
pub struct ThreadPool {
    sender: mpsc::SyncSender<Job>,
    receiver: Arc<Mutex<mpsc::Receiver<Job>>>,
    target: AtomicUsize,
    live: AtomicUsize,
}

impl ThreadPool {
    pub fn new(target: usize) -> ThreadPool {
        let target = target.clamp(1, 1024);
        let (sender, receiver) = mpsc::sync_channel(4096);
        ThreadPool {
            sender,
            receiver: Arc::new(Mutex::new(receiver)),
            target: AtomicUsize::new(target),
            live: AtomicUsize::new(0),
        }
    }

    pub fn set_target(&self, target: usize) {
        self.target.store(target.clamp(1, 1024), Ordering::Relaxed);
    }

    pub fn target(&self) -> usize {
        self.target.load(Ordering::Relaxed)
    }

    fn ensure_worker(self: &Arc<Self>) {
        loop {
            let live = self.live.load(Ordering::Relaxed);
            if live >= self.target() {
                return;
            }
            if self.live.compare_exchange(live, live + 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                break;
            }
        }
        let pool = self.clone();
        std::thread::spawn(move || loop {
            let job = {
                let receiver = pool.receiver.lock().unwrap();
                receiver.recv_timeout(Duration::from_millis(100))
            };
            match job {
                Ok(job) => {
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).is_err() {
                        eprintln!("[warn] worker job panicked; worker remains available");
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    loop {
                        let live = pool.live.load(Ordering::Relaxed);
                        if live <= pool.target() {
                            break;
                        }
                        if pool.live.compare_exchange(live, live - 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                            return;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    pool.live.fetch_sub(1, Ordering::Relaxed);
                    return;
                }
            }
        });
    }

    pub fn execute<F>(self: &Arc<Self>, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        self.ensure_worker();
        self.sender.try_send(Box::new(job)).is_ok()
    }
}

#[derive(Default)]
pub struct LoginAttempt {
    pub failures: VecDeque<f64>,
    pub locked_until: f64,
}

pub struct Server {
    pub cfg: RwLock<Config>,
    request_pool: Arc<ThreadPool>,
    upstream_pool: Arc<ThreadPool>,
    cache: Mutex<CacheState>,
    last_cache_save: Mutex<f64>,
    pub started_at: f64,
    pub query_count: AtomicU64,
    pub cache_hits: AtomicU64,
    pub query_log: Mutex<VecDeque<LogEntry>>,
    pub sessions: Mutex<HashMap<String, Session>>,
    pub login_attempts: Mutex<HashMap<String, LoginAttempt>>,
    pub panel_csrf_token: String,
    health: Mutex<HashMap<(String, String), (u32, f64)>>,
    upstream_stats: Mutex<HashMap<(String, String), UpstreamStats>>,
    refreshing: Mutex<HashSet<CacheKey>>,
    inflight: Mutex<HashMap<CacheKey, Vec<mpsc::Sender<CoalesceResult>>>>,
    tcp_connections: AtomicUsize,
    /// Injectable upstream functions (tests substitute stubs).
    pub udp_fn: RwLock<UpstreamFn>,
    pub dot_fn: RwLock<UpstreamFn>,
    pub doh_fn: RwLock<Arc<dyn Fn(&[u8], &str, &DohOptions, f64) -> Result<Vec<u8>, String> + Send + Sync>>,
}

impl Server {
    pub fn new(cfg: Config) -> Arc<Server> {
        let worker_threads = cfg.worker_threads;
        let upstream_threads = (worker_threads / 2).clamp(4, 32);
        let srv = Arc::new(Server {
            request_pool: Arc::new(ThreadPool::new(worker_threads)),
            upstream_pool: Arc::new(ThreadPool::new(upstream_threads)),
            cfg: RwLock::new(cfg),
            cache: Mutex::new(CacheState::default()),
            last_cache_save: Mutex::new(0.0),
            started_at: now_secs(),
            query_count: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            query_log: Mutex::new(VecDeque::with_capacity(500)),
            sessions: Mutex::new(HashMap::new()),
            login_attempts: Mutex::new(HashMap::new()),
            panel_csrf_token: crate::util::random_token(),
            health: Mutex::new(HashMap::new()),
            upstream_stats: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            tcp_connections: AtomicUsize::new(0),
            udp_fn: RwLock::new(Arc::new(udp_forward)),
            dot_fn: RwLock::new(Arc::new(dot_query)),
            doh_fn: RwLock::new(Arc::new(doh_query_with_options)),
        });
        srv.load_cache();
        srv
    }

    pub fn spawn_worker<F>(&self, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        self.request_pool.execute(job)
    }

    pub fn spawn_upstream<F>(&self, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        self.upstream_pool.execute(job)
    }

    pub fn worker_threads(&self) -> usize {
        self.request_pool.target()
    }

    // ----- cache -----
    fn cache_limits(&self) -> (f64, usize) {
        let cfg = self.cfg.read().unwrap();
        (cfg.stale_ttl as f64, cfg.cache_max_entries)
    }

    fn prune_cache(state: &mut CacheState, now: f64, stale_ttl: f64, max_entries: usize) {
        state.entries.retain(|_, e| e.expiry + stale_ttl > now);
        if max_entries > 0 {
            while state.entries.len() > max_entries {
                // Evict the least-recently-used entry.
                let Some(lru) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_access)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                state.entries.remove(&lru);
            }
        }
    }

    fn cache_get(&self, key: &CacheKey) -> Option<(f64, f64, Vec<u8>)> {
        let mut state = self.cache.lock().unwrap();
        state.next_access += 1;
        let seq = state.next_access;
        let entry = state.entries.get_mut(key)?;
        entry.last_access = seq;
        Some((entry.expiry, entry.stored_at, entry.resp.clone()))
    }

    fn cache_insert(&self, key: CacheKey, expiry: f64, stored_at: f64, resp: Vec<u8>) {
        let (stale_ttl, max_entries) = self.cache_limits();
        let mut state = self.cache.lock().unwrap();
        state.next_access += 1;
        let seq = state.next_access;
        state.entries.insert(key, CacheEntry { expiry, stored_at, resp, last_access: seq });
        Self::prune_cache(&mut state, now_secs(), stale_ttl, max_entries);
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().unwrap().entries.len()
    }

    // ----- cache persistence -----
    fn load_cache(&self) {
        let (path, stale_ttl, max_entries) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.cache_file.clone(), cfg.stale_ttl as f64, cfg.cache_max_entries)
        };
        if path.is_empty() || !std::path::Path::new(&path).exists() {
            return;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { return };
        let Ok(entries) = serde_json::from_str::<Vec<Value>>(&text) else { return };
        let now = now_secs();
        let mut state = self.cache.lock().unwrap();
        for e in entries {
            let expiry = e["expiry"].as_f64().unwrap_or(0.0);
            // Keep recently-expired entries so optimistic/serve-stale can use them.
            if expiry + stale_ttl > now {
                if let Some(resp) = e["resp"].as_str().and_then(b64_decode) {
                    let key = (
                        e["route"].as_str().unwrap_or("").to_string(),
                        e["name"].as_str().unwrap_or("").to_string(),
                        e["qtype"].as_u64().unwrap_or(0) as u16,
                        e["qclass"].as_u64().unwrap_or(1) as u16,
                        e["listed"].as_bool().unwrap_or(false),
                        e["dnssec_ok"].as_bool().unwrap_or(false),
                        e["checking_disabled"].as_bool().unwrap_or(false),
                    );
                    let stored_at = e["stored_at"].as_f64().unwrap_or_else(|| expiry.min(now));
                    state.next_access += 1;
                    let seq = state.next_access;
                    state.entries.insert(key, CacheEntry { expiry, stored_at, resp, last_access: seq });
                }
            }
        }
        Self::prune_cache(&mut state, now, stale_ttl, max_entries);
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
            .entries
            .iter()
            .filter(|(_, v)| v.expiry + stale_ttl > now)
            .map(|(k, v)| {
                json!({"route": k.0, "name": k.1, "qtype": k.2, "qclass": k.3, "listed": k.4,
                       "dnssec_ok": k.5, "checking_disabled": k.6,
                       "expiry": v.expiry, "stored_at": v.stored_at, "resp": b64_encode(&v.resp)})
            })
            .collect();
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, serde_json::to_string(&entries).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
        *self.last_cache_save.lock().unwrap() = now;
    }

    /// Persist at most once every 5 seconds; the periodic saver in main and
    /// explicit save_cache() calls still write immediately.
    fn save_cache_throttled(&self) {
        let now = now_secs();
        {
            let last = self.last_cache_save.lock().unwrap();
            if now - *last < 5.0 {
                return;
            }
        }
        self.save_cache();
    }

    pub fn reload(&self) {
        let path = self.cfg.read().unwrap().path.clone();
        match Config::load(&path) {
            Ok(new_cfg) => {
                self.request_pool.set_target(new_cfg.worker_threads);
                self.upstream_pool.set_target((new_cfg.worker_threads / 2).clamp(4, 32));
                *self.cfg.write().unwrap() = new_cfg;
                self.cache.lock().unwrap().entries.clear();
                self.load_cache();
            }
            Err(e) => eprintln!("[warn] config reload failed, keeping previous config: {e}"),
        }
    }

    // ----- upstream selection with health tracking -----
    fn record_health(&self, kind: &str, candidate: &str, ok: bool, latency_ms: f64, error: Option<&str>) {
        {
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
        let mut stats = self.upstream_stats.lock().unwrap();
        let s = stats.entry((kind.to_string(), candidate.to_string())).or_default();
        if ok {
            s.successes += 1;
            s.last_error.clear();
        } else {
            s.failures += 1;
            if let Some(e) = error {
                s.last_error = e.chars().take(120).collect();
            }
        }
        s.last_latency_ms = latency_ms;
        s.ewma_latency_ms = if s.ewma_latency_ms == 0.0 {
            latency_ms
        } else {
            s.ewma_latency_ms * 0.8 + latency_ms * 0.2
        };
    }

    pub fn upstream_stats(&self) -> Vec<(String, String, UpstreamStats)> {
        let mut out: Vec<(String, String, UpstreamStats)> = self
            .upstream_stats
            .lock()
            .unwrap()
            .iter()
            .map(|((kind, cand), s)| (kind.clone(), cand.clone(), s.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        out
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
                let start = Instant::now();
                match f(c) {
                    Ok(resp) => {
                        self.record_health(kind, c, true, start.elapsed().as_secs_f64() * 1000.0, None);
                        return Ok(resp);
                    }
                    Err(e) => {
                        self.record_health(kind, c, false, start.elapsed().as_secs_f64() * 1000.0, Some(&e));
                        last_err = e;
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
            let c_owned = c.clone();
            let job_f = f.clone();
            let job_kind = kind.clone();
            let job_tx = tx.clone();
            let job = move || {
                let start = Instant::now();
                let result = job_f(&c_owned);
                let latency = start.elapsed().as_secs_f64() * 1000.0;
                match &result {
                    Ok(_) => srv.record_health(&job_kind, &c_owned, true, latency, None),
                    Err(e) => srv.record_health(&job_kind, &c_owned, false, latency, Some(e)),
                }
                let _ = job_tx.send(result);
            };
            if !self.spawn_upstream(job) {
                // The upstream queue is full; run this candidate inline rather
                // than dropping a configured upstream.
                let start = Instant::now();
                let result = f(c);
                let latency = start.elapsed().as_secs_f64() * 1000.0;
                match &result {
                    Ok(_) => self.record_health(&kind, c, true, latency, None),
                    Err(e) => self.record_health(&kind, c, false, latency, Some(e)),
                }
                let _ = tx.send(result);
            }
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
        let (ups, timeout, udp_f, dot_f, dot_ca_file) = {
            let cfg = self.cfg.read().unwrap();
            (
                cfg.proxy_upstreams.clone(),
                cfg.timeout,
                self.udp_fn.read().unwrap().clone(),
                self.dot_fn.read().unwrap().clone(),
                cfg.dot_ca_file.clone(),
            )
        };
        let packet = Arc::new(packet.to_vec());
        self.try_upstreams(
            "proxy",
            &ups,
            Arc::new(move |up: &str| {
                if up.starts_with("dot://") {
                    if dot_ca_file.is_empty() {
                        dot_f(&packet, up, timeout)
                    } else {
                        dot_query_with_ca_file(&packet, up, timeout, &dot_ca_file)
                    }
                } else {
                    udp_f(&packet, up, timeout)
                }
            }),
        )
    }

    pub fn query_direct(self: &Arc<Self>, packet: &[u8]) -> Result<Vec<u8>, String> {
        let (ups, timeout, udp_f, dot_f, dot_ca_file) = {
            let cfg = self.cfg.read().unwrap();
            (
                cfg.direct_upstreams.clone(),
                cfg.timeout,
                self.udp_fn.read().unwrap().clone(),
                self.dot_fn.read().unwrap().clone(),
                cfg.dot_ca_file.clone(),
            )
        };
        let packet = Arc::new(packet.to_vec());
        self.try_upstreams(
            "direct",
            &ups,
            Arc::new(move |up: &str| {
                if up.starts_with("dot://") {
                    if dot_ca_file.is_empty() {
                        dot_f(&packet, up, timeout)
                    } else {
                        dot_query_with_ca_file(&packet, up, timeout, &dot_ca_file)
                    }
                } else {
                    udp_f(&packet, up, timeout)
                }
            }),
        )
    }

    pub fn query_doh(self: &Arc<Self>, packet: &[u8]) -> Result<Vec<u8>, String> {
        self.query_doh_prefer(packet, false)
    }

    /// DoH with optional Google-first ordering (realip names) and ECS.
    pub fn query_doh_prefer(self: &Arc<Self>, packet: &[u8], prefer_google: bool) -> Result<Vec<u8>, String> {
        let (mut urls, options, timeout, ecs, f) = {
            let cfg = self.cfg.read().unwrap();
            (
                cfg.doh_urls.clone(),
                DohOptions {
                    method: DohMethod::from_config(&cfg.doh_method),
                    socks5: cfg.socks5.clone(),
                    socks5_username: cfg.socks5_username.clone(),
                    socks5_password: cfg.socks5_password.clone(),
                },
                cfg.timeout,
                cfg.ecs_subnet.clone(),
                self.doh_fn.read().unwrap().clone(),
            )
        };
        if prefer_google {
            urls = order_google_first(&urls);
        }
        let packet = Arc::new(append_ecs(packet, &ecs));
        self.try_upstreams("doh", &urls, Arc::new(move |url: &str| f(&packet, url, &options, timeout)))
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
        let now = now_secs();
        self.cache_insert(key, now + store_ttl as f64, now, resp.to_vec());
        self.save_cache_throttled();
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
        let (direct_nets, foreign_nets, prefer_google, fakeip) = {
            let cfg = self.cfg.read().unwrap();
            (cfg.direct_nets.clone(), cfg.foreign_nets.clone(), cfg.realip_prefer_google, cfg.features.fakeip)
        };
        let mut route = route.to_string();
        let mut matched = matched.to_string();
        let mut resp = match route.as_str() {
            "realip" => self.query_doh_prefer(packet, prefer_google)?,
            // FakeIP off (e.g. honk/dae gateways): proxy domains resolve to
            // real IPs via foreign DoH instead of the core's FakeIP upstream.
            "proxy" if !fakeip => self.query_doh_prefer(packet, prefer_google)?,
            "proxy" => self.query_proxy(packet)?,
            _ => self.query_direct(packet)?,
        };
        // IP-range filtering on A/AAAA answers.
        if (qtype == QTYPE_A || qtype == QTYPE_AAAA) && (!direct_nets.is_empty() || !foreign_nets.is_empty()) {
            let ips = parse_response(&resp).ips;
            let in_direct = ips.iter().any(|ip| direct_nets.contains(ip));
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
                && ips.iter().all(|ip| foreign_nets.contains(ip))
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

    /// Coalesce duplicate in-flight queries: the first caller (leader) does
    /// the upstream fetch while identical concurrent queries wait for its
    /// result instead of each hitting the upstream.
    fn fetch_coalesced(
        self: &Arc<Self>,
        key: &CacheKey,
        packet: &[u8],
        route: &str,
        matched: &str,
        qtype: u16,
        listed: bool,
        store: bool,
    ) -> CoalesceResult {
        let waiter = {
            let mut inflight = self.inflight.lock().unwrap();
            if let Some(waiters) = inflight.get_mut(key) {
                let (tx, rx) = mpsc::channel::<CoalesceResult>();
                waiters.push(tx);
                Some(rx)
            } else {
                inflight.insert(key.clone(), Vec::new());
                None
            }
        };
        if let Some(rx) = waiter {
            let wait = Duration::from_secs_f64((self.cfg.read().unwrap().timeout * 6.0 + 5.0).clamp(5.0, 120.0));
            return match rx.recv_timeout(wait) {
                Ok(result) => result,
                // Leader vanished or stalled: fall back to a direct fetch.
                Err(_) => self.fetch_upstream(packet, route, matched, qtype, listed),
            };
        }
        let result = self.fetch_upstream(packet, route, matched, qtype, listed);
        if store {
            if let Ok((resp, _, _)) = &result {
                self.store_cache(key.clone(), resp);
            }
        }
        let waiters = self.inflight.lock().unwrap().remove(key).unwrap_or_default();
        for tx in waiters {
            let _ = tx.send(result.clone());
        }
        result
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
        let job_key = key.clone();
        let queued = self.spawn_upstream(move || {
            if let Ok((resp, _, _)) = srv.fetch_upstream(&packet, &route, &matched, qtype, listed) {
                srv.store_cache(job_key.clone(), &resp);
            }
            srv.refreshing.lock().unwrap().remove(&job_key);
        });
        if !queued {
            self.refreshing.lock().unwrap().remove(&key);
        }
    }

    pub fn resolve(self: &Arc<Self>, packet: &[u8], client_ip: &str) -> Option<Vec<u8>> {
        let (qname, qtype, qclass, qend) = parse_question(packet)?;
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
        // Type blocking only makes sense with FakeIP (HTTPS/SVCB would leak
        // real endpoints past the core); with FakeIP off, forward them.
        if f.fakeip && f.type_block && (qtype == QTYPE_SVCB || qtype == QTYPE_HTTPS) && route == "proxy" {
            self.log(client_ip, &qname, qtype, "类型屏蔽", "empty-HTTPS");
            return Some(build_empty_response(packet, qend, 0));
        }
        let no_cache = matched == "DDNS名单";
        let listed = cfg.client_ips.contains(client_ip);
        let key: CacheKey = (
            route.clone(),
            qname.clone(),
            qtype,
            qclass,
            listed,
            dnssec_ok(packet),
            checking_disabled(packet),
        );
        let optimistic = cfg.optimistic_cache;
        let stale_ttl = cfg.stale_ttl as f64;
        let mut stale: Option<(f64, Vec<u8>)> = None;
        if f.cache && !no_cache {
            if let Some((expiry, stored_at, resp)) = self.cache_get(&key) {
                let now = now_secs();
                if expiry > now {
                    let mut resp = age_response_ttls(&resp, now - stored_at);
                    resp[0..2].copy_from_slice(&packet[0..2]);
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    self.log(client_ip, &qname, qtype, &matched, &format!("{route} (cache)"));
                    return Some(resp);
                }
                if expiry + stale_ttl > now {
                    stale = Some((stored_at, resp));
                }
            }
        }
        drop(cfg);

        // Optimistic cache: answer stale immediately, refresh in background.
        if optimistic {
            if let Some((stored_at, stale_resp)) = &stale {
                self.spawn_refresh(key.clone(), packet.to_vec(), route.clone(), matched.clone(), qtype, listed);
                let mut resp = age_response_ttls(stale_resp, now_secs() - stored_at);
                resp[0..2].copy_from_slice(&packet[0..2]);
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.log(client_ip, &qname, qtype, &matched, &format!("{route} (stale-refresh)"));
                return Some(resp);
            }
        }

        let store = f.cache && !no_cache;
        let result = self.fetch_coalesced(&key, packet, &route, &matched, qtype, listed, store);
        let resp = match result {
            Ok((mut r, final_route, final_matched)) => {
                route = final_route;
                matched = final_matched;
                if r.len() >= 2 {
                    r[0..2].copy_from_slice(&packet[0..2]);
                }
                r
            }
            Err(e) => {
                eprintln!("[warn] {qname} route={route}: {e}");
                if f.serve_stale {
                    if let Some((stored_at, stale_resp)) = stale {
                        let mut resp = age_response_ttls(&stale_resp, now_secs() - stored_at);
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
            let _ = self.spawn_worker(move || {
                if let Some(resp) = srv.resolve(&data, &addr.ip().to_string()) {
                    let resp = truncate_udp_response(&data, &resp);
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
            let Ok(conn) = conn else { continue };
            // Bound concurrent TCP connections so idle/slow clients cannot
            // accumulate unbounded threads.
            if self.tcp_connections.fetch_add(1, Ordering::Relaxed) >= 256 {
                self.tcp_connections.fetch_sub(1, Ordering::Relaxed);
                continue;
            }
            let srv = self.clone();
            if !self.spawn_worker(move || {
                handle_tcp_conn(&srv, conn);
                srv.tcp_connections.fetch_sub(1, Ordering::Relaxed);
            }) {
                self.tcp_connections.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Serve one DNS-over-TCP connection: multiple length-prefixed queries may
/// be pipelined or sent sequentially on the same connection. Idle or
/// stalled connections are dropped after the configured timeout.
pub fn handle_tcp_conn(srv: &Arc<Server>, mut conn: TcpStream) {
    let timeout = {
        let cfg = srv.cfg.read().unwrap();
        Duration::from_secs_f64(cfg.tcp_timeout_secs.clamp(0.1, 120.0))
    };
    let _ = conn.set_read_timeout(Some(timeout));
    let _ = conn.set_write_timeout(Some(timeout));
    let addr = conn.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    loop {
        let mut hdr = [0u8; 2];
        if conn.read_exact(&mut hdr).is_err() {
            return;
        }
        let n = u16::from_be_bytes(hdr) as usize;
        if n == 0 {
            return;
        }
        let mut data = vec![0u8; n];
        if conn.read_exact(&mut data).is_err() {
            return;
        }
        if let Some(resp) = srv.resolve(&data, &addr) {
            if conn.write_all(&(resp.len() as u16).to_be_bytes()).is_err() {
                return;
            }
            if conn.write_all(&resp).is_err() {
                return;
            }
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
