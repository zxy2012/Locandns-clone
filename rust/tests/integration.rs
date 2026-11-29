//! Integration tests with stub upstreams (no external network).
use localdns::dns::{
    age_response_ttls, ancount, append_ecs, effective_cache_ttl, effective_negative_ttl, parse_question,
    request_udp_limit, truncate_udp_response,
};
use localdns::config::{IpTrie, Net};
use localdns::server::{
    doh_query, doh_query_with_options, dot_query_with_root_store, handle_tcp_conn, order_google_first,
    udp_target_and_bind, DohMethod, DohOptions,
};
use localdns::util::b64_encode;
use localdns::rules::{compile_rule_set, Rule};
use localdns::{Config, Server};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    for p in name.split('.') {
        q.push(p.len() as u8);
        q.extend_from_slice(p.as_bytes());
    }
    q.push(0);
    let mut out = Vec::new();
    for v in [0x1234u16, 0x0100, 1, 0, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&q);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn build_answer(query: &[u8], ip_bytes: &[u8], qtype: u16) -> Vec<u8> {
    build_answer_ttl(query, ip_bytes, qtype, 60)
}

fn build_answer_ttl(query: &[u8], ip_bytes: &[u8], qtype: u16, ttl: u32) -> Vec<u8> {
    let (_, _, _, qend) = parse_question(query).unwrap();
    let tid = u16::from_be_bytes([query[0], query[1]]);
    let mut out = Vec::new();
    for v in [tid, 0x8180u16, 1, 1, 0, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&query[12..qend]);
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(ip_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(ip_bytes);
    out
}

fn build_nxdomain(query: &[u8]) -> Vec<u8> {
    let (_, _, _, qend) = parse_question(query).unwrap();
    let tid = u16::from_be_bytes([query[0], query[1]]);
    let mut out = Vec::new();
    for v in [tid, 0x8183u16, 1, 0, 1, 0] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&query[12..qend]);
    let mut rdata = vec![0u8, 0];
    for v in [1u32, 3600, 600, 86400, 30] {
        rdata.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&6u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&120u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

const V6: [u8; 16] = [0x24, 0x04, 0x68, 0x00, 0x40, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1];

/// Stub DoH HTTP server; returns (port, hit counter).
fn stub_doh() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            let h = h.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut header_end = 0;
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                    .unwrap_or(0);
                while buf.len() < header_end + len {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                h.fetch_add(1, Ordering::Relaxed);
                let resp = build_answer(&buf[header_end..header_end + len], &V6, 28);
                let _ = stream.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", resp.len()).as_bytes(),
                );
                let _ = stream.write_all(&resp);
            });
        }
    });
    (port, hits)
}

fn write_cfg(name: &str, cfg: serde_json::Value) -> String {
    let path = format!("/tmp/{name}");
    std::fs::write(&path, cfg.to_string()).unwrap();
    path
}

fn stub_udp(srv: &Server, calls: Arc<Mutex<Vec<String>>>, proxy_port: u16, direct_port: u16) {
    *srv.udp_fn.write().unwrap() = Arc::new(move |packet: &[u8], server: &str, _timeout: f64| {
        calls.lock().unwrap().push(server.to_string());
        if server.ends_with(&proxy_port.to_string()) {
            Ok(build_answer(packet, &[198, 18, 0, 7], 1))
        } else if server.ends_with(&direct_port.to_string()) {
            Ok(build_answer(packet, &[1, 2, 3, 4], 1))
        } else {
            Ok(build_answer(packet, &[1, 2, 3, 4], 1))
        }
    });
}

#[test]
fn test_basic_split_and_pcdn() {
    let (doh_port, doh_hits) = stub_doh();
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstream": "127.0.0.1:41001",
        "direct_upstreams": ["127.0.0.1:41002"],
        "foreign_doh_url": format!("http://127.0.0.1:{doh_port}/dns-query"),
        "socks5": "",
        "realip_rules": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "aaaa_only_rules": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "block_aaaa": false
    });
    let path = write_cfg("test_cfg_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    stub_udp(&srv, calls.clone(), 41001, 41002);

    // AAAA-only: A returns empty NOERROR
    let resp = srv.resolve(&build_query("rr1---sn-abc.googlevideo.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 0);
    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 0);

    // realip via DoH
    let before = doh_hits.load(Ordering::Relaxed);
    let resp = srv.resolve(&build_query("rr2---sn-xyz.googlevideo.com", 28), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);
    assert_eq!(doh_hits.load(Ordering::Relaxed), before + 1);
    assert!(resp.windows(16).any(|w| w == V6));

    // listed -> proxy
    let resp = srv.resolve(&build_query("example.com", 1), "127.0.0.1").unwrap();
    assert!(calls.lock().unwrap().contains(&"127.0.0.1:41001".to_string()));
    assert!(resp.windows(4).any(|w| w == [198, 18, 0, 7]));

    // unlisted -> direct
    let resp = srv.resolve(&build_query("example.org", 1), "10.0.0.99").unwrap();
    assert!(calls.lock().unwrap().contains(&"127.0.0.1:41002".to_string()));
    assert!(resp.windows(4).any(|w| w == [1, 2, 3, 4]));
}

#[test]
fn test_rule_formats() {
    assert!(Rule::new("google.com").unwrap().matches("www.google.com"));
    assert!(Rule::new("full:google.com").unwrap().matches("google.com"));
    assert!(!Rule::new("full:google.com").unwrap().matches("www.google.com"));
    assert!(Rule::new("keyword:google").unwrap().matches("www.google.com"));
}

#[test]
fn test_phase2() {
    let (doh_port, _hits) = stub_doh();
    // subscription stub
    let sub_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sub_port = sub_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in sub_listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = b"# comment\n||ads.example.com^\n0.0.0.0 tracker.example.net\nplain.example.org\n";
                let _ = stream.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(),
                );
                let _ = stream.write_all(body);
            });
        }
    });
    let cfg = json!({
        "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstream": "127.0.0.1:9",
        "direct_upstreams": ["127.0.0.1:9"],
        "foreign_doh_url": format!("http://127.0.0.1:{doh_port}/dns-query"),
        "socks5": "",
        "realip_list": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "pcdn_list": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "pcdn_ipv4_rules": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "pcdn_ipv6_rules": [],
        "features": {"request_block": true, "ad_block": true, "block_aaaa": false,
                     "type_block": false, "cache": true, "serve_stale": false,
                     "listed_proxy_only": true},
        "subscriptions": [{"name": "test", "url": format!("http://127.0.0.1:{sub_port}/rules.txt"),
                           "enabled": true, "auto_update": false, "last_update": "", "rules": []}]
    });
    let path = write_cfg("test_cfg2_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], _server: &str, _t: f64| {
        let (_, qt, _, _) = parse_question(packet).unwrap();
        if qt == 28 {
            Ok(build_answer(packet, &V6, 28))
        } else {
            Ok(build_answer(packet, &[198, 18, 0, 7], 1))
        }
    });

    // PCDN intersection: A empty, AAAA passes
    let resp = srv.resolve(&build_query("rr1---sn-abc.googlevideo.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 0);
    let resp = srv.resolve(&build_query("rr1---sn-abc.googlevideo.com", 28), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);

    // PCDN list alone does not block A
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.raw["pcdn_ipv4_rules"] = json!([]);
        cfg.save().unwrap();
    }
    srv.reload();
    let resp = srv.resolve(&build_query("rr9---sn-zzz.googlevideo.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.raw["pcdn_ipv4_rules"] = json!(["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"]);
        cfg.save().unwrap();
    }
    srv.reload();

    // Subscription parse + block; googlevideo not blocked
    let n = localdns::server::update_subscription(&srv, 0).unwrap();
    assert_eq!(n, 3);
    srv.reload();
    assert_eq!(ancount(&srv.resolve(&build_query("ads.example.com", 1), "127.0.0.1").unwrap()), 0);
    assert_eq!(ancount(&srv.resolve(&build_query("www.tracker.example.net", 1), "127.0.0.1").unwrap()), 0);
    assert_eq!(ancount(&srv.resolve(&build_query("rr3---sn-q.googlevideo.com", 28), "127.0.0.1").unwrap()), 1);

    // HTTPS type block toggle
    assert_eq!(ancount(&srv.resolve(&build_query("example.com", 65), "127.0.0.1").unwrap()), 1);
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.raw["features"]["type_block"] = json!(true);
        cfg.save().unwrap();
    }
    srv.reload();
    assert_eq!(ancount(&srv.resolve(&build_query("example.com", 65), "127.0.0.1").unwrap()), 0);
}

#[test]
fn test_optimizations() {
    let (doh_port, doh_hits) = stub_doh();
    let cache_file = "/tmp/test_cache_opt_rs.json";
    let _ = std::fs::remove_file(cache_file);
    let cfg = json!({
        "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
        "panel_password": "testpass",
        "proxy_upstreams": ["badproxy:1", "goodproxy:2"],
        "direct_upstreams": ["baddirect:1", "gooddirect:2"],
        "foreign_doh_urls": ["http://127.0.0.1:1/dns-query",
                             format!("http://127.0.0.1:{doh_port}/dns-query")],
        "socks5": "",
        "cache_file": cache_file,
        "direct_list": ["polluted.example.com", "staydirect.example.com"],
        "foreign_ip_ranges": ["1.2.3.0/24"],
        "features": {"request_block": true, "ad_block": true, "block_aaaa": false,
                     "type_block": false, "cache": true, "serve_stale": false,
                     "listed_proxy_only": true}
    });
    let path = write_cfg("test_cfg_opt_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let calls = Arc::new(Mutex::new(Vec::new()));
    {
        let calls = calls.clone();
        *srv.udp_fn.write().unwrap() = Arc::new(move |packet: &[u8], server: &str, _t: f64| {
            calls.lock().unwrap().push(server.to_string());
            if server.starts_with("bad") {
                return Err("stub failure".to_string());
            }
            let (name, _, _, _) = parse_question(packet).unwrap();
            if name == "nx.example.com" {
                return Ok(build_nxdomain(packet));
            }
            if server.starts_with("gooddirect") {
                Ok(build_answer(packet, &[1, 2, 3, 4], 1))
            } else {
                Ok(build_answer(packet, &[198, 18, 0, 7], 1))
            }
        });
    }

    // proxy failover
    let before = calls.lock().unwrap().len();
    let resp = srv.resolve(&build_query("failover.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [198, 18, 0, 7]));
    assert_eq!(calls.lock().unwrap()[before..before + 2], ["badproxy:1", "goodproxy:2"]);

    // DoH failover
    let hits = doh_hits.load(Ordering::Relaxed);
    let resp = srv.query_doh(&build_query("dohfail.example.com", 28)).unwrap();
    assert_eq!(ancount(&resp), 1);
    assert_eq!(doh_hits.load(Ordering::Relaxed), hits + 1);

    // negative cache + persistence
    let count_good = |calls: &Arc<Mutex<Vec<String>>>| calls.lock().unwrap().iter().filter(|c| *c == "goodproxy:2").count();
    let before = count_good(&calls);
    let resp = srv.resolve(&build_query("nx.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 3);
    let mid = count_good(&calls);
    assert_eq!(mid, before + 1);
    let resp = srv.resolve(&build_query("nx.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 3);
    assert_eq!(count_good(&calls), mid);
    srv.save_cache();
    let srv2 = Server::new(Config::load(&path).unwrap());
    *srv2.udp_fn.write().unwrap() = srv.udp_fn.read().unwrap().clone();
    let resp = srv2.resolve(&build_query("nx.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 3);
    assert_eq!(count_good(&calls), mid);

    // polluted direct retries DoH (listed), unchanged (unlisted)
    let hits = doh_hits.load(Ordering::Relaxed);
    let resp = srv.resolve(&build_query("polluted.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(doh_hits.load(Ordering::Relaxed), hits + 1);
    assert!(resp.windows(16).any(|w| w == V6));
    let hits = doh_hits.load(Ordering::Relaxed);
    let resp = srv.resolve(&build_query("polluted.example.com", 1), "10.0.0.99").unwrap();
    assert!(resp.windows(4).any(|w| w == [1, 2, 3, 4]));
    assert_eq!(doh_hits.load(Ordering::Relaxed), hits);

    // direct CIDR stays direct
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.raw["direct_ip_ranges"] = json!(["1.2.3.0/24"]);
        cfg.save().unwrap();
    }
    srv.reload();
    let hits = doh_hits.load(Ordering::Relaxed);
    let resp = srv.resolve(&build_query("staydirect.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [1, 2, 3, 4]));
    assert_eq!(doh_hits.load(Ordering::Relaxed), hits);
}

fn http_request(port: u16, req: &str) -> (u16, String, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let code: u16 = resp.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    (code, head.to_string(), body.to_string())
}

#[test]
fn test_panel_login_and_hot_reload() {
    let cfg = json!({
        "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
        "panel_password": "testpass",
        "proxy_upstream": "127.0.0.1:9",
        "direct_upstreams": ["127.0.0.1:9"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_panel_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], _s: &str, _t: f64| {
        Ok(build_answer(packet, &[198, 18, 0, 7], 1))
    });
    // Pick a free panel port by rebinding config.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.panel_port = port;
        cfg.panel_listen = "127.0.0.1".to_string();
    }
    let srv2 = srv.clone();
    std::thread::spawn(move || localdns::panel::serve_panel(srv2));
    std::thread::sleep(std::time::Duration::from_millis(200));

    let (code, _, body) = http_request(port, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(code, 200, "health endpoint is reachable without login");
    assert!(body.contains("\"status\":\"ok\""));

    let (code, head, _) = http_request(port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(code, 303);
    assert!(head.contains("Location: /login"));

    let body = "password=wrong";
    let (code, _, _) = http_request(
        port,
        &format!("POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(code, 401);

    let body = "password=testpass";
    let (code, head, _) = http_request(
        port,
        &format!("POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(code, 303);
    assert!(head.contains("HttpOnly"));
    assert!(head.contains("SameSite=Strict"));
    let cookie = head
        .lines()
        .find(|l| l.to_lowercase().starts_with("set-cookie:"))
        .unwrap()
        .split(':')
        .nth(1)
        .unwrap()
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (code, _, body) = http_request(port, &format!("GET / HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"));
    assert_eq!(code, 200);
    assert!(body.contains("状态总览"));
    let csrf = body
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("panel forms carry a CSRF token")
        .to_string();

    // State-changing POSTs without the CSRF token are rejected.
    let form = "rules=blocked.example.com";
    let (code, _, _) = http_request(
        port,
        &format!("POST /lists/block_list HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}", form.len()),
    );
    assert_eq!(code, 403);
    let resp = srv.resolve(&build_query("blocked.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1, "CSRF-rejected POST must not change rules");

    // Hot reload: save block_list via panel, decision changes without restart.
    let form = format!("csrf={csrf}&rules=blocked.example.com");
    let (code, _, _) = http_request(
        port,
        &format!("POST /lists/block_list HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}", form.len()),
    );
    assert_eq!(code, 303);
    let resp = srv.resolve(&build_query("blocked.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 0);

    // Invalid rules are rejected with a clear error and keep the old list.
    let form = format!("csrf={csrf}&rules=regexp%3A%5B");
    let (code, _, body) = http_request(
        port,
        &format!("POST /lists/block_list HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}", form.len()),
    );
    assert_eq!(code, 400);
    assert!(body.contains("block_list"));
    let resp = srv.resolve(&build_query("blocked.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 0, "rejected save keeps previous rules");

    let (code, _, body) = http_request(port, &format!("GET /logs HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"));
    assert_eq!(code, 200);
    assert!(body.contains("blocked.example.com"));

    // Expired sessions no longer authenticate.
    for s in srv.sessions.lock().unwrap().values_mut() {
        s.expires_at = 0.0;
    }
    let (code, head, _) = http_request(port, &format!("GET / HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"));
    assert_eq!(code, 303);
    assert!(head.contains("Location: /login"));
}

#[test]
fn test_parallel_fastest_wins() {
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["slow:1", "fast:2"],
        "direct_upstreams": ["127.0.0.1:9"],
        "upstream_mode": "parallel",
        "socks5": ""
    });
    let path = write_cfg("test_cfg_parallel_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], server: &str, _t: f64| {
        if server.starts_with("slow") {
            std::thread::sleep(std::time::Duration::from_millis(300));
            Ok(build_answer(packet, &[10, 0, 0, 1], 1))
        } else {
            std::thread::sleep(std::time::Duration::from_millis(20));
            Ok(build_answer(packet, &[10, 0, 0, 2], 1))
        }
    });
    let start = std::time::Instant::now();
    let resp = srv.resolve(&build_query("parallel.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 0, 0, 2]), "fastest answer should win");
    assert!(start.elapsed() < std::time::Duration::from_millis(250), "should not wait for slow upstream");
}

#[test]
fn test_google_first_and_ecs() {
    let ordered = order_google_first(&[
        "https://cloudflare-dns.com/dns-query".to_string(),
        "https://dns.google/dns-query".to_string(),
        "https://example.net/dns-query".to_string(),
    ]);
    assert_eq!(ordered[0], "https://dns.google/dns-query");
    assert_eq!(ordered[1], "https://cloudflare-dns.com/dns-query");

    // ECS option bytes: family 2, prefix 32, address 2409:8a30
    let q = build_query("rr1---sn-abc.googlevideo.com", 28);
    let with_ecs = append_ecs(&q, "2409:8a30::/32");
    assert_eq!(u16::from_be_bytes([with_ecs[10], with_ecs[11]]), 1, "ARCOUNT bumped for OPT");
    let expect: [u8; 12] = [0, 8, 0, 8, 0, 2, 32, 0, 0x24, 0x09, 0x8a, 0x30];
    assert!(with_ecs.windows(12).any(|w| w == expect), "ECS option present");
    // Merging into existing OPT keeps ARCOUNT at 1.
    let twice = append_ecs(&with_ecs, "2409:8a30::/32");
    assert_eq!(u16::from_be_bytes([twice[10], twice[11]]), 1);
    // Empty/invalid subnet leaves packet unchanged.
    assert_eq!(append_ecs(&q, ""), q);
    assert_eq!(append_ecs(&q, "not-an-ip"), q);

    // realip resolution tries Google first and sends ECS.
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["127.0.0.1:9"],
        "direct_upstreams": ["127.0.0.1:9"],
        "foreign_doh_urls": ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"],
        "realip_prefer_google": true,
        "ecs_subnet": "2409:8a30::/32",
        "realip_list": ["regexp:^rr?\\d+---sn-.*\\.googlevideo\\.com$"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_ecs_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    {
        let seen = seen.clone();
        *srv.doh_fn.write().unwrap() = Arc::new(move |packet: &[u8], url: &str, _o: &localdns::server::DohOptions, _t: f64| {
            seen.lock().unwrap().push((url.to_string(), packet.to_vec()));
            Ok(build_answer(packet, &V6, 28))
        });
    }
    let resp = srv.resolve(&build_query("rr7---sn-ecs.googlevideo.com", 28), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "https://dns.google/dns-query");
    assert!(seen[0].1.windows(12).any(|w| w == expect), "DoH query carries ECS");
}

#[test]
fn test_min_ttl_floor_and_optimistic_cache() {
    assert_eq!(effective_cache_ttl(5, 60, 600), 60);
    assert_eq!(effective_cache_ttl(900, 60, 600), 600);
    assert_eq!(effective_negative_ttl(30, 60), 60);
    assert_eq!(effective_negative_ttl(9999, 60), 3600);

    // min_ttl floor: answer TTL 1 is cached for ~60s.
    let cache_file = "/tmp/test_cache_minttl_rs.json";
    let _ = std::fs::remove_file(cache_file);
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "min_ttl": 60, "optimistic_cache": true, "stale_ttl": 3600,
        "cache_file": cache_file,
        "socks5": ""
    });
    let path = write_cfg("test_cfg_minttl_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], _s: &str, _t: f64| {
        Ok(build_answer_ttl(packet, &[10, 1, 1, 1], 1, 1))
    });
    let resp = srv.resolve(&build_query("minttl.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);
    srv.save_cache();
    let entries: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(cache_file).unwrap()).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    assert!(entries[0]["expiry"].as_f64().unwrap() > now + 50.0, "TTL floored to min_ttl");

    // Optimistic: stale served immediately while refresh runs in background.
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "min_ttl": 0, "optimistic_cache": true, "stale_ttl": 3600,
        "socks5": ""
    });
    let path = write_cfg("test_cfg_optimistic_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let phase = Arc::new(AtomicUsize::new(0));
    {
        let phase = phase.clone();
        *srv.udp_fn.write().unwrap() = Arc::new(move |packet: &[u8], _s: &str, _t: f64| {
            if phase.load(Ordering::Relaxed) == 0 {
                Ok(build_answer_ttl(packet, &[10, 2, 2, 1], 1, 1))
            } else {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Ok(build_answer_ttl(packet, &[10, 2, 2, 2], 1, 60))
            }
        });
    }
    let resp = srv.resolve(&build_query("optimistic.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 2, 2, 1]));
    std::thread::sleep(std::time::Duration::from_millis(1200));
    phase.store(1, Ordering::Relaxed);
    let start = std::time::Instant::now();
    let resp = srv.resolve(&build_query("optimistic.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 2, 2, 1]), "stale answer served");
    assert!(start.elapsed() < std::time::Duration::from_millis(200), "stale served without waiting");
    std::thread::sleep(std::time::Duration::from_millis(600));
    let resp = srv.resolve(&build_query("optimistic.example.com", 1), "127.0.0.1").unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 2, 2, 2]), "background refresh updated cache");
}

#[test]
fn test_doh_connection_reuse() {
    // Keep-alive stub: counts accepted TCP connections, serves many requests per conn.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let conns = Arc::new(AtomicUsize::new(0));
    let c = conns.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else { continue };
            c.fetch_add(1, Ordering::Relaxed);
            std::thread::spawn(move || loop {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = pos + 4;
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                    .unwrap_or(0);
                while buf.len() < header_end + len {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let resp = build_answer(&buf[header_end..header_end + len], &V6, 28);
                if stream
                    .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", resp.len()).as_bytes())
                    .is_err()
                {
                    return;
                }
                if stream.write_all(&resp).is_err() {
                    return;
                }
            });
        }
    });
    let url = format!("http://127.0.0.1:{port}/dns-query");
    let q = build_query("reuse.example.com", 28);
    let r1 = doh_query(&q, &url, "", 3.0).unwrap();
    let r2 = doh_query(&q, &url, "", 3.0).unwrap();
    assert_eq!(ancount(&r1), 1);
    assert_eq!(ancount(&r2), 1);
    assert_eq!(conns.load(Ordering::Relaxed), 1, "second query reuses pooled connection");
}

fn answer_ttl(resp: &[u8]) -> u32 {
    let (_, _, _, qend) = parse_question(resp).unwrap();
    u32::from_be_bytes([resp[qend + 6], resp[qend + 7], resp[qend + 8], resp[qend + 9]])
}

#[test]
fn test_edns_truncation_and_ttl_aging() {
    let q = build_query("big.example.com", 1);
    assert_eq!(request_udp_limit(&q), 512);
    let mut resp = build_answer(&q, &[1, 2, 3, 4], 1);
    resp.resize(600, 0);
    let out = truncate_udp_response(&q, &resp);
    assert!(out.len() <= 512);
    assert_eq!(u16::from_be_bytes([out[2], out[3]]) & 0x0200, 0x0200, "TC bit set");
    assert_eq!(ancount(&out), 0);

    let q_edns = append_ecs(&q, "203.0.113.0/24");
    assert_eq!(request_udp_limit(&q_edns), 1232);
    let mut resp = build_answer(&q_edns, &[1, 2, 3, 4], 1);
    resp.resize(1000, 0);
    assert_eq!(truncate_udp_response(&q_edns, &resp).len(), 1000, "fits EDNS limit, unchanged");
    resp.resize(2000, 0);
    assert!(truncate_udp_response(&q_edns, &resp).len() <= 1232);

    // TTL aging decrements record TTLs but leaves the OPT flags word alone.
    let mut resp = build_answer_ttl(&q, &[1, 2, 3, 4], 1, 60);
    resp[10..12].copy_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
    let aged = age_response_ttls(&resp, 10.0);
    assert_eq!(answer_ttl(&aged), 50);
    assert_eq!(&aged[aged.len() - 6..aged.len() - 2], &[0, 0, 0x80, 0], "OPT TTL untouched");
}

#[test]
fn test_cache_bound_and_aged_hit() {
    let cache_file = "/tmp/test_cache_bound_rs.json";
    let _ = std::fs::remove_file(cache_file);
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "cache_max_entries": 2,
        "cache_file": cache_file,
        "socks5": ""
    });
    let path = write_cfg("test_cfg_cachebound_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], _s: &str, _t: f64| {
        Ok(build_answer_ttl(packet, &[10, 4, 4, 4], 1, 60))
    });
    for name in ["one.example.com", "two.example.com", "three.example.com"] {
        let resp = srv.resolve(&build_query(name, 1), "127.0.0.1").unwrap();
        assert_eq!(ancount(&resp), 1);
    }
    assert!(srv.cache_len() <= 2, "cache stays within bound, got {}", srv.cache_len());
    srv.save_cache();
    let entries: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(cache_file).unwrap()).unwrap();
    assert!(entries.len() <= 2);

    // Aged hit: a persisted entry stored 10s ago returns TTL 60-10.
    let cache_file = "/tmp/test_cache_aged_rs.json";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let resp = build_answer_ttl(&build_query("age.example.com", 1), &[10, 3, 3, 3], 1, 60);
    let entries = json!([{
        "route": "proxy", "name": "age.example.com", "qtype": 1, "qclass": 1,
        "listed": true, "dnssec_ok": false, "checking_disabled": false,
        "expiry": now + 50.0, "stored_at": now - 10.0, "resp": b64_encode(&resp)
    }]);
    std::fs::write(cache_file, entries.to_string()).unwrap();
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "cache_file": cache_file,
        "socks5": ""
    });
    let path = write_cfg("test_cfg_aged_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let calls = calls.clone();
        *srv.udp_fn.write().unwrap() = Arc::new(move |packet: &[u8], _s: &str, _t: f64| {
            calls.fetch_add(1, Ordering::Relaxed);
            Ok(build_answer(packet, &[9, 9, 9, 9], 1))
        });
    }
    let resp = srv.resolve(&build_query("age.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 0, "served from cache");
    assert!((49..=50).contains(&answer_ttl(&resp)), "TTL aged, got {}", answer_ttl(&resp));
}

#[test]
fn test_query_coalescing() {
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_coalesce_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let calls = calls.clone();
        *srv.udp_fn.write().unwrap() = Arc::new(move |packet: &[u8], _s: &str, _t: f64| {
            calls.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(std::time::Duration::from_millis(250));
            Ok(build_answer(packet, &[10, 5, 5, 5], 1))
        });
    }
    let mut handles = Vec::new();
    for i in 0..8u16 {
        let srv = srv.clone();
        handles.push(std::thread::spawn(move || {
            let mut q = build_query("coalesce.example.com", 1);
            q[0..2].copy_from_slice(&i.to_be_bytes());
            let resp = srv.resolve(&q, "127.0.0.1").unwrap();
            assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), i, "each waiter gets its own ID");
            assert!(resp.windows(4).any(|w| w == [10, 5, 5, 5]));
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1, "duplicate in-flight queries share one upstream fetch");
}

#[test]
fn test_tcp_pipelining_and_ipv6_udp_forward() {
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "tcp_timeout_secs": 2,
        "socks5": ""
    });
    let path = write_cfg("test_cfg_tcp_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], _s: &str, _t: f64| {
        Ok(build_answer(packet, &[10, 6, 6, 6], 1))
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv2 = srv.clone();
    std::thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        handle_tcp_conn(&srv2, conn);
    });
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut wire = Vec::new();
    for i in [7u16, 8] {
        let mut q = build_query("tcp.example.com", 1);
        q[0..2].copy_from_slice(&i.to_be_bytes());
        wire.extend_from_slice(&(q.len() as u16).to_be_bytes());
        wire.extend_from_slice(&q);
    }
    client.write_all(&wire).unwrap();
    for expect in [7u16, 8] {
        let mut hdr = [0u8; 2];
        client.read_exact(&mut hdr).unwrap();
        let n = u16::from_be_bytes(hdr) as usize;
        let mut resp = vec![0u8; n];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), expect);
        assert_eq!(ancount(&resp), 1);
    }

    // IPv6 upstreams get a v6 local bind (live UDP send is blocked in the
    // sandbox, so assert the family selection udp_forward relies on).
    let (target, bind) = udp_target_and_bind("[::1]:53").unwrap();
    assert!(target.is_ipv6());
    assert!(bind.is_ipv6());
    let (target, bind) = udp_target_and_bind("127.0.0.1:53").unwrap();
    assert!(target.is_ipv4());
    assert!(bind.is_ipv4());
}

#[test]
fn test_config_validation_and_upstream_stats() {
    let bad_ecs = write_cfg("test_cfg_bad_ecs_rs.json", json!({"ecs_subnet": "not-an-ip"}));
    assert!(Config::load(&bad_ecs).err().unwrap().contains("ecs_subnet"));
    let bad_port = write_cfg("test_cfg_bad_port_rs.json", json!({"port": 70000}));
    assert!(Config::load(&bad_port).err().unwrap().contains("port"));
    let bad_rule = write_cfg("test_cfg_bad_rule_rs.json", json!({"block_list": ["regexp:["]}));
    assert!(Config::load(&bad_rule).err().unwrap().contains("block_list"));
    let bad_cidr = write_cfg("test_cfg_bad_cidr_rs.json", json!({"direct_ip_ranges": ["999.0.0.0/8"]}));
    assert!(Config::load(&bad_cidr).err().unwrap().contains("direct_ip_ranges"));

    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["good:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_stats_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|packet: &[u8], server: &str, _t: f64| {
        if server.starts_with("bad") {
            Err("boom".to_string())
        } else {
            Ok(build_answer(packet, &[10, 8, 8, 8], 1))
        }
    });
    let resp = srv.resolve(&build_query("stats.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 1);
    let stats = srv.upstream_stats();
    let good = stats.iter().find(|(k, c, _)| k == "proxy" && c == "good:1").expect("proxy stats recorded");
    assert_eq!(good.2.successes, 1);
    assert!(good.2.ewma_latency_ms >= 0.0);

    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["bad:1"],
        "direct_upstreams": ["127.0.0.1:9"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_stats_bad_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    *srv.udp_fn.write().unwrap() = Arc::new(|_packet: &[u8], _s: &str, _t: f64| Err("boom".to_string()));
    let resp = srv.resolve(&build_query("fail.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]) & 0xF, 2, "SERVFAIL");
    let stats = srv.upstream_stats();
    let bad = stats.iter().find(|(k, c, _)| k == "proxy" && c == "bad:1").expect("failure stats recorded");
    assert_eq!(bad.2.failures, 1);
    assert!(bad.2.last_error.contains("boom"));
}

#[test]
fn test_domain_trie_and_cidr_longest_prefix() {
    let mut lines: Vec<String> = (0..5000).map(|i| format!("host{i}.example.com")).collect();
    lines.extend([
        "example.com".to_string(),
        "full:exact.example.net".to_string(),
        "keyword:tracker".to_string(),
        "regexp:^rr\\d+---sn-.*\\.googlevideo\\.com$".to_string(),
    ]);
    let rules = compile_rule_set(&lines);
    assert!(rules.matches("www.example.com"));
    assert!(rules.matches("deep.www.example.com"));
    assert!(!rules.matches("badexample.com"));
    assert!(rules.matches("exact.example.net"));
    assert!(!rules.matches("www.exact.example.net"));
    assert!(rules.matches("cdn.tracker.invalid"));
    assert!(rules.matches("rr12---sn-abc.googlevideo.com"));

    let mut trie = IpTrie::default();
    trie.insert(&Net::parse("10.0.0.0/8").unwrap());
    trie.insert(&Net::parse("10.1.0.0/16").unwrap());
    trie.insert(&Net::parse("2001:db8::/32").unwrap());
    trie.insert(&Net::parse("2001:db8:1::/48").unwrap());
    assert_eq!(trie.longest_prefix(&"10.1.2.3".parse().unwrap()), Some(16));
    assert_eq!(trie.longest_prefix(&"10.2.3.4".parse().unwrap()), Some(8));
    assert_eq!(trie.longest_prefix(&"2001:db8:1::1".parse().unwrap()), Some(48));
    assert_eq!(trie.longest_prefix(&"192.0.2.1".parse().unwrap()), None);
    assert!(Net::parse("10.0.0.0/33").is_none());
}

#[test]
fn test_worker_pool_bounds_concurrency() {
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"], "worker_threads": 2,
        "proxy_upstreams": ["127.0.0.1:9"], "direct_upstreams": ["127.0.0.1:9"], "socks5": ""
    });
    let path = write_cfg("test_cfg_workers_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    assert_eq!(srv.worker_threads(), 2);
    let current = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..6 {
        let current = current.clone();
        let max_seen = max_seen.clone();
        let tx = tx.clone();
        assert!(srv.spawn_worker(move || {
            let now = current.fetch_add(1, Ordering::Relaxed) + 1;
            max_seen.fetch_max(now, Ordering::Relaxed);
            std::thread::sleep(std::time::Duration::from_millis(80));
            current.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(());
        }));
    }
    drop(tx);
    for _ in 0..6 {
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    }
    assert!(max_seen.load(Ordering::Relaxed) <= 2);
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let mut t = s.replace('-', "+").replace('_', "/");
    while t.len() % 4 != 0 {
        t.push('=');
    }
    localdns::util::b64_decode(&t).unwrap()
}

#[test]
fn test_doh_get_and_socks5_auth() {
    // DoH GET stub.
    let doh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let doh_port = doh_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut stream, _) = doh_listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).unwrap();
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).into_owned();
        assert!(head.starts_with("GET /dns-query?dns="), "RFC8484 GET request: {head}");
        let encoded = head.split("dns=").nth(1).unwrap().split_whitespace().next().unwrap();
        let packet = b64url_decode(encoded);
        let resp = build_answer(&packet, &V6, 28);
        let _ = stream.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n", resp.len()).as_bytes(),
        );
        let _ = stream.write_all(&resp);
    });

    // SOCKS5 stub requiring username/password auth, forwarding to the DoH stub.
    let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut client, _) = socks_listener.accept().unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting[0], 5);
        let mut methods = vec![0u8; greeting[1] as usize];
        client.read_exact(&mut methods).unwrap();
        assert!(methods.contains(&2), "client offers username/password auth");
        client.write_all(&[5, 2]).unwrap();
        let mut auth_head = [0u8; 2];
        client.read_exact(&mut auth_head).unwrap();
        assert_eq!(auth_head[0], 1);
        let mut user = vec![0u8; auth_head[1] as usize];
        client.read_exact(&mut user).unwrap();
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).unwrap();
        let mut pass = vec![0u8; plen[0] as usize];
        client.read_exact(&mut pass).unwrap();
        assert_eq!(user, b"user@x");
        assert_eq!(pass, b"p:ss");
        client.write_all(&[1, 0]).unwrap();
        let mut req = [0u8; 4];
        client.read_exact(&mut req).unwrap();
        assert_eq!(&req[..3], &[5, 1, 0]);
        match req[3] {
            1 => {
                let mut rest = [0u8; 6];
                client.read_exact(&mut rest).unwrap();
            }
            3 => {
                let mut len = [0u8; 1];
                client.read_exact(&mut len).unwrap();
                let mut rest = vec![0u8; len[0] as usize + 2];
                client.read_exact(&mut rest).unwrap();
            }
            4 => {
                let mut rest = [0u8; 18];
                client.read_exact(&mut rest).unwrap();
            }
            _ => panic!("unexpected SOCKS address type"),
        }
        let mut target = std::net::TcpStream::connect(("127.0.0.1", doh_port)).unwrap();
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        let mut client_clone = client.try_clone().unwrap();
        let mut target_clone = target.try_clone().unwrap();
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_clone, &mut target_clone);
        });
        let _ = std::io::copy(&mut target, &mut client);
    });

    let options = DohOptions {
        method: DohMethod::Get,
        socks5: format!("127.0.0.1:{socks_port}"),
        socks5_username: "user@x".to_string(),
        socks5_password: "p:ss".to_string(),
    };
    let resp = doh_query_with_options(
        &build_query("get.example.com", 28),
        "http://doh.example/dns-query",
        &options,
        5.0,
    )
    .unwrap();
    assert_eq!(ancount(&resp), 1);
    assert!(resp.windows(16).any(|w| w == V6));
}

#[test]
fn test_dot_dispatch_and_tls() {
    // Dispatch: dot:// direct upstreams go to dot_fn, not udp_fn.
    let cfg = json!({
        "port": 0, "client_ips": ["127.0.0.1"],
        "proxy_upstreams": ["127.0.0.1:9"],
        "direct_upstreams": ["dot://localhost"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_dot_dispatch_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    {
        let seen = seen.clone();
        *srv.dot_fn.write().unwrap() = Arc::new(move |packet: &[u8], server: &str, _t: f64| {
            seen.lock().unwrap().push(server.to_string());
            Ok(build_answer(packet, &[10, 9, 9, 9], 1))
        });
    }
    *srv.udp_fn.write().unwrap() = Arc::new(|_packet: &[u8], _s: &str, _t: f64| Err("udp must not be used".to_string()));
    let resp = srv.resolve(&build_query("dot.example.com", 1), "10.0.0.99").unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 9, 9, 9]));
    assert_eq!(seen.lock().unwrap().as_slice(), ["dot://localhost"]);

    // Real TLS handshake against a local rustls DoT server.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
    );
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_config.alpn_protocols = vec![b"dot".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let mut hdr = [0u8; 2];
        tls.read_exact(&mut hdr).unwrap();
        let n = u16::from_be_bytes(hdr) as usize;
        let mut packet = vec![0u8; n];
        tls.read_exact(&mut packet).unwrap();
        let resp = build_answer(&packet, &[10, 7, 7, 7], 1);
        tls.write_all(&(resp.len() as u16).to_be_bytes()).unwrap();
        tls.write_all(&resp).unwrap();
        tls.flush().unwrap();
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let resp = dot_query_with_root_store(
        &build_query("tls.example.com", 1),
        &format!("dot://localhost:{port}"),
        5.0,
        Arc::new(roots),
    )
    .unwrap();
    assert!(resp.windows(4).any(|w| w == [10, 7, 7, 7]));
}

#[test]
fn test_panel_login_rate_limit() {
    let cfg = json!({
        "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
        "panel_password": "testpass",
        "proxy_upstreams": ["127.0.0.1:9"],
        "direct_upstreams": ["127.0.0.1:9"],
        "socks5": ""
    });
    let path = write_cfg("test_cfg_panel_lock_rs.json", cfg);
    let srv = Server::new(Config::load(&path).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    {
        let mut cfg = srv.cfg.write().unwrap();
        cfg.panel_port = port;
        cfg.panel_listen = "127.0.0.1".to_string();
    }
    let srv2 = srv.clone();
    std::thread::spawn(move || localdns::panel::serve_panel(srv2));
    std::thread::sleep(std::time::Duration::from_millis(200));

    let login = |password: &str| {
        let body = format!("password={password}");
        http_request(
            port,
            &format!(
                "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    };
    for _ in 0..5 {
        assert_eq!(login("wrong").0, 401);
    }
    let (code, _, body) = login("testpass");
    assert_eq!(code, 429, "correct password is rejected while locked");
    assert!(body.contains("10 分钟"));
}

#[test]
fn test_new_config_validation() {
    let bad = write_cfg("test_cfg_bad_workers_rs.json", json!({"worker_threads": 0}));
    assert!(Config::load(&bad).err().unwrap().contains("worker_threads"));
    let bad = write_cfg("test_cfg_bad_doh_method_rs.json", json!({"doh_method": "PUT"}));
    assert!(Config::load(&bad).err().unwrap().contains("doh_method"));
    let bad = write_cfg("test_cfg_bad_socks_auth_rs.json", json!({"socks5_password": "x"}));
    assert!(Config::load(&bad).err().unwrap().contains("socks5_password"));
    let bad = write_cfg("test_cfg_bad_dot_rs.json", json!({"direct_upstreams": ["dot://host/path"]}));
    assert!(Config::load(&bad).err().unwrap().contains("direct_upstreams"));
    let good = write_cfg(
        "test_cfg_good_new_rs.json",
        json!({"worker_threads": 8, "doh_method": "GET", "direct_upstreams": ["dot://dns.alidns.com"]}),
    );
    let cfg = Config::load(&good).unwrap();
    assert_eq!(cfg.worker_threads, 8);
    assert_eq!(cfg.doh_method, "GET");
}
