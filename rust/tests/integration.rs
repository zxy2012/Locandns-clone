//! Integration tests with stub upstreams (no external network).
use localdns::dns::{ancount, append_ecs, effective_cache_ttl, effective_negative_ttl, parse_question};
use localdns::server::{doh_query, order_google_first};
use localdns::rules::Rule;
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

    // Hot reload: save block_list via panel, decision changes without restart.
    let form = "rules=blocked.example.com";
    let (code, _, _) = http_request(
        port,
        &format!("POST /lists/block_list HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}", form.len()),
    );
    assert_eq!(code, 303);
    let resp = srv.resolve(&build_query("blocked.example.com", 1), "127.0.0.1").unwrap();
    assert_eq!(ancount(&resp), 0);
    let (code, _, body) = http_request(port, &format!("GET /logs HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n"));
    assert_eq!(code, 200);
    assert!(body.contains("blocked.example.com"));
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
        *srv.doh_fn.write().unwrap() = Arc::new(move |packet: &[u8], url: &str, _s: &str, _t: f64| {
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
