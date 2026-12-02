use crate::dns::ecs_option;
use crate::rules::{compile_rule_set, match_any, Rule, RuleSet};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const LIST_DEFS: &[(&str, &str)] = &[
    ("direct_list", "直连名单"),
    ("block_list", "拦截名单"),
    ("proxy_list", "代理名单"),
    ("realip_list", "代理真实IP名单"),
    ("ddns_list", "DDNS名单"),
    ("pcdn_list", "PCDN名单"),
    ("pcdn_ipv4_rules", "PCDN IPv4规则"),
    ("pcdn_ipv6_rules", "PCDN IPv6规则"),
    ("client_ips", "客户端名单"),
    ("direct_ip_ranges", "直连IP段"),
    ("foreign_ip_ranges", "国外IP段"),
    ("redirects", "重定向"),
];

pub const FEATURE_DEFS: &[(&str, &str)] = &[
    ("request_block", "请求屏蔽"),
    ("ad_block", "广告屏蔽"),
    ("block_aaaa", "IPv6屏蔽"),
    ("type_block", "类型屏蔽"),
    ("cache", "核心缓存"),
    ("serve_stale", "过期缓存"),
    ("listed_proxy_only", "仅名单客户端走代理"),
    ("fakeip", "FakeIP"),
];

#[derive(Clone, Copy)]
pub struct Features {
    pub request_block: bool,
    pub ad_block: bool,
    pub block_aaaa: bool,
    pub type_block: bool,
    pub cache: bool,
    pub serve_stale: bool,
    pub listed_proxy_only: bool,
    pub fakeip: bool,
}

impl Features {
    pub fn get(&self, key: &str) -> bool {
        match key {
            "request_block" => self.request_block,
            "ad_block" => self.ad_block,
            "block_aaaa" => self.block_aaaa,
            "type_block" => self.type_block,
            "cache" => self.cache,
            "serve_stale" => self.serve_stale,
            "listed_proxy_only" => self.listed_proxy_only,
            "fakeip" => self.fakeip,
            _ => false,
        }
    }
}

/// Minimal CIDR network (v4 or v6).
#[derive(Clone)]
pub struct Net {
    addr: u128,
    prefix: u32,
    v6: bool,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (ip_s, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u32>().ok()?),
            None => (s, u32::MAX),
        };
        let ip: IpAddr = ip_s.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix != u32::MAX && prefix > 32 {
                    return None;
                }
                let prefix = if prefix == u32::MAX { 32 } else { prefix };
                Some(Net { addr: u32::from(v4) as u128, prefix, v6: false })
            }
            IpAddr::V6(v6) => {
                if prefix != u32::MAX && prefix > 128 {
                    return None;
                }
                let prefix = if prefix == u32::MAX { 128 } else { prefix };
                Some(Net { addr: u128::from(v6), prefix, v6: true })
            }
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        let (v, bits) = match ip {
            IpAddr::V4(v4) => {
                if self.v6 {
                    return false;
                }
                (u32::from(*v4) as u128, 32u32)
            }
            IpAddr::V6(v6) => {
                if !self.v6 {
                    return false;
                }
                (u128::from(*v6), 128u32)
            }
        };
        if self.prefix == 0 {
            return true;
        }
        let shift = bits - self.prefix;
        (v >> shift) == (self.addr >> shift)
    }
}

#[derive(Clone, Default)]
struct IpNode {
    child: [Option<usize>; 2],
    prefix: Option<u32>,
}

/// Dual-stack binary radix trie for CIDR longest-prefix matching.
#[derive(Clone)]
pub struct IpTrie {
    v4: Vec<IpNode>,
    v6: Vec<IpNode>,
    len: usize,
}

impl Default for IpTrie {
    fn default() -> Self {
        IpTrie { v4: vec![IpNode::default()], v6: vec![IpNode::default()], len: 0 }
    }
}

impl IpTrie {
    pub fn from_lines(lines: &[String]) -> IpTrie {
        let mut trie = IpTrie::default();
        for line in lines {
            if let Some(net) = Net::parse(line) {
                trie.insert(&net);
            }
        }
        trie
    }

    pub fn insert(&mut self, net: &Net) {
        let (nodes, bits) = if net.v6 { (&mut self.v6, 128u32) } else { (&mut self.v4, 32u32) };
        let mut idx = 0usize;
        for depth in 0..net.prefix {
            let bit = ((net.addr >> (bits - 1 - depth)) & 1) as usize;
            if nodes[idx].child[bit].is_none() {
                nodes.push(IpNode::default());
                nodes[idx].child[bit] = Some(nodes.len() - 1);
            }
            idx = nodes[idx].child[bit].unwrap();
        }
        if nodes[idx].prefix.is_none() {
            self.len += 1;
        }
        nodes[idx].prefix = Some(net.prefix);
    }

    pub fn longest_prefix(&self, ip: &IpAddr) -> Option<u32> {
        let (nodes, value, bits) = match ip {
            IpAddr::V4(v4) => (&self.v4, u32::from(*v4) as u128, 32u32),
            IpAddr::V6(v6) => (&self.v6, u128::from(*v6), 128u32),
        };
        let mut idx = 0usize;
        let mut best = nodes[idx].prefix;
        for depth in 0..bits {
            let bit = ((value >> (bits - 1 - depth)) & 1) as usize;
            let Some(next) = nodes[idx].child[bit] else {
                break;
            };
            idx = next;
            if nodes[idx].prefix.is_some() {
                best = nodes[idx].prefix;
            }
        }
        best
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.longest_prefix(ip).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

fn as_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).filter(|s| !s.is_empty()).collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
        _ => Vec::new(),
    }
}

fn valid_host_port(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.contains(char::is_whitespace) || s.contains('/') {
        return false;
    }
    if s.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    let Some((host, port)) = s.rsplit_once(':') else { return false };
    !host.is_empty() && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

/// Plain UDP upstreams are host:port. DoT upstreams use dot://host[:port]
/// (port defaults to 853); userinfo, paths and queries are not accepted.
pub fn parse_dot_upstream(s: &str) -> Option<(String, u16)> {
    let rest = s.trim().strip_prefix("dot://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) || rest.contains(char::is_whitespace) {
        return None;
    }
    if let Some(stripped) = rest.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if tail.is_empty() {
            853
        } else {
            tail.strip_prefix(':')?.parse::<u16>().ok()?
        };
        return (port > 0).then(|| (host.to_string(), port));
    }
    if rest.parse::<IpAddr>().is_ok() {
        return Some((rest.to_string(), 853));
    }
    if let Some((host, port)) = rest.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        return (port > 0).then(|| (host.to_string(), port));
    }
    (!rest.is_empty()).then(|| (rest.to_string(), 853))
}

fn valid_upstream_entry(s: &str) -> bool {
    if s.trim().starts_with("dot://") {
        parse_dot_upstream(s).is_some()
    } else {
        valid_host_port(s)
    }
}

fn valid_listen_host(s: &str) -> bool {
    let s = s.trim();
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Hostnames are accepted, but an all-numeric dotted string that is not a
    // valid IP (e.g. 999.1.1.1) is almost certainly a typo.
    if s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return false;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn validate_rules(key: &str, lines: &[String]) -> Result<(), String> {
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if Rule::new(line).is_none() {
            return Err(format!("config {key}[{i}] is not a valid rule: {line}"));
        }
    }
    Ok(())
}

/// Validate a config JSON value, returning a clear, field-specific error.
pub fn validate_value(c: &Value) -> Result<(), String> {
    let obj = c.as_object().ok_or("config root must be a JSON object")?;
    let get = |k: &str| obj.get(k);

    for k in ["port", "panel_port"] {
        if let Some(v) = get(k) {
            match v.as_u64() {
                Some(n) if n <= 65535 => {}
                _ => return Err(format!("config {k} must be an integer between 0 and 65535")),
            }
        }
    }
    for k in ["listen", "panel_listen"] {
        if let Some(v) = get(k) {
            let s = v.as_str().ok_or(format!("config {k} must be a string"))?;
            if !valid_listen_host(s) {
                return Err(format!("config {k} is not a valid IP address or hostname: {s}"));
            }
        }
    }
    for k in [
        "panel_password",
        "socks5",
        "socks5_username",
        "socks5_password",
        "ecs_subnet",
        "cache_file",
        "upstream_mode",
        "doh_method",
        "dot_ca_file",
    ] {
        if let Some(v) = get(k) {
            if !v.is_string() {
                return Err(format!("config {k} must be a string"));
            }
        }
    }
    if let Some(s) = get("socks5").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() && !valid_host_port(s) {
            return Err(format!("config socks5 must be host:port: {s}"));
        }
    }
    if let Some(s) = get("ecs_subnet").and_then(|v| v.as_str()) {
        if !s.trim().is_empty() && ecs_option(s).is_none() {
            return Err(format!("config ecs_subnet is not a valid subnet: {s}"));
        }
    }
    if let Some(m) = get("upstream_mode").and_then(|v| v.as_str()) {
        if !matches!(m.to_lowercase().as_str(), "failover" | "parallel") {
            return Err(format!("config upstream_mode must be \"failover\" or \"parallel\": {m}"));
        }
    }
    if let Some(m) = get("doh_method").and_then(|v| v.as_str()) {
        if !matches!(m.to_uppercase().as_str(), "POST" | "GET") {
            return Err(format!("config doh_method must be \"POST\" or \"GET\": {m}"));
        }
    }
    if let Some(v) = get("worker_threads") {
        match v.as_u64() {
            Some(n) if (1..=1024).contains(&n) => {}
            _ => return Err("config worker_threads must be an integer between 1 and 1024".to_string()),
        }
    }
    let socks_user = get("socks5_username").and_then(|v| v.as_str()).unwrap_or("");
    let socks_pass = get("socks5_password").and_then(|v| v.as_str()).unwrap_or("");
    if socks_user.len() > 255 || socks_pass.len() > 255 {
        return Err("config socks5_username and socks5_password must be at most 255 bytes".to_string());
    }
    if !socks_pass.is_empty() && socks_user.is_empty() {
        return Err("config socks5_password requires socks5_username".to_string());
    }
    for (k, max) in [("upstream_timeout", 60.0), ("tcp_timeout_secs", 120.0)] {
        if let Some(v) = get(k) {
            match v.as_f64() {
                Some(n) if n.is_finite() && n > 0.0 && n <= max => {}
                _ => return Err(format!("config {k} must be a number between 0 and {max}")),
            }
        }
    }
    for k in ["cache_max_ttl", "min_ttl", "stale_ttl"] {
        if let Some(v) = get(k) {
            if v.as_u64().is_none() {
                return Err(format!("config {k} must be a non-negative integer"));
            }
        }
    }
    if let Some(v) = get("cache_max_entries") {
        match v.as_u64() {
            Some(n) if n <= 1_000_000 => {}
            _ => return Err("config cache_max_entries must be an integer between 0 and 1000000".to_string()),
        }
    }
    if let Some(v) = get("panel_session_ttl_secs") {
        match v.as_u64() {
            Some(n) if (60..=604_800).contains(&n) => {}
            _ => return Err("config panel_session_ttl_secs must be an integer between 60 and 604800".to_string()),
        }
    }
    for k in ["optimistic_cache", "realip_prefer_google", "block_aaaa"] {
        if let Some(v) = get(k) {
            if !v.is_boolean() {
                return Err(format!("config {k} must be a boolean"));
            }
        }
    }
    if let Some(f) = get("features") {
        let f = f.as_object().ok_or("config features must be an object")?;
        for (k, _) in FEATURE_DEFS {
            if let Some(v) = f.get(*k) {
                if !v.is_boolean() {
                    return Err(format!("config features.{k} must be a boolean"));
                }
            }
        }
    }

    // Upstream lists.
    for k in ["proxy_upstreams", "direct_upstreams"] {
        if let Some(v) = get(k) {
            if let Some(arr) = v.as_array() {
                for (i, item) in arr.iter().enumerate() {
                    if !item.is_string() {
                        return Err(format!("config {k}[{i}] must be a string"));
                    }
                }
            } else if !v.is_string() {
                return Err(format!("config {k} must be a string or an array of strings"));
            }
            for item in as_list(Some(v)) {
                if !valid_upstream_entry(&item) {
                    return Err(format!("config {k} entry must be host:port or dot://host[:port]: {item}"));
                }
            }
        }
    }
    if let Some(v) = get("proxy_upstream") {
        let s = v.as_str().ok_or("config proxy_upstream must be a string")?;
        if !s.is_empty() && !valid_upstream_entry(s) {
            return Err(format!("config proxy_upstream must be host:port or dot://host[:port]: {s}"));
        }
    }
    for k in ["foreign_doh_urls", "foreign_doh_url"] {
        if let Some(v) = get(k) {
            if let Some(arr) = v.as_array() {
                for (i, item) in arr.iter().enumerate() {
                    if !item.is_string() {
                        return Err(format!("config {k}[{i}] must be a string"));
                    }
                }
            } else if !v.is_string() {
                return Err(format!("config {k} must be a string or an array of strings"));
            }
            for item in as_list(Some(v)) {
                let host = item
                    .strip_prefix("https://")
                    .or_else(|| item.strip_prefix("http://"))
                    .map(|rest| rest.split('/').next().unwrap_or(""));
                match host {
                    Some(h) if !h.is_empty() => {}
                    _ => return Err(format!("config {k} entry must be an http(s) URL: {item}")),
                }
            }
        }
    }

    // Lists: arrays of strings, with per-list semantic checks.
    let mut list_lines: HashMap<String, Vec<String>> = HashMap::new();
    for (key, _) in LIST_DEFS {
        if let Some(v) = get(key) {
            let arr = v.as_array().ok_or(format!("config {key} must be an array of strings"))?;
            let mut lines = Vec::new();
            for (i, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or(format!("config {key}[{i}] must be a string"))?;
                lines.push(s.to_string());
            }
            list_lines.insert(key.to_string(), lines);
        }
    }
    for legacy in ["realip_rules", "aaaa_only_rules"] {
        if let Some(v) = get(legacy) {
            let arr = v.as_array().ok_or(format!("config {legacy} must be an array of strings"))?;
            let lines: Vec<String> = arr
                .iter()
                .enumerate()
                .map(|(i, item)| item.as_str().map(|s| s.to_string()).ok_or(format!("config {legacy}[{i}] must be a string")))
                .collect::<Result<_, _>>()?;
            validate_rules(legacy, &lines)?;
        }
    }
    for (key, _) in LIST_DEFS {
        let Some(lines) = list_lines.get(*key) else { continue };
        match *key {
            "client_ips" => {
                for (i, line) in lines.iter().enumerate() {
                    if line.trim().parse::<IpAddr>().is_err() {
                        return Err(format!("config client_ips[{i}] is not a valid IP address: {line}"));
                    }
                }
            }
            "direct_ip_ranges" | "foreign_ip_ranges" => {
                for (i, line) in lines.iter().enumerate() {
                    if !line.trim().is_empty() && Net::parse(line).is_none() {
                        return Err(format!("config {key}[{i}] is not a valid IP range: {line}"));
                    }
                }
            }
            "redirects" => {
                for (i, line) in lines.iter().enumerate() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() < 2 || parts[1].parse::<IpAddr>().is_err() {
                        return Err(format!("config redirects[{i}] must be \"domain IP\": {line}"));
                    }
                }
            }
            _ => validate_rules(key, lines)?,
        }
    }
    for legacy in ["direct_cidrs", "foreign_cidrs"] {
        if let Some(v) = get(legacy) {
            for item in as_list(Some(v)) {
                if Net::parse(&item).is_none() {
                    return Err(format!("config {legacy} entry is not a valid IP range: {item}"));
                }
            }
        }
    }

    if let Some(subs) = get("subscriptions") {
        let subs = subs.as_array().ok_or("config subscriptions must be an array")?;
        for (i, sub) in subs.iter().enumerate() {
            let sub = sub.as_object().ok_or(format!("config subscriptions[{i}] must be an object"))?;
            for k in ["name", "url", "last_update"] {
                if let Some(v) = sub.get(k) {
                    if !v.is_string() {
                        return Err(format!("config subscriptions[{i}].{k} must be a string"));
                    }
                }
            }
            if let Some(url) = sub.get("url").and_then(|v| v.as_str()) {
                if !url.is_empty() && !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err(format!("config subscriptions[{i}].url must be an http(s) URL: {url}"));
                }
            }
            for k in ["enabled", "auto_update"] {
                if let Some(v) = sub.get(k) {
                    if !v.is_boolean() {
                        return Err(format!("config subscriptions[{i}].{k} must be a boolean"));
                    }
                }
            }
            if let Some(rules) = sub.get("rules") {
                let arr = rules.as_array().ok_or(format!("config subscriptions[{i}].rules must be an array of strings"))?;
                let lines: Vec<String> = arr
                    .iter()
                    .enumerate()
                    .map(|(j, item)| item.as_str().map(|s| s.to_string()).ok_or(format!("config subscriptions[{i}].rules[{j}] must be a string")))
                    .collect::<Result<_, _>>()?;
                validate_rules(&format!("subscriptions[{i}].rules"), &lines)?;
            }
        }
    }
    Ok(())
}

pub struct Config {
    pub path: String,
    pub raw: Value,
    pub listen: String,
    pub port: u16,
    pub panel_listen: String,
    pub panel_port: u16,
    pub client_ips: HashSet<String>,
    pub panel_password: String,
    pub proxy_upstreams: Vec<String>,
    pub direct_upstreams: Vec<String>,
    pub doh_urls: Vec<String>,
    pub doh_method: String,
    pub socks5: String,
    pub socks5_username: String,
    pub socks5_password: String,
    pub dot_ca_file: String,
    pub worker_threads: usize,
    pub timeout: f64,
    pub upstream_mode: String,
    pub realip_prefer_google: bool,
    pub ecs_subnet: String,
    pub cache_max_ttl: u32,
    pub min_ttl: u32,
    pub optimistic_cache: bool,
    pub stale_ttl: u32,
    pub cache_file: String,
    pub cache_max_entries: usize,
    pub panel_session_ttl_secs: u64,
    pub tcp_timeout_secs: f64,
    pub lists: HashMap<String, Vec<String>>,
    pub rules: HashMap<String, RuleSet>,
    pub legacy_aaaa_only: RuleSet,
    pub features: Features,
    pub direct_nets: IpTrie,
    pub foreign_nets: IpTrie,
    pub redirect_map: HashMap<String, String>,
    pub sub_rules: RuleSet,
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let c: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Config::from_value(path.to_string(), c)
    }

    pub fn from_value(path: String, c: Value) -> Result<Config, String> {
        validate_value(&c)?;
        let get = |k: &str| c.get(k);
        let mut lists: HashMap<String, Vec<String>> = HashMap::new();
        let mut rules: HashMap<String, RuleSet> = HashMap::new();
        for (key, _) in LIST_DEFS {
            let mut lines = str_list(get(key));
            if *key == "realip_list" && lines.is_empty() {
                lines = str_list(get("realip_rules"));
            }
            if *key == "direct_ip_ranges" && lines.is_empty() {
                lines = str_list(get("direct_cidrs"));
            }
            if *key == "foreign_ip_ranges" && lines.is_empty() {
                lines = str_list(get("foreign_cidrs"));
            }
            if !["client_ips", "direct_ip_ranges", "foreign_ip_ranges", "redirects"].contains(key) {
                rules.insert(key.to_string(), compile_rule_set(&lines));
            }
            lists.insert(key.to_string(), lines);
        }
        let feat = get("features");
        let fget = |k: &str, d: bool| feat.and_then(|f| f.get(k)).and_then(|v| v.as_bool()).unwrap_or(d);
        let features = Features {
            request_block: fget("request_block", true),
            ad_block: fget("ad_block", true),
            block_aaaa: fget("block_aaaa", get("block_aaaa").and_then(|v| v.as_bool()).unwrap_or(false)),
            type_block: fget("type_block", false),
            cache: fget("cache", true),
            serve_stale: fget("serve_stale", false),
            listed_proxy_only: fget("listed_proxy_only", true),
            fakeip: fget("fakeip", true),
        };
        let direct_nets = IpTrie::from_lines(&lists["direct_ip_ranges"]);
        let foreign_nets = IpTrie::from_lines(&lists["foreign_ip_ranges"]);
        let mut redirect_map = HashMap::new();
        for ln in &lists["redirects"] {
            let parts: Vec<&str> = ln.split_whitespace().collect();
            if parts.len() >= 2 {
                redirect_map.insert(parts[0].to_lowercase(), parts[1].to_string());
            }
        }
        let mut sub_lines = Vec::new();
        if let Some(subs) = get("subscriptions").and_then(|v| v.as_array()) {
            for sub in subs {
                if sub.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) {
                    sub_lines.extend(str_list(sub.get("rules")));
                }
            }
        }
        let sub_rules = compile_rule_set(&sub_lines);
        Ok(Config {
            path,
            listen: get("listen").and_then(|v| v.as_str()).unwrap_or("0.0.0.0").to_string(),
            port: get("port").and_then(|v| v.as_u64()).unwrap_or(5353) as u16,
            panel_listen: get("panel_listen").and_then(|v| v.as_str()).unwrap_or("0.0.0.0").to_string(),
            panel_port: get("panel_port").and_then(|v| v.as_u64()).unwrap_or(9099) as u16,
            client_ips: str_list(get("client_ips")).into_iter().collect(),
            panel_password: get("panel_password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            proxy_upstreams: as_list(get("proxy_upstreams").or_else(|| get("proxy_upstream"))),
            direct_upstreams: as_list(get("direct_upstreams")),
            doh_urls: as_list(get("foreign_doh_urls").or_else(|| get("foreign_doh_url"))),
            doh_method: {
                let m = get("doh_method").and_then(|v| v.as_str()).unwrap_or("POST").to_uppercase();
                if m == "GET" { "GET".to_string() } else { "POST".to_string() }
            },
            socks5: get("socks5").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            socks5_username: get("socks5_username").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            socks5_password: get("socks5_password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            dot_ca_file: get("dot_ca_file").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
            worker_threads: get("worker_threads").and_then(|v| v.as_u64()).unwrap_or(64).clamp(1, 1024) as usize,
            timeout: get("upstream_timeout").and_then(|v| v.as_f64()).unwrap_or(3.0),
            upstream_mode: {
                let m = get("upstream_mode").and_then(|v| v.as_str()).unwrap_or("failover").to_lowercase();
                if m == "parallel" { "parallel".to_string() } else { "failover".to_string() }
            },
            realip_prefer_google: get("realip_prefer_google").and_then(|v| v.as_bool()).unwrap_or(true),
            ecs_subnet: get("ecs_subnet").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
            cache_max_ttl: get("cache_max_ttl").and_then(|v| v.as_u64()).unwrap_or(600) as u32,
            min_ttl: (get("min_ttl").and_then(|v| v.as_u64()).unwrap_or(60) as u32).min(300),
            optimistic_cache: get("optimistic_cache").and_then(|v| v.as_bool()).unwrap_or(true),
            stale_ttl: get("stale_ttl").and_then(|v| v.as_u64()).unwrap_or(3600) as u32,
            cache_file: get("cache_file").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            cache_max_entries: get("cache_max_entries").and_then(|v| v.as_u64()).unwrap_or(10_000) as usize,
            panel_session_ttl_secs: get("panel_session_ttl_secs").and_then(|v| v.as_u64()).unwrap_or(43_200),
            tcp_timeout_secs: get("tcp_timeout_secs").and_then(|v| v.as_f64()).unwrap_or(10.0),
            lists,
            rules,
            legacy_aaaa_only: compile_rule_set(&str_list(get("aaaa_only_rules"))),
            features,
            direct_nets,
            foreign_nets,
            redirect_map,
            sub_rules,
            raw: c,
        })
    }

    pub fn save(&self) -> Result<(), String> {
        let tmp = format!("{}.tmp", self.path);
        let text = serde_json::to_string_pretty(&self.raw).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    fn rules_of(&self, key: &str) -> &RuleSet {
        static EMPTY: std::sync::OnceLock<RuleSet> = std::sync::OnceLock::new();
        self.rules.get(key).unwrap_or_else(|| EMPTY.get_or_init(RuleSet::default))
    }

    pub fn pcdn_ipv4_hit(&self, qname: &str) -> bool {
        if !self.rules_of("pcdn_list").is_empty() {
            match_any(self.rules_of("pcdn_list"), qname) && match_any(self.rules_of("pcdn_ipv4_rules"), qname)
        } else {
            match_any(&self.legacy_aaaa_only, qname)
        }
    }

    pub fn pcdn_ipv6_hit(&self, qname: &str) -> bool {
        if !self.rules_of("pcdn_list").is_empty() {
            match_any(self.rules_of("pcdn_list"), qname) && match_any(self.rules_of("pcdn_ipv6_rules"), qname)
        } else {
            false
        }
    }

    /// Returns (route, matched_list_label). route: realip|proxy|direct|block
    pub fn decide(&self, client_ip: &str, qname: &str) -> (&'static str, &'static str) {
        let f = &self.features;
        if f.request_block && match_any(self.rules_of("block_list"), qname) {
            return ("block", "拦截名单");
        }
        if f.request_block && f.ad_block && match_any(&self.sub_rules, qname) {
            return ("block", "广告拦截");
        }
        if match_any(self.rules_of("direct_list"), qname) {
            return ("direct", "直连名单");
        }
        if match_any(self.rules_of("ddns_list"), qname) {
            return ("direct", "DDNS名单");
        }
        if match_any(self.rules_of("proxy_list"), qname) {
            return ("proxy", "代理名单");
        }
        if match_any(self.rules_of("realip_list"), qname) {
            return ("realip", "代理真实IP名单");
        }
        let listed = self.client_ips.contains(client_ip) || !f.listed_proxy_only;
        if listed {
            ("proxy", "名单客户端")
        } else {
            ("direct", "非名单客户端")
        }
    }
}
