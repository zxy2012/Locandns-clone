use crate::rules::{compile_rules, match_any, Rule};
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
                let prefix = if prefix == u32::MAX { 32 } else { prefix.min(32) };
                Some(Net { addr: u32::from(v4) as u128, prefix, v6: false })
            }
            IpAddr::V6(v6) => {
                let prefix = if prefix == u32::MAX { 128 } else { prefix.min(128) };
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
    pub socks5: String,
    pub timeout: f64,
    pub upstream_mode: String,
    pub realip_prefer_google: bool,
    pub ecs_subnet: String,
    pub cache_max_ttl: u32,
    pub min_ttl: u32,
    pub optimistic_cache: bool,
    pub stale_ttl: u32,
    pub cache_file: String,
    pub lists: HashMap<String, Vec<String>>,
    pub rules: HashMap<String, Vec<Rule>>,
    pub legacy_aaaa_only: Vec<Rule>,
    pub features: Features,
    pub direct_nets: Vec<Net>,
    pub foreign_nets: Vec<Net>,
    pub redirect_map: HashMap<String, String>,
    pub sub_rules: Vec<Rule>,
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let c: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(Config::from_value(path.to_string(), c))
    }

    pub fn from_value(path: String, c: Value) -> Config {
        let get = |k: &str| c.get(k);
        let mut lists: HashMap<String, Vec<String>> = HashMap::new();
        let mut rules: HashMap<String, Vec<Rule>> = HashMap::new();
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
                rules.insert(key.to_string(), compile_rules(&lines));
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
        };
        let direct_nets = lists["direct_ip_ranges"].iter().filter_map(|s| Net::parse(s)).collect();
        let foreign_nets = lists["foreign_ip_ranges"].iter().filter_map(|s| Net::parse(s)).collect();
        let mut redirect_map = HashMap::new();
        for ln in &lists["redirects"] {
            let parts: Vec<&str> = ln.split_whitespace().collect();
            if parts.len() >= 2 {
                redirect_map.insert(parts[0].to_lowercase(), parts[1].to_string());
            }
        }
        let mut sub_rules = Vec::new();
        if let Some(subs) = get("subscriptions").and_then(|v| v.as_array()) {
            for sub in subs {
                if sub.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) {
                    sub_rules.extend(compile_rules(&str_list(sub.get("rules"))));
                }
            }
        }
        Config {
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
            socks5: get("socks5").and_then(|v| v.as_str()).unwrap_or("").to_string(),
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
            lists,
            rules,
            legacy_aaaa_only: compile_rules(&str_list(get("aaaa_only_rules"))),
            features,
            direct_nets,
            foreign_nets,
            redirect_map,
            sub_rules,
            raw: c,
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let tmp = format!("{}.tmp", self.path);
        let text = serde_json::to_string_pretty(&self.raw).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    fn rules_of(&self, key: &str) -> &[Rule] {
        self.rules.get(key).map(|v| v.as_slice()).unwrap_or(&[])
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
