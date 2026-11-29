use regex::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};

pub enum Rule {
    Regexp(Regex),
    Full(String),
    Keyword(String),
    Suffix(String),
}

impl Rule {
    pub fn new(raw: &str) -> Option<Rule> {
        let raw = raw.trim();
        if let Some(p) = raw.strip_prefix("regexp:") {
            let re = RegexBuilder::new(p).case_insensitive(true).build().ok()?;
            Some(Rule::Regexp(re))
        } else if let Some(p) = raw.strip_prefix("full:") {
            Some(Rule::Full(p.to_lowercase()))
        } else if let Some(p) = raw.strip_prefix("keyword:") {
            Some(Rule::Keyword(p.to_lowercase()))
        } else {
            Some(Rule::Suffix(raw.to_lowercase().trim_start_matches('.').to_string()))
        }
    }

    pub fn matches(&self, name: &str) -> bool {
        match self {
            Rule::Regexp(re) => re.is_match(name),
            Rule::Full(p) => name == p,
            Rule::Keyword(p) => name.contains(p.as_str()),
            Rule::Suffix(p) => name == p || name.ends_with(&format!(".{p}")),
        }
    }
}

#[derive(Default)]
struct DomainNode {
    children: HashMap<String, DomainNode>,
    terminal: bool,
}

/// Reversed-label domain trie for suffix rules. Matching walks labels from
/// the TLD inward, so cost depends on the queried name's label count rather
/// than the number of suffix rules.
#[derive(Default)]
struct DomainTrie {
    root: DomainNode,
    len: usize,
}

impl DomainTrie {
    fn insert(&mut self, domain: &str) {
        let domain = domain.trim().trim_matches('.').to_lowercase();
        if domain.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in domain.rsplit('.') {
            if label.is_empty() {
                return;
            }
            node = node.children.entry(label.to_string()).or_default();
        }
        if !node.terminal {
            node.terminal = true;
            self.len += 1;
        }
    }

    fn matches(&self, name: &str) -> bool {
        let name = name.trim().trim_matches('.').to_lowercase();
        if name.is_empty() {
            return false;
        }
        let mut node = &self.root;
        for label in name.rsplit('.') {
            let Some(next) = node.children.get(label) else {
                return false;
            };
            node = next;
            if node.terminal {
                return true;
            }
        }
        false
    }
}

/// Compiled rule set. Plain suffix domains use the domain trie, `full:`
/// rules use a hash set, and only `regexp:` rules retain regex matching.
/// `keyword:` remains a small substring list because it is inherently a
/// substring predicate rather than a domain-suffix predicate.
#[derive(Default)]
pub struct RuleSet {
    suffixes: DomainTrie,
    full: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    len: usize,
}

impl RuleSet {
    pub fn compile(lines: &[String]) -> RuleSet {
        let mut out = RuleSet::default();
        for raw in lines {
            let raw = raw.trim();
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            if let Some(pattern) = raw.strip_prefix("regexp:") {
                if let Ok(re) = RegexBuilder::new(pattern).case_insensitive(true).build() {
                    out.regexes.push(re);
                    out.len += 1;
                }
            } else if let Some(domain) = raw.strip_prefix("full:") {
                let domain = domain.trim().trim_matches('.').to_lowercase();
                if !domain.is_empty() && out.full.insert(domain) {
                    out.len += 1;
                }
            } else if let Some(keyword) = raw.strip_prefix("keyword:") {
                let keyword = keyword.to_lowercase();
                if !keyword.is_empty() {
                    out.keywords.push(keyword);
                    out.len += 1;
                }
            } else {
                let before = out.suffixes.len;
                out.suffixes.insert(raw);
                if out.suffixes.len > before {
                    out.len += 1;
                }
            }
        }
        out
    }

    pub fn matches(&self, name: &str) -> bool {
        let normalized = name.trim().trim_matches('.').to_lowercase();
        if normalized.is_empty() {
            return false;
        }
        self.full.contains(&normalized)
            || self.suffixes.matches(&normalized)
            || self.keywords.iter().any(|k| normalized.contains(k.as_str()))
            || self.regexes.iter().any(|re| re.is_match(&normalized))
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

pub fn compile_rules(lines: &[String]) -> Vec<Rule> {
    let mut out = Vec::new();
    for ln in lines {
        let ln = ln.trim();
        if ln.is_empty() || ln.starts_with('#') {
            continue;
        }
        if let Some(r) = Rule::new(ln) {
            out.push(r);
        }
    }
    out
}

pub fn compile_rule_set(lines: &[String]) -> RuleSet {
    RuleSet::compile(lines)
}

pub fn match_any(rules: &RuleSet, name: &str) -> bool {
    rules.matches(name)
}

/// Parse ad-block / hosts / plain domain / regexp lines into rule strings.
pub fn parse_subscription_text(text: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for ln in text.lines() {
        let ln = ln.trim();
        if ln.is_empty() || ln.starts_with('#') || ln.starts_with('!') || ln.starts_with('[') {
            continue;
        }
        if ln.starts_with("@@") {
            continue;
        }
        if let Some(rest) = ln.strip_prefix("||") {
            let dom = rest.split(['^', '$', '/']).next().unwrap_or("").trim();
            if !dom.is_empty() {
                rules.push(dom.to_string());
            }
            continue;
        }
        let parts: Vec<&str> = ln.split_whitespace().collect();
        if parts.len() >= 2 && ["0.0.0.0", "127.0.0.1", "::"].contains(&parts[0]) {
            rules.push(parts[1].to_string());
            continue;
        }
        if ln.starts_with("regexp:") || ln.starts_with("full:") || ln.starts_with("keyword:") {
            // Drop invalid regexps from remote subscriptions instead of
            // persisting rules that config validation would reject.
            if Rule::new(ln).is_some() {
                rules.push(ln.to_string());
            }
            continue;
        }
        let dom = ln.split('#').next().unwrap_or("").trim().trim_start_matches('.');
        if !dom.is_empty() && !dom.contains(' ') && !dom.contains('/') {
            rules.push(dom.to_string());
        }
    }
    rules
}
