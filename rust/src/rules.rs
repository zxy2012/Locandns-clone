use regex::{Regex, RegexBuilder};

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

pub fn match_any(rules: &[Rule], name: &str) -> bool {
    rules.iter().any(|r| r.matches(name))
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
            rules.push(ln.to_string());
            continue;
        }
        let dom = ln.split('#').next().unwrap_or("").trim().trim_start_matches('.');
        if !dom.is_empty() && !dom.contains(' ') && !dom.contains('/') {
            rules.push(dom.to_string());
        }
    }
    rules
}
