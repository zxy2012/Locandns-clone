use crate::config::{Config, FEATURE_DEFS, LIST_DEFS};
use crate::server::{update_subscription, Server};
use crate::util::{fmt_uptime, form_has, form_val, html_escape as esc, now_secs, parse_form, random_token};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const CSS: &str = include_str!("assets/panel.css");

fn cos(deg: f64) -> f64 {
    deg.to_radians().cos()
}
fn sin(deg: f64) -> f64 {
    deg.to_radians().sin()
}

fn gauge_ratios(items: &[(&str, f64, String, String, &str)]) -> String {
    let (cx, cy) = (180.0f64, 172.0f64);
    let radii = [152.0, 128.0, 104.0];
    let mut parts = String::new();
    let mut ticks = String::new();
    for a in [0.0, 30.0, 60.0, 90.0, 120.0, 150.0, 180.0] {
        ticks.push_str(&format!(
            "<line class=tick x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\"/>",
            cx + 160.0 * cos(a),
            cy - 160.0 * sin(a),
            cx + 168.0 * cos(a),
            cy - 168.0 * sin(a)
        ));
    }
    let mut needles = String::new();
    for ((_, frac, _, _, color), r) in items.iter().zip(radii.iter()) {
        let frac = frac.clamp(0.0, 1.0);
        let arc_len = std::f64::consts::PI * r;
        let off = arc_len * (1.0 - frac);
        let ang = -90.0 + 180.0 * frac;
        parts.push_str(&format!(
            "<path d=\"M{} {} A{} {} 0 0 1 {} {}\" fill=none stroke=\"rgba(56,189,248,.13)\" stroke-width=11 stroke-linecap=round/>",
            cx - r, cy, r, r, cx + r, cy
        ));
        parts.push_str(&format!(
            "<path class=arc d=\"M{} {} A{} {} 0 0 1 {} {}\" fill=none stroke=\"{color}\" stroke-width=11 stroke-linecap=round stroke-dasharray=\"{arc_len:.1}\" stroke-dashoffset=\"{off:.1}\" style=\"filter:drop-shadow(0 0 6px {color})\"/>",
            cx - r, cy, r, r, cx + r, cy
        ));
        needles.push_str(&format!(
            "<g class=needle style=\"transform:rotate({ang:.1}deg);transform-origin:{cx}px {cy}px\"><line x1={cx} y1={cy} x2={cx} y2={} stroke=\"{color}\" stroke-width=3 stroke-linecap=round style=\"filter:drop-shadow(0 0 4px {color})\"/></g>",
            cy - r + 16.0
        ));
    }
    let mut legend = String::new();
    for (label, _, value_text, sub, color) in items {
        legend.push_str(&format!(
            "<div class=lrow><span class=dot2 style=\"background:{color};box-shadow:0 0 8px {color}\"></span><span class=lk>{}</span><span class=lv style=\"color:{color}\">{}</span><span class=ls>{}</span></div>",
            esc(label),
            esc(value_text),
            esc(sub)
        ));
    }
    format!(
        "<div class=gauge><svg viewBox=\"0 0 360 190\">{parts}{ticks}{needles}<circle cx={cx} cy={cy} r=9 fill=\"#0e7490\" stroke=\"#22d3ee\" stroke-width=2/></svg><div class=gk>比率总览</div><div class=legend>{legend}</div></div>"
    )
}

fn frac_log(value: u64, maxv: Option<u64>) -> f64 {
    let maxv = match maxv {
        Some(m) => m,
        None => {
            let mut m = 10u64.pow((value.to_string().len() as u32).max(1));
            if m <= value {
                m *= 10;
            }
            m
        }
    };
    if maxv == 0 {
        return 0.0;
    }
    (((value + 1) as f64).log10() / ((maxv + 1) as f64).log10()).clamp(0.0, 1.0)
}

fn gauge_counts(main_value: u64, rings: &[(&str, u64, &str, &str, Option<u64>)]) -> String {
    let radii = [88.0, 73.0, 58.0, 43.0];
    let mut parts = String::new();
    for ((_, value, _, color, maxv), r) in rings.iter().zip(radii.iter()) {
        let frac = frac_log(*value, *maxv);
        let circ = 2.0 * std::f64::consts::PI * r;
        let off = circ * (1.0 - frac);
        parts.push_str(&format!(
            "<circle cx=100 cy=100 r={r} fill=none stroke=\"rgba(56,189,248,.13)\" stroke-width=8/><circle class=arc cx=100 cy=100 r={r} fill=none stroke=\"{color}\" stroke-width=8 stroke-linecap=round stroke-dasharray=\"{circ:.1}\" stroke-dashoffset=\"{off:.1}\" transform=\"rotate(-90 100 100)\" style=\"filter:drop-shadow(0 0 5px {color})\"/>"
        ));
    }
    let mut legend = String::new();
    for (label, value, sub, color, _) in rings {
        legend.push_str(&format!(
            "<div class=lrow><span class=dot2 style=\"background:{color};box-shadow:0 0 8px {color}\"></span><span class=lk>{}</span><span class=lv style=\"color:{color}\">{value}</span><span class=ls>{}</span></div>",
            esc(label),
            esc(sub)
        ));
    }
    format!(
        "<div class=\"gauge ring\"><svg viewBox=\"0 0 200 200\">{parts}<text x=100 y=100 text-anchor=middle class=gv fill=\"#a5f3fc\">{main_value}</text><text x=100 y=118 text-anchor=middle fill=\"#7d93b8\" font-size=11>查询总数</text></svg><div class=gk>计数总览</div><div class=legend>{legend}</div></div>"
    )
}

fn uptime_chip(up: f64) -> String {
    let frac = (up % 86400.0) / 86400.0;
    let arc_len = std::f64::consts::PI * 38.0;
    let off = arc_len * (1.0 - frac);
    format!(
        "<div class=upchip><svg viewBox=\"0 0 96 56\"><path d=\"M10 48 A38 38 0 0 1 86 48\" fill=none stroke=\"rgba(56,189,248,.15)\" stroke-width=7 stroke-linecap=round/><path class=arc d=\"M10 48 A38 38 0 0 1 86 48\" fill=none stroke=\"#22d3ee\" stroke-width=7 stroke-linecap=round stroke-dasharray=\"{arc_len:.1}\" stroke-dashoffset=\"{off:.1}\" style=\"filter:drop-shadow(0 0 5px rgba(34,211,238,.8))\"/></svg><div><div class=uv>{}</div><div class=uk>运行时间</div></div><span class=us>小弧按 24 小时满格</span></div>",
        fmt_uptime(up)
    )
}

fn page(title: &str, body: &str, active: &str, srv: &Server, cfg: &Config) -> String {
    let side_lists: String = LIST_DEFS
        .iter()
        .map(|(k, label)| {
            format!(
                "<a class=\"item{}\" href=\"/lists/{k}\"><span>{label}</span><span class=badge>{}</span></a>",
                if active == *k { " on" } else { "" },
                cfg.lists[*k].len()
            )
        })
        .collect();
    let qc = srv.query_count.load(Ordering::Relaxed);
    let ch = srv.cache_hits.load(Ordering::Relaxed);
    let logn = srv.query_log.lock().unwrap().len();
    let chips = format!(
        "<div class=chips><span class=chip><span class=dot></span>运行中</span><span class=chip>运行 <b>{}</b></span><span class=chip>查询 <b>{qc}</b></span><span class=chip>缓存命中 <b>{ch}</b></span><span class=chip>日志 <b>{logn}</b></span></div>",
        fmt_uptime(now_secs() - srv.started_at)
    );
    let on = |k: &str| if active == k { " on" } else { "" };
    let logout = if !cfg.panel_password.is_empty() {
        "<a class=item href=\"/logout\"><span>退出登录</span></a>"
    } else {
        ""
    };
    let nav = format!(
        "<aside class=side><div class=logo><div class=orb></div><div><b>LocalDNS</b><small>CONTROL PANEL</small></div></div><nav><h3>控制台</h3><a class=\"item{}\" href=\"/\"><span>状态总览</span></a><a class=\"item{}\" href=\"/lists\"><span>名单管理</span></a><a class=\"item{}\" href=\"/subscriptions\"><span>广告拦截订阅</span></a><a class=item href=\"/#features\"><span>功能开关</span></a><a class=\"item{}\" href=\"/logs\"><span>查询日志</span></a>{logout}<h3>名单</h3>{side_lists}</nav></aside>",
        on("home"),
        on("lists"),
        on("subs"),
        on("logs")
    );
    let head = format!(
        "<div class=topbar><h1>{}<span class=sub>LOCALDNS · DNS CONTROL</span></h1>{chips}</div>",
        esc(title)
    );
    format!(
        "<!DOCTYPE html><html lang=zh-CN><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>{} · LocalDNS</title><style>{CSS}</style></head><body><div class=layout>{nav}<main class=main>{head}{body}<div class=foot>LOCALDNS CLONE · LAN ONLY</div></main></div></body></html>",
        esc(title)
    )
}

fn login_page(err: &str) -> String {
    let err_html = if err.is_empty() {
        String::new()
    } else {
        format!("<div class=err>{}</div>", esc(err))
    };
    format!(
        "<!DOCTYPE html><html lang=zh-CN><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>登录 · LocalDNS</title><style>{CSS}</style></head><body><div class=loginwrap><div class=card><div class=logo style=\"justify-content:center;border:none\"><div class=orb></div><div><b>LocalDNS</b><small>CONTROL PANEL</small></div></div><form method=post action=/login><input type=password name=password placeholder=\"面板密码\" autofocus><button style=\"width:100%\">登录</button></form>{err_html}</div></div></body></html>"
    )
}

struct Response {
    code: u16,
    body: String,
    location: Option<String>,
    set_cookie: Option<String>,
}

impl Response {
    fn html(body: String, code: u16) -> Response {
        Response { code, body, location: None, set_cookie: None }
    }
    fn redirect(to: &str) -> Response {
        Response { code: 303, body: String::new(), location: Some(to.to_string()), set_cookie: None }
    }
}

fn handle(srv: &Server, method: &str, path: &str, cookie: &str, body: &[u8]) -> Response {
    let token = cookie
        .split(';')
        .map(|p| p.trim())
        .find_map(|p| p.strip_prefix("ld_session="))
        .unwrap_or("")
        .to_string();
    let authed = {
        let cfg = srv.cfg.read().unwrap();
        cfg.panel_password.is_empty() || srv.sessions.lock().unwrap().contains(&token)
    };

    if method == "GET" {
        let cfg = srv.cfg.read().unwrap();
        if !cfg.panel_password.is_empty() {
            if path == "/login" {
                return if authed { Response::redirect("/") } else { Response::html(login_page(""), 200) };
            }
            if path == "/logout" {
                srv.sessions.lock().unwrap().remove(&token);
                let mut r = Response::redirect("/login");
                r.set_cookie = Some("ld_session=; Path=/; Max-Age=0; HttpOnly".to_string());
                return r;
            }
            if !authed {
                return Response::redirect("/login");
            }
        }
        match path {
            "/" => {
                let qc = srv.query_count.load(Ordering::Relaxed);
                let ch = srv.cache_hits.load(Ordering::Relaxed);
                let sub_rules: u64 = cfg.raw["subscriptions"]
                    .as_array()
                    .map(|subs| {
                        subs.iter()
                            .filter(|s| s["enabled"].as_bool().unwrap_or(true))
                            .map(|s| s["rules"].as_array().map(|a| a.len() as u64).unwrap_or(0))
                            .sum()
                    })
                    .unwrap_or(0);
                let (logn, blocked, fails) = {
                    let log = srv.query_log.lock().unwrap();
                    (
                        log.len() as u64,
                        log.iter().filter(|e| e.decision == "blocked").count() as u64,
                        log.iter().filter(|e| e.decision == "SERVFAIL").count() as u64,
                    )
                };
                let hit_rate = if qc > 0 { ch as f64 / qc as f64 } else { 0.0 };
                let block_rate = if logn > 0 { blocked as f64 / logn as f64 } else { 0.0 };
                let ok_rate = if logn > 0 { 1.0 - fails as f64 / logn as f64 } else { 1.0 };
                let up = now_secs() - srv.started_at;
                let stats = format!(
                    "{}{}{}",
                    gauge_ratios(&[
                        ("缓存命中率", hit_rate, format!("{:.1}%", hit_rate * 100.0), format!("命中 {ch} / 查询 {qc}"), "#22d3ee"),
                        ("拦截占比", block_rate, format!("{:.1}%", block_rate * 100.0), format!("拦截 {blocked} / 日志 {logn}"), "#fb7185"),
                        ("上游成功率", ok_rate, format!("{:.1}%", ok_rate * 100.0), format!("失败 {fails} / 日志 {logn}"), "#34d399"),
                    ]),
                    gauge_counts(
                        qc,
                        &[
                            ("日志条数", logn, "上限 500", "#22d3ee", Some(500)),
                            ("名单条目", LIST_DEFS.iter().map(|(k, _)| cfg.lists[*k].len() as u64).sum(), "全部名单合计", "#38bdf8", None),
                            ("订阅规则", sub_rules, "启用中的订阅", "#818cf8", None),
                            ("名单客户端", cfg.lists["client_ips"].len() as u64, "走代理的客户端", "#34d399", None),
                        ],
                    ),
                    uptime_chip(up)
                );
                let rows: String = FEATURE_DEFS
                    .iter()
                    .map(|(k, label)| {
                        format!(
                            "<label class=sw><span>{label}</span><input type=checkbox name=\"{k}\"{}><span class=tk></span></label>",
                            if cfg.features.get(k) { " checked" } else { "" }
                        )
                    })
                    .collect();
                let counts: String = LIST_DEFS
                    .iter()
                    .map(|(k, label)| format!("<tr><td><a href=\"/lists/{k}\">{label}</a></td><td class=num>{}</td></tr>", cfg.lists[*k].len()))
                    .collect();
                let mode_sel = |m: &str| if cfg.upstream_mode == m { " selected" } else { "" };
                let opts = format!(
                    "<div class=feat><label class=sw><span>上游策略</span><select name=upstream_mode><option value=failover{}>主备故障转移</option><option value=parallel{}>并发最快</option></select></label><label class=sw><span>乐观缓存</span><input type=checkbox name=optimistic_cache{}><span class=tk></span></label><label class=sw><span>realip 优先 Google</span><input type=checkbox name=realip_prefer_google{}><span class=tk></span></label><label class=sw><span>最小 TTL（秒）</span><input type=number name=min_ttl min=0 max=300 value={}></label><label class=sw><span>过期保留（秒）</span><input type=number name=stale_ttl min=0 value={}></label><label class=sw><span>ECS 子网</span><input type=text name=ecs_subnet value=\"{}\" placeholder=\"2409:8a30::/32\"></label></div>",
                    mode_sel("failover"),
                    mode_sel("parallel"),
                    if cfg.optimistic_cache { " checked" } else { "" },
                    if cfg.realip_prefer_google { " checked" } else { "" },
                    cfg.min_ttl,
                    cfg.stale_ttl,
                    esc(&cfg.ecs_subnet)
                );
                let body = format!(
                    "<div class=gauges>{stats}</div><div class=card id=features><h2>功能开关</h2><form method=post action=/features><div class=feat>{rows}</div>{opts}<p><button>保存开关</button></p></form></div><div class=card><h2>名单概览</h2><div class=tw><table><tr><th>名单</th><th>条数</th></tr>{counts}</table></div></div>"
                );
                Response::html(page("状态总览", &body, "home", srv, &cfg), 200)
            }
            "/lists" => {
                let cards: String = LIST_DEFS
                    .iter()
                    .map(|(k, label)| {
                        format!(
                            "<a class=listcard href=\"/lists/{k}\"><div class=t>{label}</div><div class=n>{}</div><div class=s>条规则 · 点击编辑</div></a>",
                            cfg.lists[*k].len()
                        )
                    })
                    .collect();
                Response::html(page("名单管理", &format!("<div class=listgrid>{cards}</div>"), "lists", srv, &cfg), 200)
            }
            "/subscriptions" => {
                let mut rows = String::new();
                if let Some(subs) = cfg.raw["subscriptions"].as_array() {
                    for (i, sub) in subs.iter().enumerate() {
                        let en = sub["enabled"].as_bool().unwrap_or(true);
                        rows.push_str(&format!(
                            "<tr><td><span class=\"pill {}\">{}</span></td><td>{}</td><td class=url>{}</td><td class=num>{}</td><td>{}</td><td class=num>{}</td><td class=acts><form method=post action=/subscriptions><input type=hidden name=idx value={i}><button class=ghost name=act value=update>更新</button><button class=ghost name=act value=toggle>启停</button><button class=danger name=act value=delete>删除</button></form></td></tr>",
                            if en { "on" } else { "off" },
                            if en { "启用" } else { "停用" },
                            esc(sub["name"].as_str().unwrap_or("")),
                            esc(sub["url"].as_str().unwrap_or("")),
                            sub["rules"].as_array().map(|a| a.len()).unwrap_or(0),
                            if sub["auto_update"].as_bool().unwrap_or(false) { "是" } else { "否" },
                            esc(sub["last_update"].as_str().unwrap_or(""))
                        ));
                    }
                }
                let body = format!(
                    "<div class=card><h2>添加订阅</h2><form method=post action=/subscriptions>名称 <input name=name> 地址 <input name=url size=60> <label><input type=checkbox name=auto_update> 自动更新</label> <button name=act value=add>添加订阅</button></form></div><div class=card><h2>订阅列表</h2><div class=tw><table><tr><th>启用</th><th>名称</th><th>订阅地址</th><th>规则数</th><th>自动更新</th><th>上次更新</th><th>操作</th></tr>{rows}</table></div></div>"
                );
                Response::html(page("广告拦截规则", &body, "subs", srv, &cfg), 200)
            }
            "/logs" => {
                let pill = |d: &str| {
                    let cls = if d == "blocked" || d == "SERVFAIL" {
                        "bad"
                    } else if d.starts_with("empty") {
                        "warn"
                    } else if d.contains("cache") {
                        "cy"
                    } else {
                        "on"
                    };
                    format!("<span class=\"pill {cls}\">{}</span>", esc(d))
                };
                let rows: String = srv
                    .query_log
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|e| {
                        format!(
                            "<tr><td class=num>{}</td><td class=num>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                            e.time,
                            esc(&e.client),
                            esc(&e.name),
                            e.qtype,
                            esc(&e.list),
                            pill(&e.decision)
                        )
                    })
                    .collect();
                let body = format!("<div class=card><div class=tw><table><tr><th>时间</th><th>客户端</th><th>域名</th><th>类型</th><th>命中名单</th><th>决定</th></tr>{rows}</table></div></div>");
                Response::html(page("查询日志", &body, "logs", srv, &cfg), 200)
            }
            _ if path.starts_with("/lists/") => {
                let key = path.trim_start_matches("/lists/");
                let Some((_, label)) = LIST_DEFS.iter().find(|(k, _)| *k == key) else {
                    return Response::html(page("404", "<div class=card>无此名单</div>", "", srv, &cfg), 404);
                };
                let text = esc(&cfg.lists[key].join("\n"));
                let body = format!(
                    "<div class=card><form method=post action=\"/lists/{key}\"><textarea name=rules>{text}</textarea><p class=hint>一行一条：域名 / full: / keyword: / regexp:；客户端名单填 IP；重定向填「域名 IP」。保存立即生效，无需重启。当前 <span class=num>{}</span> 条。</p><button>保存</button> <a class=\"btn ghost\" href=\"/lists\">返回名单管理</a></form></div>",
                    cfg.lists[key].len()
                );
                Response::html(page(label, &body, key, srv, &cfg), 200)
            }
            _ => Response::html(page("404", "<div class=card>页面不存在</div>", "", srv, &cfg), 404),
        }
    } else if method == "POST" {
        let form = parse_form(body);
        if path == "/login" {
            let cfg = srv.cfg.read().unwrap();
            if !cfg.panel_password.is_empty() && form_val(&form, "password") == cfg.panel_password {
                let tok = random_token();
                srv.sessions.lock().unwrap().insert(tok.clone());
                let mut r = Response::redirect("/");
                r.set_cookie = Some(format!("ld_session={tok}; Path=/; HttpOnly; SameSite=Lax"));
                return r;
            }
            return Response::html(login_page("密码错误"), 401);
        }
        if !authed {
            return Response::redirect("/login");
        }
        if path == "/features" {
            {
                let mut cfg = srv.cfg.write().unwrap();
                for (k, _) in FEATURE_DEFS {
                    cfg.raw["features"][k] = json!(form_has(&form, k));
                }
                cfg.raw["upstream_mode"] = json!(if form_val(&form, "upstream_mode") == "parallel" { "parallel" } else { "failover" });
                cfg.raw["optimistic_cache"] = json!(form_has(&form, "optimistic_cache"));
                cfg.raw["realip_prefer_google"] = json!(form_has(&form, "realip_prefer_google"));
                cfg.raw["min_ttl"] = json!(form_val(&form, "min_ttl").parse::<u64>().unwrap_or(60).min(300));
                cfg.raw["stale_ttl"] = json!(form_val(&form, "stale_ttl").parse::<u64>().unwrap_or(3600));
                cfg.raw["ecs_subnet"] = json!(form_val(&form, "ecs_subnet").trim());
                let _ = cfg.save();
            }
            srv.reload();
            return Response::redirect("/");
        }
        if path.starts_with("/lists/") {
            let key = path.trim_start_matches("/lists/").to_string();
            if LIST_DEFS.iter().any(|(k, _)| *k == key) {
                let lines: Vec<String> = form_val(&form, "rules")
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                {
                    let mut cfg = srv.cfg.write().unwrap();
                    cfg.raw[&key] = json!(lines);
                    let _ = cfg.save();
                }
                srv.reload();
            }
            return Response::redirect(&format!("/lists/{key}"));
        }
        if path == "/subscriptions" {
            let act = form_val(&form, "act").to_string();
            match act.as_str() {
                "add" => {
                    let idx = {
                        let mut cfg = srv.cfg.write().unwrap();
                        if !cfg.raw["subscriptions"].is_array() {
                            cfg.raw["subscriptions"] = json!([]);
                        }
                        cfg.raw["subscriptions"].as_array_mut().unwrap().push(json!({
                            "name": form_val(&form, "name"),
                            "url": form_val(&form, "url"),
                            "enabled": true,
                            "auto_update": form_has(&form, "auto_update"),
                            "last_update": "",
                            "rules": []
                        }));
                        let _ = cfg.save();
                        cfg.raw["subscriptions"].as_array().unwrap().len() - 1
                    };
                    if let Err(e) = update_subscription(srv, idx) {
                        eprintln!("[warn] sub add fetch: {e}");
                    }
                }
                "update" | "toggle" | "delete" => {
                    let i: i64 = form_val(&form, "idx").parse().unwrap_or(-1);
                    if i >= 0 {
                        let i = i as usize;
                        let len = srv.cfg.read().unwrap().raw["subscriptions"].as_array().map(|a| a.len()).unwrap_or(0);
                        if i < len {
                            match act.as_str() {
                                "delete" => {
                                    let mut cfg = srv.cfg.write().unwrap();
                                    cfg.raw["subscriptions"].as_array_mut().unwrap().remove(i);
                                    let _ = cfg.save();
                                }
                                "toggle" => {
                                    let mut cfg = srv.cfg.write().unwrap();
                                    let cur = cfg.raw["subscriptions"][i]["enabled"].as_bool().unwrap_or(true);
                                    cfg.raw["subscriptions"][i]["enabled"] = json!(!cur);
                                    let _ = cfg.save();
                                }
                                _ => {
                                    if let Err(e) = update_subscription(srv, i) {
                                        eprintln!("[warn] sub update: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            srv.reload();
            return Response::redirect("/subscriptions");
        }
        let cfg = srv.cfg.read().unwrap();
        Response::html(page("404", "<div class=card>页面不存在</div>", "", srv, &cfg), 404)
    } else {
        Response::html(String::new(), 405)
    }
}

fn handle_conn(srv: &Server, mut stream: TcpStream) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    // Read headers.
    let header_end;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
                if buf.len() > 65536 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let path = raw_path.split('?').next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    let mut cookie = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().unwrap_or(0),
                "cookie" => cookie = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let mut body: Vec<u8> = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);

    let resp = handle(srv, &method, &path, &cookie, &body);
    let reason = match resp.code {
        200 => "OK",
        303 => "See Other",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "OK",
    };
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.code,
        reason,
        resp.body.len()
    );
    if let Some(loc) = &resp.location {
        out.push_str(&format!("Location: {loc}\r\n"));
    }
    if let Some(sc) = &resp.set_cookie {
        out.push_str(&format!("Set-Cookie: {sc}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(resp.body.as_bytes());
}

pub fn serve_panel(srv: Arc<Server>) {
    let (listen, port) = {
        let cfg = srv.cfg.read().unwrap();
        (cfg.panel_listen.clone(), cfg.panel_port)
    };
    let listener = TcpListener::bind((listen.as_str(), port)).expect("panel bind");
    println!("Panel http://{listen}:{port}");
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let srv = srv.clone();
        std::thread::spawn(move || handle_conn(&srv, stream));
    }
}
