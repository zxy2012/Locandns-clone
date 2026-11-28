#!/usr/bin/env python3
"""LocalDNS clone — stdlib only.

Phase 2: web panel, subscriptions, feature toggles, PCDN semantics, query log.

Behavior:
- Listed clients: realip match -> foreign DoH (real IPs); else -> proxy_upstream (FakeIP).
- Unlisted clients: direct_upstreams (unless 仅名单客户端走代理 is off).
- PCDN: name in PCDN名单 AND matching PCDN IPv4规则 -> A empty; IPv6规则 -> AAAA empty.
- Ad subscriptions: matched names return empty (separate from manual PCDN名单).
- Panel edits hot-reload without restart.
"""
import argparse, html, ipaddress, json, re, socket, ssl, struct, sys, threading, time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from urllib.request import urlopen, Request

QTYPE_A, QTYPE_AAAA, QTYPE_SVCB, QTYPE_HTTPS = 1, 28, 64, 65
QTYPE_NAMES = {1: "A", 28: "AAAA", 64: "SVCB", 65: "HTTPS", 5: "CNAME", 15: "MX", 16: "TXT", 33: "SRV"}

LIST_DEFS = [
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
]
FEATURE_DEFS = [
    ("request_block", "请求屏蔽"),
    ("ad_block", "广告屏蔽"),
    ("block_aaaa", "IPv6屏蔽"),
    ("type_block", "类型屏蔽"),
    ("cache", "核心缓存"),
    ("serve_stale", "过期缓存"),
    ("listed_proxy_only", "仅名单客户端走代理"),
]

# ---------- DNS wire helpers ----------
def parse_question(data):
    if len(data) < 12:
        return None
    qd = struct.unpack(">H", data[4:6])[0]
    if qd < 1:
        return None
    pos, labels = 12, []
    while pos < len(data):
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0:
            return None
        pos += 1
        labels.append(data[pos:pos+ln].decode("utf-8", "replace"))
        pos += ln
    if pos + 4 > len(data):
        return None
    qtype, qclass = struct.unpack(">HH", data[pos:pos+4])
    return ".".join(labels).lower(), qtype, qclass, pos + 4

def build_empty_response(query, qend, rcode=0):
    tid, flags = struct.unpack(">HH", query[:4])
    rflags = 0x8000 | (flags & 0x0100) | 0x0080 | rcode
    hdr = struct.pack(">HHHHHH", tid, rflags, 1, 0, 0, 0)
    return hdr + query[12:qend]

def build_answer_ip(query, qend, qtype, ip_str, ttl=60):
    tid = struct.unpack(">H", query[:2])[0]
    hdr = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
    fam = socket.AF_INET6 if qtype == QTYPE_AAAA else socket.AF_INET
    rdata = socket.inet_pton(fam, ip_str)
    rr = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, ttl, len(rdata)) + rdata
    return hdr + query[12:qend] + rr

def min_ttl(resp):
    try:
        an = struct.unpack(">H", resp[6:8])[0]
        pos = parse_question(resp)[3]
        ttl_min = None
        for _ in range(an):
            if resp[pos] & 0xC0 == 0xC0:
                pos += 2
            else:
                while resp[pos] != 0:
                    pos += resp[pos] + 1
                pos += 1
            ttl = struct.unpack(">I", resp[pos+4:pos+8])[0]
            rdlen = struct.unpack(">H", resp[pos+8:pos+10])[0]
            ttl_min = ttl if ttl_min is None else min(ttl_min, ttl)
            pos += 10 + rdlen
        return ttl_min
    except Exception:
        return None

# ---------- Rules ----------
class Rule:
    def __init__(self, raw):
        raw = raw.strip()
        self.raw = raw
        if raw.startswith("regexp:"):
            self.kind, self.pat = "regexp", re.compile(raw[7:], re.I)
        elif raw.startswith("full:"):
            self.kind, self.pat = "full", raw[5:].lower()
        elif raw.startswith("keyword:"):
            self.kind, self.pat = "keyword", raw[8:].lower()
        else:
            self.kind, self.pat = "suffix", raw.lower().lstrip(".")
    def match(self, name):
        if self.kind == "regexp":
            return bool(self.pat.search(name))
        if self.kind == "full":
            return name == self.pat
        if self.kind == "keyword":
            return self.pat in name
        return name == self.pat or name.endswith("." + self.pat)

def compile_rules(lines):
    out = []
    for ln in lines or []:
        ln = str(ln).strip()
        if not ln or ln.startswith("#"):
            continue
        try:
            out.append(Rule(ln))
        except re.error:
            continue
    return out

def match_any(rules, name):
    return any(r.match(name) for r in rules)

def parse_subscription_text(text):
    """Parse ad-block / hosts / plain domain / regexp lines into rule strings."""
    rules = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("!") or ln.startswith("["):
            continue
        if ln.startswith("@@"):
            continue
        if ln.startswith("||"):
            dom = ln[2:].split("^")[0].split("$")[0].split("/")[0].strip()
            if dom:
                rules.append(dom)
            continue
        parts = ln.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::"):
            rules.append(parts[1])
            continue
        if ln.startswith("regexp:") or ln.startswith("full:") or ln.startswith("keyword:"):
            rules.append(ln)
            continue
        dom = ln.split("#")[0].strip().lstrip(".")
        if dom and " " not in dom and "/" not in dom:
            rules.append(dom)
    return rules

# ---------- Config ----------
class Config:
    def __init__(self, path):
        self.path = path
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
        self.raw = c
        self.listen = c.get("listen", "0.0.0.0")
        self.port = int(c.get("port", 5353))
        self.panel_listen = c.get("panel_listen", "0.0.0.0")
        self.panel_port = int(c.get("panel_port", 9099))
        self.client_ips = set(c.get("client_ips", []))
        self.proxy_upstream = c.get("proxy_upstream", "")
        self.direct_upstreams = c.get("direct_upstreams", [])
        self.doh_url = c.get("foreign_doh_url", "")
        self.socks5 = c.get("socks5", "")
        self.timeout = float(c.get("upstream_timeout", 3))
        self.cache_max_ttl = int(c.get("cache_max_ttl", 600))
        # Lists (legacy keys map onto phase-2 names)
        self.lists = {}
        self.rules = {}
        for key, _label in LIST_DEFS:
            lines = c.get(key, [])
            if key == "realip_list" and not lines:
                lines = c.get("realip_rules", [])
            if key == "client_ips":
                lines = c.get("client_ips", [])
            self.lists[key] = [str(x) for x in lines]
            if key not in ("client_ips", "direct_ip_ranges", "foreign_ip_ranges", "redirects"):
                self.rules[key] = compile_rules(self.lists[key])
        self.legacy_aaaa_only = compile_rules(c.get("aaaa_only_rules", []))
        # Features
        feat = c.get("features", {})
        self.features = {
            "request_block": bool(feat.get("request_block", True)),
            "ad_block": bool(feat.get("ad_block", True)),
            "block_aaaa": bool(feat.get("block_aaaa", c.get("block_aaaa", False))),
            "type_block": bool(feat.get("type_block", False)),
            "cache": bool(feat.get("cache", True)),
            "serve_stale": bool(feat.get("serve_stale", False)),
            "listed_proxy_only": bool(feat.get("listed_proxy_only", True)),
        }
        # IP ranges (parsed; editable in panel)
        self.direct_nets = self._nets(self.lists["direct_ip_ranges"])
        self.foreign_nets = self._nets(self.lists["foreign_ip_ranges"])
        # Redirects: "domain ip"
        self.redirect_map = {}
        for ln in self.lists["redirects"]:
            parts = ln.split()
            if len(parts) >= 2:
                self.redirect_map[parts[0].lower()] = parts[1]
        # Subscriptions
        self.subscriptions = c.get("subscriptions", [])
        self.sub_rules = []
        for sub in self.subscriptions:
            if sub.get("enabled", True):
                self.sub_rules.extend(compile_rules(sub.get("rules", [])))

    @staticmethod
    def _nets(lines):
        out = []
        for ln in lines:
            try:
                out.append(ipaddress.ip_network(ln.strip(), strict=False))
            except ValueError:
                continue
        return out

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.raw, f, ensure_ascii=False, indent=2)
        import os
        os.replace(tmp, self.path)

    def pcdn_ipv4_hit(self, qname):
        if self.rules.get("pcdn_list"):
            return match_any(self.rules["pcdn_list"], qname) and match_any(self.rules["pcdn_ipv4_rules"], qname)
        return match_any(self.legacy_aaaa_only, qname)

    def pcdn_ipv6_hit(self, qname):
        if self.rules.get("pcdn_list"):
            return match_any(self.rules["pcdn_list"], qname) and match_any(self.rules["pcdn_ipv6_rules"], qname)
        return False

    def decide(self, client_ip, qname):
        """Return (route, matched_list_label). route: realip|proxy|direct|block"""
        f = self.features
        if f["request_block"] and match_any(self.rules["block_list"], qname):
            return "block", "拦截名单"
        if f["request_block"] and f["ad_block"] and match_any(self.sub_rules, qname):
            return "block", "广告拦截"
        if match_any(self.rules["direct_list"], qname):
            return "direct", "直连名单"
        if match_any(self.rules["ddns_list"], qname):
            return "direct", "DDNS名单"
        if match_any(self.rules["proxy_list"], qname):
            return "proxy", "代理名单"
        if match_any(self.rules["realip_list"], qname):
            return "realip", "代理真实IP名单"
        listed = (client_ip in self.client_ips) or not f["listed_proxy_only"]
        return ("proxy", "名单客户端") if listed else ("direct", "非名单客户端")

# ---------- Upstreams ----------
def udp_forward(packet, server, timeout):
    host, port = server.rsplit(":", 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((host, int(port)))
        s.send(packet)
        return s.recv(65535)
    finally:
        s.close()

def socks5_connect(proxy, host, port, timeout):
    ph, pp = proxy.rsplit(":", 1)
    s = socket.create_connection((ph, int(pp)), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise IOError("socks5 auth failed")
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port))
    resp = s.recv(1024)
    if len(resp) < 2 or resp[1] != 0:
        raise IOError("socks5 connect failed")
    return s

def doh_query(packet, url, socks5, timeout):
    u = urlparse(url)
    host = u.hostname
    port = u.port or (443 if u.scheme == "https" else 80)
    if socks5:
        raw = socks5_connect(socks5, host, port, timeout)
    else:
        raw = socket.create_connection((host, port), timeout=timeout)
    if u.scheme == "https":
        raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    path = u.path or "/dns-query"
    req = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
           f"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
           f"Content-Length: {len(packet)}\r\nConnection: close\r\n\r\n").encode() + packet
    raw.sendall(req)
    buf = b""
    while True:
        chunk = raw.recv(65535)
        if not chunk:
            break
        buf += chunk
    raw.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n")[0]:
        raise IOError(f"DoH HTTP error: {head.splitlines()[0]!r}")
    if b"chunked" in head.lower():
        out, rest = b"", body
        while True:
            line, _, rest = rest.partition(b"\r\n")
            n = int(line.strip() or b"0", 16)
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n+2:]
        body = out
    return body

# ---------- Server ----------
class Server:
    def __init__(self, cfg):
        self.cfg = cfg
        self.cache = {}
        self.lock = threading.Lock()
        self.query_log = deque(maxlen=500)

    def reload(self):
        with self.lock:
            self.cfg = Config(self.cfg.path)
            self.cache.clear()

    def log(self, client, qname, qtype, matched, decision):
        self.query_log.appendleft({
            "time": time.strftime("%H:%M:%S"), "client": client, "name": qname,
            "type": QTYPE_NAMES.get(qtype, str(qtype)), "list": matched, "decision": decision,
        })

    def resolve(self, packet, client_ip):
        parsed = parse_question(packet)
        if not parsed:
            return None
        qname, qtype, qclass, qend = parsed
        cfg = self.cfg
        f = cfg.features
        # Redirects
        if qname in cfg.redirect_map and qtype in (QTYPE_A, QTYPE_AAAA):
            ip = cfg.redirect_map[qname]
            is6 = ":" in ip
            if (qtype == QTYPE_AAAA) == is6:
                self.log(client_ip, qname, qtype, "重定向", "redirect")
                return build_answer_ip(packet, qend, qtype, ip)
            self.log(client_ip, qname, qtype, "重定向", "empty")
            return build_empty_response(packet, qend)
        # PCDN semantics
        if f["request_block"]:
            if qtype == QTYPE_A and cfg.pcdn_ipv4_hit(qname):
                self.log(client_ip, qname, qtype, "PCDN IPv4规则", "empty-A")
                return build_empty_response(packet, qend)
            if qtype == QTYPE_AAAA and cfg.pcdn_ipv6_hit(qname):
                self.log(client_ip, qname, qtype, "PCDN IPv6规则", "empty-AAAA")
                return build_empty_response(packet, qend)
        if qtype == QTYPE_AAAA and f["block_aaaa"]:
            self.log(client_ip, qname, qtype, "IPv6屏蔽", "empty-AAAA")
            return build_empty_response(packet, qend)
        route, matched = cfg.decide(client_ip, qname)
        if route == "block":
            self.log(client_ip, qname, qtype, matched, "blocked")
            return build_empty_response(packet, qend)
        if f["type_block"] and qtype in (QTYPE_SVCB, QTYPE_HTTPS) and route == "proxy":
            self.log(client_ip, qname, qtype, "类型屏蔽", "empty-HTTPS")
            return build_empty_response(packet, qend)
        no_cache = matched == "DDNS名单"
        key = (route, qname, qtype)
        stale = None
        if f["cache"] and not no_cache:
            with self.lock:
                hit = self.cache.get(key)
                if hit:
                    if hit[0] > time.time():
                        resp = bytearray(hit[1]); resp[0:2] = packet[0:2]
                        self.log(client_ip, qname, qtype, matched, route + " (cache)")
                        return bytes(resp)
                    stale = hit[1]
        try:
            if route == "realip":
                resp = doh_query(packet, cfg.doh_url, cfg.socks5, cfg.timeout)
            elif route == "proxy":
                resp = udp_forward(packet, cfg.proxy_upstream, cfg.timeout)
            else:
                resp = None
                for up in cfg.direct_upstreams:
                    try:
                        resp = udp_forward(packet, up, cfg.timeout)
                        break
                    except Exception:
                        continue
                if resp is None:
                    raise IOError("all direct upstreams failed")
        except Exception as e:
            print(f"[warn] {qname} route={route}: {e}", file=sys.stderr)
            if f["serve_stale"] and stale is not None:
                resp = bytearray(stale); resp[0:2] = packet[0:2]
                self.log(client_ip, qname, qtype, matched, route + " (stale)")
                return bytes(resp)
            self.log(client_ip, qname, qtype, matched, "SERVFAIL")
            return build_empty_response(packet, qend, rcode=2)
        ttl = min_ttl(resp)
        if f["cache"] and ttl and not no_cache:
            with self.lock:
                self.cache[key] = (time.time() + min(ttl, cfg.cache_max_ttl), resp)
        self.log(client_ip, qname, qtype, matched, route)
        return resp

    def serve_udp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.cfg.listen, self.cfg.port))
        print(f"UDP {self.cfg.listen}:{self.cfg.port}")
        while True:
            data, addr = s.recvfrom(65535)
            threading.Thread(target=self._udp_one, args=(s, data, addr), daemon=True).start()

    def _udp_one(self, s, data, addr):
        resp = self.resolve(data, addr[0])
        if resp:
            try:
                s.sendto(resp, addr)
            except OSError:
                pass

    def serve_tcp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.cfg.listen, self.cfg.port))
        s.listen(64)
        print(f"TCP {self.cfg.listen}:{self.cfg.port}")
        while True:
            conn, addr = s.accept()
            threading.Thread(target=self._tcp_one, args=(conn, addr), daemon=True).start()

    def _tcp_one(self, conn, addr):
        try:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            n = struct.unpack(">H", hdr)[0]
            data = b""
            while len(data) < n:
                chunk = conn.recv(n - len(data))
                if not chunk:
                    return
                data += chunk
            resp = self.resolve(data, addr[0])
            if resp:
                conn.sendall(struct.pack(">H", len(resp)) + resp)
        finally:
            conn.close()

def update_subscription(cfg, idx):
    sub = cfg.raw["subscriptions"][idx]
    req = Request(sub["url"], headers={"User-Agent": "localdns-clone/2"})
    with urlopen(req, timeout=20) as r:
        text = r.read().decode("utf-8", "replace")
    rules = parse_subscription_text(text)
    sub["rules"] = rules
    sub["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
    cfg.save()
    return len(rules)

def auto_update_loop(server):
    while True:
        time.sleep(3600)
        try:
            cfg = server.cfg
            changed = False
            for i, sub in enumerate(cfg.raw.get("subscriptions", [])):
                if sub.get("enabled", True) and sub.get("auto_update", False):
                    try:
                        update_subscription(cfg, i)
                        changed = True
                    except Exception as e:
                        print(f"[warn] sub update {sub.get('name')}: {e}", file=sys.stderr)
            if changed:
                server.reload()
        except Exception:
            pass

# ---------- Panel ----------
CSS = "body{font-family:sans-serif;margin:20px;background:#f5f6fa;color:#222}a{color:#2563eb;text-decoration:none}table{border-collapse:collapse;background:#fff}td,th{border:1px solid #ddd;padding:6px 10px;font-size:14px}textarea{width:90%;height:300px}nav a{margin-right:14px}.card{background:#fff;padding:16px;border-radius:8px;margin:12px 0}button{padding:5px 12px;cursor:pointer}"

def page(title, body):
    nav = '<nav><a href="/">首页</a><a href="/lists">名单管理</a><a href="/subscriptions">广告拦截</a><a href="/logs">查询日志</a></nav>'
    return f"<!DOCTYPE html><html><head><meta charset=utf-8><title>{html.escape(title)}</title><style>{CSS}</style></head><body>{nav}<h2>{html.escape(title)}</h2>{body}</body></html>".encode("utf-8")

class PanelHandler(BaseHTTPRequestHandler):
    server_ref = None
    def log_message(self, *a):
        pass
    def send_html(self, body, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def redirect(self, to):
        self.send_response(303)
        self.send_header("Location", to)
        self.end_headers()
    def do_GET(self):
        srv = self.server_ref
        cfg = srv.cfg
        path = urlparse(self.path).path
        if path == "/":
            rows = "".join(
                f'<label><input type=checkbox name="{k}" {"checked" if cfg.features[k] else ""}> {label}</label><br>'
                for k, label in FEATURE_DEFS)
            counts = "".join(f"<tr><td>{label}</td><td>{len(cfg.lists[k])}</td></tr>" for k, label in LIST_DEFS)
            body = (f'<div class=card><form method=post action=/features>{rows}<br><button>保存开关</button></form></div>'
                    f'<div class=card><table><tr><th>名单</th><th>条数</th></tr>{counts}</table></div>')
            return self.send_html(page("LocalDNS", body))
        if path == "/lists":
            rows = "".join(f'<tr><td><a href="/lists/{k}">{label}</a></td><td>{len(cfg.lists[k])}</td></tr>' for k, label in LIST_DEFS)
            return self.send_html(page("名单管理", f"<table><tr><th>名单</th><th>条数</th></tr>{rows}</table>"))
        if path.startswith("/lists/"):
            key = path.split("/")[2]
            label = dict(LIST_DEFS).get(key)
            if not label:
                return self.send_html(page("404", "无此名单"), 404)
            text = html.escape("\n".join(cfg.lists[key]))
            body = (f'<form method=post action="/lists/{key}"><textarea name=rules>{text}</textarea>'
                    f'<p>一行一条：域名 / full: / keyword: / regexp:；客户端名单填 IP；重定向填「域名 IP」。保存立即生效。</p>'
                    f'<button>保存</button></form>')
            return self.send_html(page(label, body))
        if path == "/subscriptions":
            rows = ""
            for i, sub in enumerate(cfg.raw.get("subscriptions", [])):
                rows += (f"<tr><td>{'开' if sub.get('enabled', True) else '关'}</td><td>{html.escape(sub.get('name',''))}</td>"
                         f"<td>{html.escape(sub.get('url',''))}</td><td>{len(sub.get('rules', []))}</td>"
                         f"<td>{'是' if sub.get('auto_update') else '否'}</td><td>{html.escape(sub.get('last_update',''))}</td>"
                         f'<td><form method=post action=/subscriptions style="display:inline"><input type=hidden name=idx value={i}>'
                         f'<button name=act value=update>更新</button><button name=act value=toggle>启停</button>'
                         f'<button name=act value=delete>删除</button></form></td></tr>')
            add = ('<div class=card><form method=post action=/subscriptions>'
                   '名称 <input name=name> 地址 <input name=url size=60> '
                   '<label><input type=checkbox name=auto_update> 自动更新</label> '
                   '<button name=act value=add>添加订阅</button></form></div>')
            body = add + f"<table><tr><th>启用</th><th>名称</th><th>订阅地址</th><th>规则数</th><th>自动更新</th><th>上次更新</th><th>操作</th></tr>{rows}</table>"
            return self.send_html(page("广告拦截规则", body))
        if path == "/logs":
            rows = "".join(f"<tr><td>{e['time']}</td><td>{html.escape(e['client'])}</td><td>{html.escape(e['name'])}</td><td>{e['type']}</td><td>{html.escape(e['list'])}</td><td>{html.escape(e['decision'])}</td></tr>" for e in list(srv.query_log))
            return self.send_html(page("查询日志", f"<table><tr><th>时间</th><th>客户端</th><th>域名</th><th>类型</th><th>命中名单</th><th>决定</th></tr>{rows}</table>"))
        return self.send_html(page("404", "页面不存在"), 404)

    def do_POST(self):
        srv = self.server_ref
        cfg = srv.cfg
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(n).decode("utf-8"))
        def val(k, d=""):
            return form.get(k, [d])[0]
        if path == "/features":
            feat = cfg.raw.setdefault("features", {})
            for k, _label in FEATURE_DEFS:
                feat[k] = k in form
            cfg.save(); srv.reload()
            return self.redirect("/")
        if path.startswith("/lists/"):
            key = path.split("/")[2]
            if key in dict(LIST_DEFS):
                lines = [ln.strip() for ln in val("rules").splitlines() if ln.strip()]
                cfg.raw[key] = lines
                cfg.save(); srv.reload()
            return self.redirect("/lists/" + key)
        if path == "/subscriptions":
            subs = cfg.raw.setdefault("subscriptions", [])
            act = val("act")
            if act == "add":
                subs.append({"name": val("name"), "url": val("url"), "enabled": True,
                             "auto_update": "auto_update" in form, "last_update": "", "rules": []})
                cfg.save()
                try:
                    update_subscription(cfg, len(subs) - 1)
                except Exception as e:
                    print(f"[warn] sub add fetch: {e}", file=sys.stderr)
            elif act in ("update", "toggle", "delete"):
                i = int(val("idx", "-1"))
                if 0 <= i < len(subs):
                    if act == "delete":
                        subs.pop(i); cfg.save()
                    elif act == "toggle":
                        subs[i]["enabled"] = not subs[i].get("enabled", True); cfg.save()
                    else:
                        try:
                            update_subscription(cfg, i)
                        except Exception as e:
                            print(f"[warn] sub update: {e}", file=sys.stderr)
            srv.reload()
            return self.redirect("/subscriptions")
        return self.send_html(page("404", "页面不存在"), 404)

def serve_panel(server):
    PanelHandler.server_ref = server
    httpd = ThreadingHTTPServer((server.cfg.panel_listen, server.cfg.panel_port), PanelHandler)
    print(f"Panel http://{server.cfg.panel_listen}:{server.cfg.panel_port}")
    httpd.serve_forever()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default="config.json")
    args = ap.parse_args()
    cfg = Config(args.config)
    srv = Server(cfg)
    threading.Thread(target=srv.serve_tcp, daemon=True).start()
    threading.Thread(target=serve_panel, args=(srv,), daemon=True).start()
    threading.Thread(target=auto_update_loop, args=(srv,), daemon=True).start()
    srv.serve_udp()

if __name__ == "__main__":
    main()
