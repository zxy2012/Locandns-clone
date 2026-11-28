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
import argparse, base64, html, ipaddress, json, os, re, secrets, socket, ssl, struct, sys, threading, time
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

def _skip_name(resp, pos):
    while True:
        ln = resp[pos]
        if ln & 0xC0 == 0xC0:
            return pos + 2
        if ln == 0:
            return pos + 1
        pos += ln + 1

def parse_response(resp):
    """Return dict(rcode, ancount, ips[list[ipaddress]], soa_ttl)."""
    out = {"rcode": None, "ancount": 0, "ips": [], "soa_ttl": None}
    try:
        flags = struct.unpack(">H", resp[2:4])[0]
        out["rcode"] = flags & 0xF
        an, ns, ar = struct.unpack(">HHH", resp[6:12])
        out["ancount"] = an
        pos = parse_question(resp)[3]
        for section, count in (("an", an), ("ns", ns), ("ar", ar)):
            for _ in range(count):
                pos = _skip_name(resp, pos)
                rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", resp[pos:pos+10])
                rdata = resp[pos+10:pos+10+rdlen]
                if section == "an" and rtype == QTYPE_A and rdlen == 4:
                    out["ips"].append(ipaddress.ip_address(rdata))
                elif section == "an" and rtype == QTYPE_AAAA and rdlen == 16:
                    out["ips"].append(ipaddress.ip_address(rdata))
                elif section == "ns" and rtype == 6 and rdlen >= 4:  # SOA
                    minimum = struct.unpack(">I", rdata[-4:])[0]
                    out["soa_ttl"] = min(ttl, minimum)
                pos += 10 + rdlen
    except Exception:
        pass
    return out

def negative_ttl(resp):
    """TTL to cache NXDOMAIN/NODATA, or None if not a negative answer."""
    info = parse_response(resp)
    if info["rcode"] == 3 or (info["rcode"] == 0 and info["ancount"] == 0):
        ttl = info["soa_ttl"] if info["soa_ttl"] is not None else 60
        return max(1, min(int(ttl), 3600))
    return None

def _as_list(v):
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v if str(x)]
    return [str(v)] if str(v) else []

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
        self.panel_password = str(c.get("panel_password", "") or "")
        # Ordered upstream lists with failover; legacy single-string keys still work.
        self.proxy_upstreams = _as_list(c.get("proxy_upstreams", c.get("proxy_upstream", "")))
        self.proxy_upstream = self.proxy_upstreams[0] if self.proxy_upstreams else ""
        self.direct_upstreams = _as_list(c.get("direct_upstreams", []))
        self.doh_urls = _as_list(c.get("foreign_doh_urls", c.get("foreign_doh_url", "")))
        self.doh_url = self.doh_urls[0] if self.doh_urls else ""
        self.socks5 = c.get("socks5", "")
        self.timeout = float(c.get("upstream_timeout", 3))
        self.cache_max_ttl = int(c.get("cache_max_ttl", 600))
        self.cache_file = str(c.get("cache_file", "") or "")
        # Lists (legacy keys map onto phase-2 names)
        self.lists = {}
        self.rules = {}
        for key, _label in LIST_DEFS:
            lines = c.get(key, [])
            if key == "realip_list" and not lines:
                lines = c.get("realip_rules", [])
            if key == "client_ips":
                lines = c.get("client_ips", [])
            if key == "direct_ip_ranges" and not lines:
                lines = c.get("direct_cidrs", [])
            if key == "foreign_ip_ranges" and not lines:
                lines = c.get("foreign_cidrs", [])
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
        self.stats_lock = threading.Lock()
        self.started_at = time.time()
        self.query_count = 0
        self.cache_hits = 0
        self.query_log = deque(maxlen=500)
        self.sessions = set()
        self.health = {}  # upstream key -> {"fails": int, "until": float}
        self.health_lock = threading.Lock()
        self._load_cache()

    # ----- cache persistence -----
    def _load_cache(self):
        path = self.cfg.cache_file
        if not path or not os.path.exists(path):
            return
        try:
            with open(path, encoding="utf-8") as f:
                entries = json.load(f)
            now = time.time()
            for e in entries:
                if float(e["expiry"]) > now:
                    key = (e["route"], e["name"], int(e["qtype"]), bool(e.get("listed", False)))
                    self.cache[key] = (float(e["expiry"]), base64.b64decode(e["resp"]))
        except Exception as ex:
            print(f"[warn] cache load: {ex}", file=sys.stderr)

    def save_cache(self):
        path = self.cfg.cache_file
        if not path:
            return
        try:
            now = time.time()
            with self.lock:
                entries = [{"route": k[0], "name": k[1], "qtype": k[2], "listed": bool(k[3]) if len(k) > 3 else False, "expiry": v[0],
                            "resp": base64.b64encode(v[1]).decode()}
                           for k, v in self.cache.items() if v[0] > now]
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(entries, f)
            os.replace(tmp, path)
        except Exception as ex:
            print(f"[warn] cache save: {ex}", file=sys.stderr)

    def reload(self):
        with self.lock:
            self.cfg = Config(self.cfg.path)
            self.cache.clear()
        self._load_cache()

    # ----- upstream failover with health tracking -----
    def _try_upstreams(self, kind, candidates, fn):
        """Try candidates in order; skip ones in cooldown (3+ consecutive fails -> 60s)."""
        if not candidates:
            raise IOError(f"no {kind} upstreams configured")
        now = time.time()
        ordered, cooling = [], []
        with self.health_lock:
            for c in candidates:
                h = self.health.get((kind, c))
                if h and h["until"] > now:
                    cooling.append(c)
                else:
                    ordered.append(c)
        last_err = None
        for c in ordered + cooling:  # cooling ones last = half-open retry
            try:
                resp = fn(c)
                with self.health_lock:
                    self.health[(kind, c)] = {"fails": 0, "until": 0}
                return resp
            except Exception as e:
                last_err = e
                with self.health_lock:
                    h = self.health.setdefault((kind, c), {"fails": 0, "until": 0})
                    h["fails"] += 1
                    if h["fails"] >= 3:
                        h["until"] = time.time() + 60
        raise IOError(f"all {kind} upstreams failed: {last_err}")

    def query_proxy(self, packet):
        return self._try_upstreams("proxy", self.cfg.proxy_upstreams,
                                    lambda up: udp_forward(packet, up, self.cfg.timeout))

    def query_direct(self, packet):
        return self._try_upstreams("direct", self.cfg.direct_upstreams,
                                    lambda up: udp_forward(packet, up, self.cfg.timeout))

    def query_doh(self, packet):
        return self._try_upstreams("doh", self.cfg.doh_urls,
                                    lambda url: doh_query(packet, url, self.cfg.socks5, self.cfg.timeout))

    def log(self, client, qname, qtype, matched, decision):
        with self.stats_lock:
            self.query_count += 1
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
        key = (route, qname, qtype, client_ip in cfg.client_ips)
        stale = None
        if f["cache"] and not no_cache:
            with self.lock:
                hit = self.cache.get(key)
                if hit:
                    if hit[0] > time.time():
                        resp = bytearray(hit[1]); resp[0:2] = packet[0:2]
                        with self.stats_lock:
                            self.cache_hits += 1
                        self.log(client_ip, qname, qtype, matched, route + " (cache)")
                        return bytes(resp)
                    stale = hit[1]
        try:
            if route == "realip":
                resp = self.query_doh(packet)
            elif route == "proxy":
                resp = self.query_proxy(packet)
            else:
                resp = self.query_direct(packet)
            # IP-range filtering on A/AAAA answers.
            if qtype in (QTYPE_A, QTYPE_AAAA) and (cfg.direct_nets or cfg.foreign_nets):
                ips = parse_response(resp)["ips"]
                in_direct = any(ip in net for ip in ips for net in cfg.direct_nets)
                if route in ("proxy", "realip") and in_direct:
                    # Answer IP is in 直连IP段: force direct regardless of lists.
                    try:
                        resp = self.query_direct(packet)
                        route = "direct"
                        matched = "直连IP段"
                    except Exception:
                        pass
                elif route == "direct" and ips and not in_direct and cfg.foreign_nets and \
                        all(any(ip in net for net in cfg.foreign_nets) for ip in ips):
                    # Direct answer contains only 国外IP段 IPs: treat as polluted.
                    if client_ip in cfg.client_ips:
                        try:
                            resp = self.query_doh(packet)
                            matched = "国外IP段(污染重试)"
                        except Exception:
                            pass  # keep original direct answer on DoH failure
        except Exception as e:
            print(f"[warn] {qname} route={route}: {e}", file=sys.stderr)
            if f["serve_stale"] and stale is not None:
                resp = bytearray(stale); resp[0:2] = packet[0:2]
                self.log(client_ip, qname, qtype, matched, route + " (stale)")
                return bytes(resp)
            self.log(client_ip, qname, qtype, matched, "SERVFAIL")
            return build_empty_response(packet, qend, rcode=2)
        ttl = min_ttl(resp)
        neg = negative_ttl(resp) if not ttl else None
        if f["cache"] and not no_cache and (ttl or neg):
            store_ttl = min(ttl, cfg.cache_max_ttl) if ttl else neg
            with self.lock:
                self.cache[key] = (time.time() + store_ttl, resp)
            self.save_cache()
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
CSS = """
*{box-sizing:border-box}
:root{--bg:#04070f;--panel:rgba(10,18,36,.72);--panel2:rgba(13,25,48,.62);--line:rgba(56,189,248,.22);--line2:rgba(56,189,248,.45);--txt:#dbeafe;--mut:#7d93b8;--cy:#22d3ee;--bl:#38bdf8;--gr:#34d399;--rd:#fb7185;--am:#fbbf24}
html{scroll-behavior:smooth}
body{margin:0;font-family:"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:var(--txt);background:radial-gradient(900px 500px at 85% -10%,rgba(14,165,233,.20),transparent 60%),radial-gradient(700px 420px at -10% 110%,rgba(34,211,238,.13),transparent 60%),linear-gradient(160deg,#04070f,#060d1d 55%,#04070f);min-height:100vh}
body::before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(rgba(56,189,248,.045) 1px,transparent 1px),linear-gradient(90deg,rgba(56,189,248,.045) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(ellipse at 50% 0%,#000 30%,transparent 85%)}
a{color:var(--cy);text-decoration:none}
.mono,.num,td.num,textarea,input{font-family:Consolas,"SF Mono",Menlo,monospace}
.layout{display:flex;min-height:100vh;position:relative}
.side{width:264px;flex:0 0 264px;padding:22px 16px;border-right:1px solid var(--line);background:linear-gradient(180deg,rgba(6,12,26,.92),rgba(4,8,18,.85));backdrop-filter:blur(14px);position:sticky;top:0;height:100vh;overflow:auto}
.logo{display:flex;align-items:center;gap:12px;padding:4px 6px 18px;border-bottom:1px solid var(--line)}
.logo .orb{width:38px;height:38px;border-radius:50%;background:radial-gradient(circle at 35% 35%,#a5f3fc,#0891b2 55%,#164e63);box-shadow:0 0 18px rgba(34,211,238,.75),0 0 44px rgba(34,211,238,.3);animation:pulse 2.6s ease-in-out infinite}
@keyframes pulse{0%,100%{box-shadow:0 0 14px rgba(34,211,238,.55),0 0 34px rgba(34,211,238,.22)}50%{box-shadow:0 0 24px rgba(34,211,238,.95),0 0 58px rgba(34,211,238,.4)}}
.logo b{font-size:19px;letter-spacing:2px;color:#e0f2fe;text-shadow:0 0 12px rgba(56,189,248,.8)}
.logo small{display:block;color:var(--mut);letter-spacing:3px;font-size:10px;margin-top:2px}
.side h3{font-size:11px;letter-spacing:3px;color:var(--mut);margin:20px 8px 8px;font-weight:600}
.side a.item{display:flex;justify-content:space-between;align-items:center;padding:9px 12px;margin:2px 0;border-radius:10px;color:#b8cdea;border:1px solid transparent;transition:all .18s;font-size:14px}
.side a.item:hover{background:rgba(14,165,233,.12);border-color:var(--line);color:#e0f2fe;transform:translateX(3px);box-shadow:0 0 16px rgba(14,165,233,.18)}
.side a.item.on{background:linear-gradient(90deg,rgba(14,165,233,.28),rgba(34,211,238,.08));border-color:var(--line2);color:#fff;box-shadow:0 0 18px rgba(34,211,238,.28),inset 3px 0 0 var(--cy)}
.badge{font-family:Consolas,monospace;font-size:12px;color:var(--cy);background:rgba(34,211,238,.1);border:1px solid rgba(34,211,238,.35);padding:1px 8px;border-radius:20px;min-width:30px;text-align:center}
.main{flex:1;padding:26px 30px 60px;max-width:1180px;margin:0 auto;width:100%}
.topbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:20px}
h1{font-size:24px;margin:0;letter-spacing:2px;color:#f0f9ff;text-shadow:0 0 16px rgba(56,189,248,.55)}
h1 .sub{display:block;font-size:11px;color:var(--mut);letter-spacing:4px;margin-top:4px;text-shadow:none}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{font-size:12px;color:var(--mut);background:var(--panel);border:1px solid var(--line);border-radius:20px;padding:6px 12px;backdrop-filter:blur(8px)}
.chip b{color:var(--cy);font-family:Consolas,monospace;font-size:13px;text-shadow:0 0 8px rgba(34,211,238,.7)}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--gr);box-shadow:0 0 10px var(--gr);margin-right:6px;animation:pulse 2s infinite}
.card{background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:16px;padding:20px;margin:16px 0;backdrop-filter:blur(12px);box-shadow:0 8px 32px rgba(0,0,0,.45),inset 0 1px 0 rgba(165,243,252,.08);transition:border-color .2s,box-shadow .2s}
.card:hover{border-color:var(--line2);box-shadow:0 8px 36px rgba(0,0,0,.5),0 0 22px rgba(14,165,233,.14)}
.card h2{margin:0 0 14px;font-size:15px;letter-spacing:2px;color:#bae6fd}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:rgba(8,20,40,.55);border:1px solid var(--line);border-radius:12px;padding:14px;transition:all .18s}
.stat:hover{transform:translateY(-2px);border-color:var(--line2);box-shadow:0 0 18px rgba(34,211,238,.2)}
.stat .v{font-family:Consolas,monospace;font-size:24px;color:var(--cy);text-shadow:0 0 12px rgba(34,211,238,.65)}
.stat .k{font-size:12px;color:var(--mut);letter-spacing:2px;margin-top:4px}
.gauges{display:grid;grid-template-columns:1.15fr .85fr;gap:14px;margin:16px 0}
.gauge{background:linear-gradient(165deg,rgba(13,25,48,.72),rgba(6,12,26,.8));border:1px solid var(--line);border-radius:18px;padding:16px 14px 14px;text-align:center;transition:all .2s;box-shadow:inset 0 1px 0 rgba(165,243,252,.07),0 8px 28px rgba(0,0,0,.4)}
.gauge:hover{transform:translateY(-3px);border-color:var(--cy);box-shadow:0 0 26px rgba(34,211,238,.28)}
.gauge svg{width:100%;max-width:400px;height:auto;display:block;margin:0 auto}
.gauge.ring svg{max-width:250px}
.gauge .gv{font-family:Consolas,"SF Mono",monospace;font-size:21px;color:#a5f3fc;text-shadow:0 0 12px rgba(34,211,238,.8)}
.gauge .gk{font-size:12px;color:var(--mut);letter-spacing:3px;margin-top:4px}
.legend{margin-top:8px;text-align:left}
.lrow{display:flex;align-items:center;gap:8px;padding:5px 8px;border-top:1px solid rgba(56,189,248,.1);font-size:13px}
.lrow .dot2{width:9px;height:9px;border-radius:50%;flex:0 0 auto}
.lrow .lk{color:#c7d8f2;letter-spacing:1px}
.lrow .lv{margin-left:auto;font-family:Consolas,monospace;font-size:15px}
.lrow .ls{color:#5b7296;font-family:Consolas,monospace;font-size:11px;margin-left:8px}
.upchip{grid-column:1/-1;display:flex;align-items:center;gap:16px;background:linear-gradient(165deg,rgba(13,25,48,.72),rgba(6,12,26,.8));border:1px solid var(--line);border-radius:14px;padding:10px 18px;box-shadow:inset 0 1px 0 rgba(165,243,252,.07)}
.upchip svg{width:96px;height:auto;flex:0 0 auto}
.upchip .uv{font-family:Consolas,monospace;font-size:22px;color:#a5f3fc;text-shadow:0 0 12px rgba(34,211,238,.8)}
.upchip .uk{font-size:12px;color:var(--mut);letter-spacing:3px}
.upchip .us{color:#5b7296;font-size:11px;font-family:Consolas,monospace;margin-left:auto}
.needle{transition:transform 1s cubic-bezier(.34,1.4,.64,1)}
.arc{transition:stroke-dashoffset 1s ease}
.tick{stroke:rgba(125,147,184,.5);stroke-width:1.4}
@media(max-width:820px){.gauges{grid-template-columns:1fr}.upchip{flex-wrap:wrap}.upchip .us{margin-left:0}}
.feat{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px}
.sw{display:flex;justify-content:space-between;align-items:center;background:rgba(8,20,40,.5);border:1px solid var(--line);border-radius:12px;padding:12px 14px;cursor:pointer;transition:all .18s;font-size:14px}
.sw:hover{border-color:var(--line2)}
.sw input{display:none}
.sw .tk{width:42px;height:22px;border-radius:20px;background:#1e293b;border:1px solid var(--line);position:relative;transition:all .2s;flex:0 0 auto}
.sw .tk::after{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#64748b;transition:all .2s}
.sw input:checked+.tk{background:rgba(8,145,178,.55);border-color:var(--cy);box-shadow:0 0 12px rgba(34,211,238,.5)}
.sw input:checked+.tk::after{left:22px;background:#a5f3fc;box-shadow:0 0 8px rgba(165,243,252,.9)}
button,.btn{background:linear-gradient(180deg,rgba(14,165,233,.35),rgba(8,145,178,.25));color:#e0f2fe;border:1px solid var(--line2);border-radius:10px;padding:8px 18px;cursor:pointer;font-size:14px;letter-spacing:1px;transition:all .18s}
button:hover,.btn:hover{box-shadow:0 0 16px rgba(34,211,238,.45);transform:translateY(-1px);border-color:var(--cy)}
button.ghost{background:transparent;border-color:var(--line);color:#b8cdea;padding:5px 12px;font-size:13px}
button.danger{background:rgba(251,113,133,.12);border-color:rgba(251,113,133,.5);color:#fecdd3;padding:5px 12px;font-size:13px}
input[type=text],input[type=password],input:not([type]){background:rgba(4,10,22,.7);border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:7px 10px}
.loginwrap{max-width:380px;margin:14vh auto;padding:0 16px}
.loginwrap .card{text-align:center}
.loginwrap input[type=password]{width:100%;margin:12px 0;padding:11px 14px;font-size:15px}
.err{color:var(--rd);font-size:13px;margin-top:10px}
input:focus,textarea:focus{outline:none;border-color:var(--cy);box-shadow:0 0 12px rgba(34,211,238,.35)}
textarea{width:100%;height:340px;background:rgba(3,8,18,.85);color:#a5f3fc;border:1px solid var(--line);border-radius:12px;padding:14px;font-size:13px;line-height:1.6;resize:vertical}
.hint{color:var(--mut);font-size:13px;line-height:1.7}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:12px}
table{border-collapse:collapse;width:100%;font-size:13px}
th{background:rgba(14,165,233,.14);color:#7dd3fc;letter-spacing:1px;text-align:left;padding:10px 12px;border-bottom:1px solid var(--line2);white-space:nowrap}
td{padding:8px 12px;border-bottom:1px solid rgba(56,189,248,.1);color:#c7d8f2;vertical-align:middle}
tr:hover td{background:rgba(14,165,233,.07)}
.pill{font-size:11px;padding:2px 9px;border-radius:20px;border:1px solid;white-space:nowrap}
.pill.on{color:var(--gr);border-color:rgba(52,211,153,.5);background:rgba(52,211,153,.1)}
.pill.off{color:var(--mut);border-color:rgba(125,147,184,.4)}
.pill.bad{color:var(--rd);border-color:rgba(251,113,133,.5);background:rgba(251,113,133,.08)}
.pill.warn{color:var(--am);border-color:rgba(251,191,36,.5);background:rgba(251,191,36,.08)}
.pill.cy{color:var(--cy);border-color:rgba(34,211,238,.5);background:rgba(34,211,238,.08)}
.listgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.listcard{display:block;background:rgba(8,20,40,.55);border:1px solid var(--line);border-radius:14px;padding:16px;transition:all .18s}
.listcard:hover{transform:translateY(-3px);border-color:var(--cy);box-shadow:0 0 20px rgba(34,211,238,.25)}
.listcard .t{color:#e0f2fe;font-size:15px;letter-spacing:1px}
.listcard .n{font-family:Consolas,monospace;color:var(--cy);font-size:22px;margin-top:6px;text-shadow:0 0 10px rgba(34,211,238,.6)}
.listcard .s{color:var(--mut);font-size:12px;margin-top:2px}
.url{word-break:break-all;font-family:Consolas,monospace;font-size:12px;color:#93c5fd}
.acts form{display:inline}
.acts button{margin:1px 2px}
.foot{color:#47597a;font-size:12px;text-align:center;margin-top:28px;letter-spacing:2px}
@media(max-width:820px){.layout{flex-direction:column}.side{width:100%;flex:none;height:auto;position:static;border-right:none;border-bottom:1px solid var(--line)}.side nav{display:flex;flex-wrap:wrap;gap:4px}.side h3{width:100%}.side a.item{flex:1 1 auto}.main{padding:18px 14px 40px}textarea{height:260px}}
"""

def _fmt_uptime(sec):
    sec = int(sec)
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m, s = divmod(sec, 60)
    return (f"{d}天 " if d else "") + f"{h:02d}:{m:02d}:{s:02d}"

def _gauge_ratios(items):
    """One large semicircular dial, three colored needles/arcs. items: (label, frac, value_text, sub, color)."""
    cx, cy = 180, 172
    radii = (152, 128, 104)
    parts = []
    ticks = "".join(
        f'<line class=tick x1="{cx + 160 * _cos(a):.1f}" y1="{cy - 160 * _sin(a):.1f}" x2="{cx + 168 * _cos(a):.1f}" y2="{cy - 168 * _sin(a):.1f}"/>'
        for a in (0, 30, 60, 90, 120, 150, 180))
    needles = ""
    for (label, frac, value_text, sub, color), r in zip(items, radii):
        frac = max(0.0, min(1.0, frac))
        arc_len = 3.14159 * r
        off = arc_len * (1 - frac)
        ang = -90 + 180 * frac
        parts.append(
            f'<path d="M{cx - r} {cy} A{r} {r} 0 0 1 {cx + r} {cy}" fill=none stroke="rgba(56,189,248,.13)" stroke-width=11 stroke-linecap=round/>'
            f'<path class=arc d="M{cx - r} {cy} A{r} {r} 0 0 1 {cx + r} {cy}" fill=none stroke="{color}" stroke-width=11 stroke-linecap=round stroke-dasharray="{arc_len:.1f}" stroke-dashoffset="{off:.1f}" style="filter:drop-shadow(0 0 6px {color})"/>')
        needles += (f'<g class=needle style="transform:rotate({ang:.1f}deg);transform-origin:{cx}px {cy}px">'
                    f'<line x1={cx} y1={cy} x2={cx} y2={cy - r + 16} stroke="{color}" stroke-width=3 stroke-linecap=round style="filter:drop-shadow(0 0 4px {color})"/></g>')
    legend = "".join(
        f'<div class=lrow><span class=dot2 style="background:{color};box-shadow:0 0 8px {color}"></span>'
        f'<span class=lk>{html.escape(label)}</span><span class=lv style="color:{color}">{html.escape(value_text)}</span>'
        f'<span class=ls>{html.escape(sub)}</span></div>'
        for label, frac, value_text, sub, color in items)
    return (f'<div class=gauge><svg viewBox="0 0 360 190">{"".join(parts)}{ticks}{needles}'
            f'<circle cx={cx} cy={cy} r=9 fill="#0e7490" stroke="#22d3ee" stroke-width=2/></svg>'
            f'<div class=gk>比率总览</div><div class=legend>{legend}</div></div>')

def _cos(deg):
    import math
    return math.cos(math.radians(deg))

def _sin(deg):
    import math
    return math.sin(math.radians(deg))

def _frac_log(value, maxv=None):
    import math
    v = max(0, int(value))
    if maxv is None:
        maxv = 10 ** max(1, len(str(v))) if v else 10
        if maxv <= v:
            maxv *= 10
    if maxv <= 0:
        return 0.0
    return max(0.0, min(1.0, math.log10(v + 1) / math.log10(maxv + 1)))

def _gauge_counts(main_value, rings):
    """One ring dial: concentric arcs; center = main count. rings: (label, value, sub, color, maxv|None)."""
    radii = (88, 73, 58, 43)
    parts = ""
    for (label, value, sub, color, maxv), r in zip(rings, radii):
        frac = _frac_log(value, maxv)
        circ = 2 * 3.14159 * r
        off = circ * (1 - frac)
        parts += (f'<circle cx=100 cy=100 r={r} fill=none stroke="rgba(56,189,248,.13)" stroke-width=8/>'
                  f'<circle class=arc cx=100 cy=100 r={r} fill=none stroke="{color}" stroke-width=8 stroke-linecap=round stroke-dasharray="{circ:.1f}" stroke-dashoffset="{off:.1f}" transform="rotate(-90 100 100)" style="filter:drop-shadow(0 0 5px {color})"/>')
    legend = "".join(
        f'<div class=lrow><span class=dot2 style="background:{color};box-shadow:0 0 8px {color}"></span>'
        f'<span class=lk>{html.escape(label)}</span><span class=lv style="color:{color}">{int(value)}</span>'
        f'<span class=ls>{html.escape(sub)}</span></div>'
        for label, value, sub, color, maxv in rings)
    return (f'<div class="gauge ring"><svg viewBox="0 0 200 200">{parts}'
            f'<text x=100 y=100 text-anchor=middle class=gv fill="#a5f3fc">{int(main_value)}</text>'
            f'<text x=100 y=118 text-anchor=middle fill="#7d93b8" font-size=11>查询总数</text></svg>'
            f'<div class=gk>计数总览</div><div class=legend>{legend}</div></div>')

def _uptime_chip(up):
    frac = (up % 86400) / 86400
    arc_len = 3.14159 * 38
    off = arc_len * (1 - frac)
    return (f'<div class=upchip><svg viewBox="0 0 96 56">'
            f'<path d="M10 48 A38 38 0 0 1 86 48" fill=none stroke="rgba(56,189,248,.15)" stroke-width=7 stroke-linecap=round/>'
            f'<path class=arc d="M10 48 A38 38 0 0 1 86 48" fill=none stroke="#22d3ee" stroke-width=7 stroke-linecap=round stroke-dasharray="{arc_len:.1f}" stroke-dashoffset="{off:.1f}" style="filter:drop-shadow(0 0 5px rgba(34,211,238,.8))"/></svg>'
            f'<div><div class=uv>{_fmt_uptime(up)}</div><div class=uk>运行时间</div></div>'
            f'<span class=us>小弧按 24 小时满格</span></div>')

def page(title, body, active="", srv=None):
    cfg = srv.cfg if srv is not None else None
    side_lists = ""
    if cfg is not None:
        side_lists = "".join(
            f'<a class="item{" on" if active == k else ""}" href="/lists/{k}"><span>{label}</span><span class=badge>{len(cfg.lists[k])}</span></a>'
            for k, label in LIST_DEFS)
    chips = ""
    if srv is not None:
        with srv.stats_lock:
            qc, ch = srv.query_count, srv.cache_hits
        chips = (f'<div class=chips><span class=chip><span class=dot></span>运行中</span>'
                 f'<span class=chip>运行 <b>{_fmt_uptime(time.time() - srv.started_at)}</b></span>'
                 f'<span class=chip>查询 <b>{qc}</b></span>'
                 f'<span class=chip>缓存命中 <b>{ch}</b></span>'
                 f'<span class=chip>日志 <b>{len(srv.query_log)}</b></span></div>')
    nav = (f'<aside class=side><div class=logo><div class=orb></div><div><b>LocalDNS</b><small>CONTROL PANEL</small></div></div>'
           f'<nav><h3>控制台</h3>'
           f'<a class="item{" on" if active == "home" else ""}" href="/"><span>状态总览</span></a>'
           f'<a class="item{" on" if active == "lists" else ""}" href="/lists"><span>名单管理</span></a>'
           f'<a class="item{" on" if active == "subs" else ""}" href="/subscriptions"><span>广告拦截订阅</span></a>'
           f'<a class=item href="/#features"><span>功能开关</span></a>'
           f'<a class="item{" on" if active == "logs" else ""}" href="/logs"><span>查询日志</span></a>'
           + ('<a class=item href="/logout"><span>退出登录</span></a>' if cfg is not None and cfg.panel_password else '')
           + f'<h3>名单</h3>{side_lists}</nav></aside>')
    head = f'<div class=topbar><h1>{html.escape(title)}<span class=sub>LOCALDNS · DNS CONTROL</span></h1>{chips}</div>'
    return (f'<!DOCTYPE html><html lang=zh-CN><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
            f'<title>{html.escape(title)} · LocalDNS</title><style>{CSS}</style></head><body>'
            f'<div class=layout>{nav}<main class=main>{head}{body}<div class=foot>LOCALDNS CLONE · LAN ONLY</div></main></div></body></html>').encode("utf-8")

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
    def redirect(self, to, extra=None):
        self.send_response(303)
        self.send_header("Location", to)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
    def _token(self):
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            part = part.strip()
            if part.startswith("ld_session="):
                return part[len("ld_session="):]
        return ""
    def _authed(self):
        cfg = self.server_ref.cfg
        if not cfg.panel_password:
            return True
        return self._token() in self.server_ref.sessions
    def _login_page(self, err=""):
        body = (f'<div class=loginwrap><div class=card><div class=logo style="justify-content:center;border:none">'
                f'<div class=orb></div><div><b>LocalDNS</b><small>CONTROL PANEL</small></div></div>'
                f'<form method=post action=/login><input type=password name=password placeholder="面板密码" autofocus>'
                f'<button style="width:100%">登录</button></form>'
                + (f'<div class=err>{html.escape(err)}</div>' if err else '') + '</div></div>')
        return (f'<!DOCTYPE html><html lang=zh-CN><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
                f'<title>登录 · LocalDNS</title><style>{CSS}</style></head><body>{body}</body></html>').encode("utf-8")
    def do_GET(self):
        srv = self.server_ref
        cfg = srv.cfg
        path = urlparse(self.path).path
        if cfg.panel_password:
            if path == "/login":
                return self.redirect("/") if self._authed() else self.send_html(self._login_page())
            if path == "/logout":
                srv.sessions.discard(self._token())
                return self.redirect("/login", [("Set-Cookie", "ld_session=; Path=/; Max-Age=0; HttpOnly")])
            if not self._authed():
                return self.redirect("/login")
        if path == "/":
            with srv.stats_lock:
                qc, ch = srv.query_count, srv.cache_hits
            sub_rules = sum(len(s.get("rules", [])) for s in cfg.raw.get("subscriptions", []) if s.get("enabled", True))
            logn = len(srv.query_log)
            blocked = sum(1 for e in srv.query_log if e["decision"] == "blocked")
            fails = sum(1 for e in srv.query_log if e["decision"] == "SERVFAIL")
            hit_rate = (ch / qc) if qc else 0.0
            block_rate = (blocked / logn) if logn else 0.0
            ok_rate = (1 - fails / logn) if logn else 1.0
            up = time.time() - srv.started_at
            stats = "".join([
                _gauge_ratios([
                    ("缓存命中率", hit_rate, f"{hit_rate * 100:.1f}%", f"命中 {ch} / 查询 {qc}", "#22d3ee"),
                    ("拦截占比", block_rate, f"{block_rate * 100:.1f}%", f"拦截 {blocked} / 日志 {logn}", "#fb7185"),
                    ("上游成功率", ok_rate, f"{ok_rate * 100:.1f}%", f"失败 {fails} / 日志 {logn}", "#34d399"),
                ]),
                _gauge_counts(qc, [
                    ("日志条数", logn, "上限 500", "#22d3ee", 500),
                    ("名单条目", sum(len(cfg.lists[k]) for k, _ in LIST_DEFS), "全部名单合计", "#38bdf8", None),
                    ("订阅规则", sub_rules, "启用中的订阅", "#818cf8", None),
                    ("名单客户端", len(cfg.lists["client_ips"]), "走代理的客户端", "#34d399", None),
                ]),
                _uptime_chip(up),
            ])
            rows = "".join(
                f'<label class=sw><span>{label}</span><input type=checkbox name="{k}" {"checked" if cfg.features[k] else ""}><span class=tk></span></label>'
                for k, label in FEATURE_DEFS)
            counts = "".join(f'<tr><td><a href="/lists/{k}">{label}</a></td><td class=num>{len(cfg.lists[k])}</td></tr>' for k, label in LIST_DEFS)
            body = (f'<div class=gauges>{stats}</div>'
                    f'<div class=card id=features><h2>功能开关</h2><form method=post action=/features><div class=feat>{rows}</div><p><button>保存开关</button></p></form></div>'
                    f'<div class=card><h2>名单概览</h2><div class=tw><table><tr><th>名单</th><th>条数</th></tr>{counts}</table></div></div>')
            return self.send_html(page("状态总览", body, "home", srv))
        if path == "/lists":
            cards = "".join(
                f'<a class=listcard href="/lists/{k}"><div class=t>{label}</div><div class=n>{len(cfg.lists[k])}</div><div class=s>条规则 · 点击编辑</div></a>'
                for k, label in LIST_DEFS)
            return self.send_html(page("名单管理", f'<div class=listgrid>{cards}</div>', "lists", srv))
        if path.startswith("/lists/"):
            key = path.split("/")[2]
            label = dict(LIST_DEFS).get(key)
            if not label:
                return self.send_html(page("404", '<div class=card>无此名单</div>', "", srv), 404)
            text = html.escape("\n".join(cfg.lists[key]))
            body = (f'<div class=card><form method=post action="/lists/{key}"><textarea name=rules>{text}</textarea>'
                    f'<p class=hint>一行一条：域名 / full: / keyword: / regexp:；客户端名单填 IP；重定向填「域名 IP」。保存立即生效，无需重启。当前 <span class=num>{len(cfg.lists[key])}</span> 条。</p>'
                    f'<button>保存</button> <a class="btn ghost" href="/lists">返回名单管理</a></form></div>')
            return self.send_html(page(label, body, key, srv))
        if path == "/subscriptions":
            rows = ""
            for i, sub in enumerate(cfg.raw.get("subscriptions", [])):
                en = sub.get("enabled", True)
                rows += (f"<tr><td><span class=\"pill {'on' if en else 'off'}\">{'启用' if en else '停用'}</span></td>"
                         f"<td>{html.escape(sub.get('name',''))}</td>"
                         f"<td class=url>{html.escape(sub.get('url',''))}</td><td class=num>{len(sub.get('rules', []))}</td>"
                         f"<td>{'是' if sub.get('auto_update') else '否'}</td><td class=num>{html.escape(sub.get('last_update',''))}</td>"
                         f'<td class=acts><form method=post action=/subscriptions><input type=hidden name=idx value={i}>'
                         f'<button class=ghost name=act value=update>更新</button><button class=ghost name=act value=toggle>启停</button>'
                         f'<button class=danger name=act value=delete>删除</button></form></td></tr>')
            add = ('<div class=card><h2>添加订阅</h2><form method=post action=/subscriptions>'
                   '名称 <input name=name> 地址 <input name=url size=60> '
                   '<label><input type=checkbox name=auto_update> 自动更新</label> '
                   '<button name=act value=add>添加订阅</button></form></div>')
            body = add + f'<div class=card><h2>订阅列表</h2><div class=tw><table><tr><th>启用</th><th>名称</th><th>订阅地址</th><th>规则数</th><th>自动更新</th><th>上次更新</th><th>操作</th></tr>{rows}</table></div></div>'
            return self.send_html(page("广告拦截规则", body, "subs", srv))
        if path == "/logs":
            def pill(d):
                cls = "bad" if d in ("blocked", "SERVFAIL") else ("warn" if d.startswith("empty") else ("cy" if "cache" in d else "on"))
                return f'<span class="pill {cls}">{html.escape(d)}</span>'
            rows = "".join(f"<tr><td class=num>{e['time']}</td><td class=num>{html.escape(e['client'])}</td><td>{html.escape(e['name'])}</td><td>{e['type']}</td><td>{html.escape(e['list'])}</td><td>{pill(e['decision'])}</td></tr>" for e in list(srv.query_log))
            return self.send_html(page("查询日志", f'<div class=card><div class=tw><table><tr><th>时间</th><th>客户端</th><th>域名</th><th>类型</th><th>命中名单</th><th>决定</th></tr>{rows}</table></div></div>', "logs", srv))
        return self.send_html(page("404", '<div class=card>页面不存在</div>', "", srv), 404)

    def do_POST(self):
        srv = self.server_ref
        cfg = srv.cfg
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(n).decode("utf-8"))
        def val(k, d=""):
            return form.get(k, [d])[0]
        if path == "/login":
            if cfg.panel_password and secrets.compare_digest(val("password"), cfg.panel_password):
                tok = secrets.token_hex(16)
                srv.sessions.add(tok)
                return self.redirect("/", [("Set-Cookie", f"ld_session={tok}; Path=/; HttpOnly; SameSite=Lax")])
            return self.send_html(self._login_page("密码错误"), 401)
        if cfg.panel_password and not self._authed():
            return self.redirect("/login")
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
        return self.send_html(page("404", '<div class=card>页面不存在</div>', "", srv), 404)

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
    def cache_saver():
        while True:
            time.sleep(60)
            srv.save_cache()
    threading.Thread(target=cache_saver, daemon=True).start()
    try:
        srv.serve_udp()
    finally:
        srv.save_cache()

if __name__ == "__main__":
    main()
