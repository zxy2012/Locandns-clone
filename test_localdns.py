#!/usr/bin/env python3
"""Smoke tests with local stub upstreams (no external network)."""
import json, socket, struct, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
import localdns

def build_query(name, qtype, tid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, 1)

def build_answer(query, ip_bytes, qtype):
    name, qt, qc, qend = localdns.parse_question(query)
    tid = struct.unpack(">H", query[:2])[0]
    hdr = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
    rr = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(ip_bytes)) + ip_bytes
    return hdr + query[12:qend] + rr

class StubUDP(threading.Thread):
    def __init__(self, ip_bytes, qtype):
        super().__init__(daemon=True)
        self.ip, self.qtype, self.hits = ip_bytes, qtype, 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
    def run(self):
        while True:
            data, addr = self.sock.recvfrom(65535)
            self.hits += 1
            rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rs.connect(addr)
            rs.send(build_answer(data, self.ip, self.qtype))
            rs.close()

class DohHandler(BaseHTTPRequestHandler):
    hits = 0
    def do_POST(self):
        DohHandler.hits += 1
        body = self.rfile.read(int(self.headers["Content-Length"]))
        resp = build_answer(body, socket.inet_pton(socket.AF_INET6, "2404:6800:4005:1::1"), 28)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)
    def log_message(self, *a):
        pass

class TestLocalDNS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proxy = StubUDP(socket.inet_aton("198.18.0.7"), 1); cls.proxy.start()
        cls.direct = StubUDP(socket.inet_aton("1.2.3.4"), 1); cls.direct.start()
        cls.doh = HTTPServer(("127.0.0.1", 0), DohHandler)
        threading.Thread(target=cls.doh.serve_forever, daemon=True).start()
        cfg = {
            "port": 0, "client_ips": ["127.0.0.1"],
            "proxy_upstream": f"127.0.0.1:{cls.proxy.port}",
            "direct_upstreams": [f"127.0.0.1:{cls.direct.port}"],
            "foreign_doh_url": f"http://127.0.0.1:{cls.doh.server_port}/dns-query",
            "socks5": "",
            "realip_rules": [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"],
            "aaaa_only_rules": [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"],
            "block_aaaa": False,
        }
        with open("/tmp/test_cfg.json", "w") as f:
            json.dump(cfg, f)
        cls.srv = localdns.Server(localdns.Config("/tmp/test_cfg.json"))
        # Sandbox blocks UDP replies; stub udp_forward in-process (routing logic still exercised).
        cls.fwd_calls = []
        def fake_fwd(packet, server, timeout):
            cls.fwd_calls.append(server)
            if server.endswith(str(cls.proxy.port)):
                return build_answer(packet, socket.inet_aton("198.18.0.7"), 1)
            return build_answer(packet, socket.inet_aton("1.2.3.4"), 1)
        localdns.udp_forward = fake_fwd

    def ancount(self, resp):
        return struct.unpack(">H", resp[6:8])[0]

    def test_aaaa_only_empty_a(self):
        resp = self.srv.resolve(build_query("rr1---sn-abc.googlevideo.com", 1), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 0)
        self.assertEqual(struct.unpack(">H", resp[2:4])[0] & 0xF, 0)  # NOERROR

    def test_realip_via_doh(self):
        before = DohHandler.hits
        resp = self.srv.resolve(build_query("rr2---sn-xyz.googlevideo.com", 28), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 1)
        self.assertEqual(DohHandler.hits, before + 1)
        self.assertIn(socket.inet_pton(socket.AF_INET6, "2404:6800:4005:1::1"), resp)

    def test_listed_proxy(self):
        resp = self.srv.resolve(build_query("example.com", 1), "127.0.0.1")
        self.assertIn(f"127.0.0.1:{self.proxy.port}", self.fwd_calls)
        self.assertIn(socket.inet_aton("198.18.0.7"), resp)

    def test_unlisted_direct(self):
        resp = self.srv.resolve(build_query("example.org", 1), "10.0.0.99")
        self.assertIn(f"127.0.0.1:{self.direct.port}", self.fwd_calls)
        self.assertIn(socket.inet_aton("1.2.3.4"), resp)

    def test_rule_formats(self):
        self.assertTrue(localdns.Rule("google.com").match("www.google.com"))
        self.assertTrue(localdns.Rule("full:google.com").match("google.com"))
        self.assertFalse(localdns.Rule("full:google.com").match("www.google.com"))
        self.assertTrue(localdns.Rule("keyword:google").match("www.google.com"))

class SubHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"# comment\n||ads.example.com^\n0.0.0.0 tracker.example.net\nplain.example.org\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

class TestPhase2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sub_srv = HTTPServer(("127.0.0.1", 0), SubHandler)
        threading.Thread(target=cls.sub_srv.serve_forever, daemon=True).start()
        cls.doh = HTTPServer(("127.0.0.1", 0), DohHandler)
        threading.Thread(target=cls.doh.serve_forever, daemon=True).start()
        cfg = {
            "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
            "proxy_upstream": "127.0.0.1:9",
            "direct_upstreams": ["127.0.0.1:9"],
            "foreign_doh_url": f"http://127.0.0.1:{cls.doh.server_port}/dns-query",
            "socks5": "",
            "realip_list": [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"],
            "pcdn_list": [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"],
            "pcdn_ipv4_rules": [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"],
            "pcdn_ipv6_rules": [],
            "features": {"request_block": True, "ad_block": True, "block_aaaa": False,
                         "type_block": False, "cache": True, "serve_stale": False,
                         "listed_proxy_only": True},
            "subscriptions": [{"name": "test", "url": f"http://127.0.0.1:{cls.sub_srv.server_port}/rules.txt",
                               "enabled": True, "auto_update": False, "last_update": "", "rules": []}],
        }
        cls.cfg_path = "/tmp/test_cfg2.json"
        with open(cls.cfg_path, "w") as f:
            json.dump(cfg, f)
        cls.srv = localdns.Server(localdns.Config(cls.cfg_path))
        cls.fwd_calls = []
        def fake_fwd(packet, server, timeout):
            cls.fwd_calls.append(server)
            name, qt, qc, qend = localdns.parse_question(packet)
            if qt == 28:
                return build_answer(packet, socket.inet_pton(socket.AF_INET6, "2404:6800:4005:1::1"), 28)
            return build_answer(packet, socket.inet_aton("198.18.0.7"), 1)
        localdns.udp_forward = fake_fwd

    def ancount(self, resp):
        return struct.unpack(">H", resp[6:8])[0]

    def test_pcdn_intersection(self):
        # A empty (in PCDN名单 AND IPv4规则), AAAA passes via DoH
        resp = self.srv.resolve(build_query("rr1---sn-abc.googlevideo.com", 1), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 0)
        resp = self.srv.resolve(build_query("rr1---sn-abc.googlevideo.com", 28), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 1)

    def test_pcdn_list_alone_does_not_block_a(self):
        # Name in PCDN名单 but NOT in IPv4规则 -> A passes (proxy answer)
        cfg = self.srv.cfg
        cfg.raw["pcdn_ipv4_rules"] = []
        cfg.save(); self.srv.reload()
        resp = self.srv.resolve(build_query("rr9---sn-zzz.googlevideo.com", 1), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 1)
        cfg.raw["pcdn_ipv4_rules"] = [r"regexp:^rr?\d+---sn-.*\.googlevideo\.com$"]
        cfg.save(); self.srv.reload()

    def test_subscription_parse_and_block(self):
        n = localdns.update_subscription(self.srv.cfg, 0)
        self.assertEqual(n, 3)
        self.srv.reload()
        resp = self.srv.resolve(build_query("ads.example.com", 1), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 0)
        resp = self.srv.resolve(build_query("www.tracker.example.net", 1), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 0)
        # googlevideo realip name not blocked by subscription
        resp = self.srv.resolve(build_query("rr3---sn-q.googlevideo.com", 28), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 1)

    def test_https_type_block_toggle(self):
        resp = self.srv.resolve(build_query("example.com", 65), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 1)  # forwarded (stub answers)
        self.srv.cfg.raw["features"]["type_block"] = True
        self.srv.cfg.save(); self.srv.reload()
        resp = self.srv.resolve(build_query("example.com", 65), "127.0.0.1")
        self.assertEqual(self.ancount(resp), 0)
        self.srv.cfg.raw["features"]["type_block"] = False
        self.srv.cfg.save(); self.srv.reload()

    def test_panel_save_hot_reload(self):
        from http.server import ThreadingHTTPServer
        from urllib.request import urlopen, Request
        from urllib.parse import urlencode
        localdns.PanelHandler.server_ref = self.srv
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), localdns.PanelHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_port
        try:
            data = urlencode({"rules": "blocked.example.com"}).encode()
            req = Request(f"http://127.0.0.1:{port}/lists/block_list", data=data, method="POST")
            urlopen(req, timeout=5).read()
            resp = self.srv.resolve(build_query("blocked.example.com", 1), "127.0.0.1")
            self.assertEqual(self.ancount(resp), 0)  # decision changed without restart
            page = urlopen(f"http://127.0.0.1:{port}/logs", timeout=5).read().decode()
            self.assertIn("blocked.example.com", page)
        finally:
            httpd.shutdown()

def build_nxdomain(query, soa_ttl=120, minimum=30):
    name, qt, qc, qend = localdns.parse_question(query)
    tid = struct.unpack(">H", query[:2])[0]
    hdr = struct.pack(">HHHHHH", tid, 0x8183, 1, 0, 1, 0)
    rdata = b"\x00\x00" + struct.pack(">IIIII", 1, 3600, 600, 86400, minimum)
    rr = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, soa_ttl, len(rdata)) + rdata
    return hdr + query[12:qend] + rr

class TestOptimizations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import os
        cls.cache_file = "/tmp/test_cache_opt.json"
        if os.path.exists(cls.cache_file):
            os.remove(cls.cache_file)
        cls.doh = HTTPServer(("127.0.0.1", 0), DohHandler)
        threading.Thread(target=cls.doh.serve_forever, daemon=True).start()
        cfg = {
            "port": 0, "panel_port": 0, "client_ips": ["127.0.0.1"],
            "panel_password": "testpass",
            "proxy_upstreams": ["badproxy:1", "goodproxy:2"],
            "direct_upstreams": ["baddirect:1", "gooddirect:2"],
            "foreign_doh_urls": ["http://127.0.0.1:1/dns-query",
                                 f"http://127.0.0.1:{cls.doh.server_port}/dns-query"],
            "socks5": "",
            "cache_file": cls.cache_file,
            "direct_list": ["polluted.example.com", "staydirect.example.com"],
            "foreign_ip_ranges": ["1.2.3.0/24"],
            "features": {"request_block": True, "ad_block": True, "block_aaaa": False,
                         "type_block": False, "cache": True, "serve_stale": False,
                         "listed_proxy_only": True},
        }
        cls.cfg_path = "/tmp/test_cfg_opt.json"
        with open(cls.cfg_path, "w") as f:
            json.dump(cfg, f)
        cls.srv = localdns.Server(localdns.Config(cls.cfg_path))
        cls.calls = []
        def fake_fwd(packet, server, timeout):
            cls.calls.append(server)
            if server.startswith("bad"):
                raise IOError("stub failure")
            name, qt, qc, qend = localdns.parse_question(packet)
            if name == "nx.example.com":
                return build_nxdomain(packet)
            if server.startswith("gooddirect"):
                return build_answer(packet, socket.inet_aton("1.2.3.4"), 1)
            return build_answer(packet, socket.inet_aton("198.18.0.7"), 1)
        localdns.udp_forward = fake_fwd

    def ancount(self, resp):
        return struct.unpack(">H", resp[6:8])[0]

    def test_proxy_failover(self):
        before = len(self.calls)
        resp = self.srv.resolve(build_query("failover.example.com", 1), "127.0.0.1")
        self.assertIn(socket.inet_aton("198.18.0.7"), resp)
        self.assertEqual(self.calls[before:before+2], ["badproxy:1", "goodproxy:2"])

    def test_doh_failover(self):
        hits = DohHandler.hits
        resp = self.srv.resolve(build_query("rr5---sn-a.googlevideo.com", 28), "127.0.0.1")
        # realip list empty here; listed client -> proxy. Use direct DoH call instead:
        resp = self.srv.query_doh(build_query("dohfail.example.com", 28))
        self.assertEqual(self.ancount(resp), 1)
        self.assertEqual(DohHandler.hits, hits + 1)

    def test_negative_cache_and_persistence(self):
        before = self.calls.count("goodproxy:2")
        resp = self.srv.resolve(build_query("nx.example.com", 1), "127.0.0.1")
        self.assertEqual(struct.unpack(">H", resp[2:4])[0] & 0xF, 3)  # NXDOMAIN
        mid = self.calls.count("goodproxy:2")
        self.assertEqual(mid, before + 1)
        resp = self.srv.resolve(build_query("nx.example.com", 1), "127.0.0.1")
        self.assertEqual(self.calls.count("goodproxy:2"), mid)  # cached, no upstream
        self.srv.save_cache()
        srv2 = localdns.Server(localdns.Config(self.cfg_path))
        resp = srv2.resolve(build_query("nx.example.com", 1), "127.0.0.1")
        self.assertEqual(struct.unpack(">H", resp[2:4])[0] & 0xF, 3)
        self.assertEqual(self.calls.count("goodproxy:2"), mid)  # loaded from disk

    def test_polluted_direct_retries_doh(self):
        hits = DohHandler.hits
        resp = self.srv.resolve(build_query("polluted.example.com", 1), "127.0.0.1")
        self.assertEqual(DohHandler.hits, hits + 1)  # direct answer 1.2.3.4 in foreign range -> DoH
        self.assertIn(socket.inet_pton(socket.AF_INET6, "2404:6800:4005:1::1"), resp)
        # unlisted client: unchanged direct answer
        hits = DohHandler.hits
        resp = self.srv.resolve(build_query("polluted.example.com", 1), "10.0.0.99")
        self.assertIn(socket.inet_aton("1.2.3.4"), resp)
        self.assertEqual(DohHandler.hits, hits)

    def test_direct_cidr_stays_direct(self):
        self.srv.cfg.raw["direct_ip_ranges"] = ["1.2.3.0/24"]
        self.srv.cfg.save(); self.srv.reload()
        try:
            hits = DohHandler.hits
            resp = self.srv.resolve(build_query("staydirect.example.com", 1), "127.0.0.1")
            self.assertIn(socket.inet_aton("1.2.3.4"), resp)
            self.assertEqual(DohHandler.hits, hits)  # direct range wins, no DoH retry
        finally:
            self.srv.cfg.raw["direct_ip_ranges"] = []
            self.srv.cfg.save(); self.srv.reload()

    def test_panel_login(self):
        import http.client
        from http.server import ThreadingHTTPServer
        from urllib.parse import urlencode
        localdns.PanelHandler.server_ref = self.srv
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), localdns.PanelHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_port
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/"); r = c.getresponse(); r.read()
            self.assertEqual(r.status, 303)
            self.assertEqual(r.getheader("Location"), "/login")
            c.request("POST", "/login", urlencode({"password": "wrong"}),
                      {"Content-Type": "application/x-www-form-urlencoded"})
            r = c.getresponse(); r.read()
            self.assertEqual(r.status, 401)
            c.request("POST", "/login", urlencode({"password": "testpass"}),
                      {"Content-Type": "application/x-www-form-urlencoded"})
            r = c.getresponse(); r.read()
            self.assertEqual(r.status, 303)
            cookie = r.getheader("Set-Cookie")
            self.assertIn("HttpOnly", cookie)
            c.request("GET", "/", headers={"Cookie": cookie.split(";")[0]})
            r = c.getresponse(); body = r.read().decode()
            self.assertEqual(r.status, 200)
            self.assertIn("状态总览", body)
        finally:
            httpd.shutdown()

if __name__ == "__main__":
    unittest.main(verbosity=2)
