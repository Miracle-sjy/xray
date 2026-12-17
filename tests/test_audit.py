"""Zero-dependency automated regression & security test suite for Xray Control Plane."""

from __future__ import annotations

import gzip
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import archive
import credential_admin
import dev_server
import geo
import management
import notifier
import qr_gen
import server


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class FullProjectAuditTests(unittest.TestCase):
    def test_01_syntax_and_dom_integrity(self):
        for py in sorted(REPO.glob("*.py")):
            py_compile.compile(str(py), doraise=True)
        self.assertFalse((REPO / "index.html").exists())

        for html_name in ("admin.html", "user.html", "login.html"):
            text = (REPO / html_name).read_text(encoding="utf-8")
            ids = set(re.findall(r'\bid="([^"]+)"', text))
            queried = set(re.findall(r"""\$\(['"]#([A-Za-z0-9_-]+)['"]\)""", text))
            self.assertEqual(queried - ids, set(), f"Missing IDs in {html_name}")

        admin_ids = set(re.findall(r'\bid="([^"]+)"', (REPO / "admin.html").read_text(encoding="utf-8")))
        ops_queried = set(re.findall(r"""\$ops\(['"]#([A-Za-z0-9_-]+)['"]\)""", (REPO / "operations.js").read_text(encoding="utf-8")))
        self.assertEqual(ops_queried - admin_ids, set())

        node_bin = shutil.which("node")
        if node_bin:
            script_re = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                ops = tmp_path / "operations.mjs"
                ops.write_text((REPO / "operations.js").read_text(encoding="utf-8"), encoding="utf-8")
                r = subprocess.run([node_bin, "--check", str(ops)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                for html_name in ("admin.html", "user.html", "login.html"):
                    text = (REPO / html_name).read_text(encoding="utf-8")
                    for idx, code in enumerate(script_re.findall(text)):
                        f = tmp_path / f"{html_name}.{idx}.js"
                        f.write_text(code, encoding="utf-8")
                        r = subprocess.run([node_bin, "--check", str(f)], capture_output=True, text=True)
                        self.assertEqual(r.returncode, 0, f"{html_name}[{idx}]: {r.stderr}")

    def test_02_qr_encoder_and_cache(self):
        uri = (
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?"
            "encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.cloudflare.com"
            "&fp=chrome&pbk=testpbk123&sid=01020304&type=tcp#%E6%B5%8B%E8%AF%95%E8%8A%82%E7%82%B9"
        )
        cache = qr_gen.QRCache(max_entries=16)
        png, d1 = cache.get_or_render(uri, "png")
        svg, d2 = cache.get_or_render(uri, "svg")
        self.assertEqual(d1, d2)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertIn(b"<svg ", svg)
        png_cached, _ = cache.get_or_render(uri, "png")
        self.assertIs(png, png_cached)

    def test_03_archive_incremental_tail_delta_and_out_of_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            arc = archive.AccessArchive(f"{tmp}/access.db")
            try:
                now = int(time.time())
                base_us = now * 1_000_000
                arc.ingest([
                    {
                        "journal_cursor": "c1", "timestamp": "2026-12-16T06:00:00+00:00",
                        "epoch_us": base_us, "device_id": "dev-a@internal",
                        "source_ip": "198.51.100.1", "target": "google.com",
                        "target_port": 443, "transport": "tcp", "route": "socks-a",
                    },
                    {
                        "journal_cursor": "c2", "timestamp": "2026-12-16T04:00:00+00:00",
                        "epoch_us": base_us - 7200 * 1_000_000, "device_id": "dev-a@internal",
                        "source_ip": "198.51.100.1", "target": "cloudflare.com",
                        "target_port": 443, "transport": "tcp", "route": "socks-a",
                    },
                ], "c2")
                counts_1h = arc.count_connections_by_device(
                    ["dev-a@internal"], from_us=base_us - 1800 * 1_000_000,
                )
                self.assertEqual(counts_1h, {"dev-a@internal": 1})

                arc.ingest([
                    {
                        "journal_cursor": "c3", "timestamp": "2026-12-16T06:01:00+00:00",
                        "epoch_us": base_us + 10_000_000, "device_id": "dev-a@internal",
                        "source_ip": "198.51.100.2", "target": "github.com",
                        "target_port": 443, "transport": "tcp", "route": "socks-a",
                    },
                ], "c3")
                counts_after = arc.count_connections_by_device(
                    ["dev-a@internal"], from_us=base_us - 1800 * 1_000_000,
                )
                self.assertEqual(counts_after, {"dev-a@internal": 2})

                trend1 = arc.hourly_connection_trend(24)
                self.assertEqual(sum(b["count"] for b in trend1), 3)
                arc.ingest([
                    {
                        "journal_cursor": "c4", "timestamp": "2026-12-16T06:02:00+00:00",
                        "epoch_us": base_us + 20_000_000, "device_id": "dev-b@internal",
                        "source_ip": "198.51.100.3", "target": "openai.com",
                        "target_port": 443, "transport": "tcp", "route": "socks-b",
                    },
                ], "c4")
                trend2 = arc.hourly_connection_trend(24)
                self.assertEqual(sum(b["count"] for b in trend2), 4)

                res = arc.search(target="github")
                self.assertEqual(len(res["events"]), 1)
                deleted = arc.prune_oldest(1)
                self.assertEqual(deleted, 1)
                self.assertEqual(arc.stats()["total"], 3)
            finally:
                arc.close()

    def test_04_batched_metering_and_restart_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = management.ManagementStore(f"{tmp}/mgmt.db")
            try:
                u = store.create_user(
                    username="alice", display_name="Alice", password="alice-password-123",
                )
                owners = {"dev-1@internal": u["id"], "dev-2@internal": ""}

                updated1 = store.record_stats_poll({
                    "dev-1@internal": {"uplink": 1000, "downlink": 4000},
                    "dev-2@internal": {"uplink": 500, "downlink": 1500},
                }, owners)
                self.assertEqual(updated1, 2)

                updated2 = store.record_stats_poll({
                    "dev-1@internal": {"uplink": 1000, "downlink": 4000},
                    "dev-2@internal": {"uplink": 500, "downlink": 1500},
                }, owners)
                self.assertEqual(updated2, 0)

                updated3 = store.record_stats_poll({
                    "dev-1@internal": {"uplink": 200, "downlink": 800},
                }, owners)
                self.assertEqual(updated3, 1)

                traffic = store.list_credential_traffic()
                self.assertEqual(traffic["dev-1@internal"]["bytes_out"], 1200)
                self.assertEqual(traffic["dev-1@internal"]["bytes_in"], 4800)
                self.assertEqual(traffic["dev-2@internal"]["total_bytes"], 2000)
                self.assertEqual(store.billing_summary(u["id"])["usage"]["total_bytes"], 6000)
            finally:
                store.close()

    def test_05_credential_admin_lifecycle_and_egress_pruning(self):
        config = {
            "inbounds": [{
                "tag": "vless-reality-in", "port": 443, "protocol": "vless",
                "settings": {"clients": [{"id": "00000000-0000-0000-0000-000000000001", "email": "legacy-shared@internal", "flow": "xtls-rprx-vision"}]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverNames": ["www.cloudflare.com"], "privateKey": "priv", "shortIds": ["0102"]}},
            }],
            "outbounds": [
                {"tag": "socks-egress", "protocol": "socks", "settings": {"servers": [{"address": "198.51.100.1", "port": 1080}]}},
                {"tag": "block", "protocol": "blackhole", "settings": {}},
            ],
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
                {"type": "field", "ruleTag": "block-quic-udp443", "network": "udp", "port": "443", "outboundTag": "block"},
                {"type": "field", "inboundTag": ["vless-reality-in"], "outboundTag": "socks-egress"},
            ]},
        }
        registry = {"version": 1, "devices": [{"id": "legacy-shared@internal", "name": "默认", "enabled": True}]}

        cid = credential_admin.add_credential(
            config, registry, "测试住宅", egress_proxy="203.0.113.55:7777:user1:pass1", note="测试备注",
        )
        self.assertEqual(config["routing"]["rules"][0]["outboundTag"], "api")
        self.assertEqual(config["routing"]["rules"][1]["outboundTag"], "block")
        self.assertEqual(config["routing"]["rules"][2]["user"], [cid])
        self.assertEqual(config["routing"]["rules"][2]["outboundTag"], "socks-residential-55")

        orig_uuid = next(u["id"] for u in config["inbounds"][0]["settings"]["clients"] if u["email"] == cid)
        self.assertTrue(credential_admin.toggle_credential(config, registry, cid, False, reason="manual"))
        self.assertFalse(any(u["email"] == cid for u in config["inbounds"][0]["settings"]["clients"]))
        self.assertTrue(credential_admin.toggle_credential(config, registry, cid, True))
        restored_uuid = next(u["id"] for u in config["inbounds"][0]["settings"]["clients"] if u["email"] == cid)
        self.assertEqual(orig_uuid, restored_uuid)

        self.assertTrue(credential_admin.rotate_credential_uuid(config, registry, cid))
        rotated_uuid = next(u["id"] for u in config["inbounds"][0]["settings"]["clients"] if u["email"] == cid)
        self.assertNotEqual(orig_uuid, rotated_uuid)

        credential_admin.delete_credential(config, registry, cid)
        self.assertEqual([o["tag"] for o in config["outbounds"]], ["socks-egress", "block"])
        self.assertEqual(len(config["routing"]["rules"]), 3)

    def test_06_http_server_endpoints_csrf_and_password_security(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgmt = management.ManagementStore(f"{tmp}/management.db")
            mgmt.create_user(
                username="admin", display_name="管理员",
                password="admin-secret-password", role="admin", max_devices=100,
            )
            sim = dev_server.CredentialSimulator()
            orig_req = server.request_credential_admin
            orig_analyze = server.LogHandler._analyze_range
            server.request_credential_admin = sim
            server.LogHandler._analyze_range = dev_server.preview_analysis
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.LogHandler)
            httpd.cert_path = ""
            httpd.management = mgmt
            httpd.login_lock = threading.Lock()
            httpd.login_failures = {}
            httpd.analysis_cache = {}
            httpd.analysis_lock = threading.Lock()
            httpd.analysis_key_locks = {}
            httpd.credentials_lock = threading.Lock()
            httpd.credentials_fetch_lock = threading.Lock()
            httpd.credentials_cache = None
            httpd.service_status_lock = threading.Lock()
            httpd.service_status_cache = None
            httpd.egress_health_lock = threading.Lock()
            httpd.egress_health_map = {}
            httpd.backups_lock = threading.Lock()
            httpd.backups_cache = None
            httpd.qr_cache = qr_gen.QRCache(max_entries=32)
            httpd.notifier = notifier.AlertNotifier(mgmt.get_settings)
            httpd.usage_meter = None
            httpd.preview_mode = True
            httpd.registry_path = f"{tmp}/devices.json"
            httpd.registered_devices = [{"id": i["id"], "name": i["name"], "owner_user_id": ""} for i in sim.items]
            httpd.access_archive = archive.AccessArchive(f"{tmp}/access.db")
            httpd.journal_collector = dev_server.PreviewJournalCollector()
            httpd.geo_resolver = dev_server.PreviewGeoResolver()

            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            port = httpd.server_address[1]
            base = f"http://127.0.0.1:{port}"
            opener = build_opener(_NoRedirect)
            try:
                login_req = Request(
                    f"{base}/api/auth/login",
                    data=json.dumps({"username": "admin", "password": "admin-secret-password"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with opener.open(login_req) as resp:
                    self.assertEqual(resp.status, 200)
                    set_cookie = resp.headers.get("Set-Cookie", "")
                    body = json.loads(resp.read().decode())
                    csrf = body["csrf_token"]
                c = SimpleCookie()
                c.load(set_cookie)
                token = c[server.SESSION_COOKIE].value
                auth_headers = {"Cookie": f"{server.SESSION_COOKIE}={token}", "Accept-Encoding": "gzip"}

                for ep in (
                    "/admin", "/app.css", "/operations.js", "/favicon.svg",
                    "/api/auth/me", "/api/credentials", "/api/egress/health",
                    "/api/admin/billing", "/api/trends", "/api/system/overview",
                    "/api/analysis?since=1h", "/api/access-events?limit=10", "/api/audit?limit=10",
                ):
                    with opener.open(Request(f"{base}{ep}", headers=auth_headers)) as resp:
                        self.assertEqual(resp.status, 200, ep)

                bad_csrf_req = Request(
                    f"{base}/api/credentials",
                    data=json.dumps({"action": "add", "name": "x"}).encode(),
                    headers={**auth_headers, "Content-Type": "application/json"},
                )
                with self.assertRaises(HTTPError) as ctx:
                    opener.open(bad_csrf_req)
                self.assertEqual(ctx.exception.code, 403)

                no_cur_pwd = Request(
                    f"{base}/api/account/password",
                    data=json.dumps({"new_password": "new-secret-password-123"}).encode(),
                    headers={**auth_headers, "Content-Type": "application/json", "X-CSRF-Token": csrf},
                )
                with self.assertRaises(HTTPError) as ctx2:
                    opener.open(no_cur_pwd)
                self.assertEqual(ctx2.exception.code, 400)

                add_req = Request(
                    f"{base}/api/credentials",
                    data=json.dumps({"action": "add", "name": "TempNode", "egress_proxy": "203.0.113.99:1080:u:p"}).encode(),
                    headers={**auth_headers, "Content-Type": "application/json", "X-CSRF-Token": csrf},
                )
                with opener.open(add_req) as resp:
                    raw = resp.read()
                    if resp.headers.get("Content-Encoding") == "gzip":
                        raw = gzip.decompress(raw)
                    added_id = json.loads(raw.decode())["changed_id"]

                probe_req = Request(
                    f"{base}/api/egress/probe",
                    data=b"{}",
                    headers={**auth_headers, "Content-Type": "application/json", "X-CSRF-Token": csrf},
                )
                with opener.open(probe_req) as resp:
                    raw = resp.read()
                    if resp.headers.get("Content-Encoding") == "gzip":
                        raw = gzip.decompress(raw)
                    tags_before = [o["tag"] for o in json.loads(raw.decode())["outbounds"]]
                self.assertIn("socks-preview-99", tags_before)

                del_req = Request(
                    f"{base}/api/credentials",
                    data=json.dumps({"action": "delete", "id": added_id}).encode(),
                    headers={**auth_headers, "Content-Type": "application/json", "X-CSRF-Token": csrf},
                )
                with opener.open(del_req) as resp:
                    self.assertEqual(resp.status, 200)

                with opener.open(Request(f"{base}/api/egress/health", headers={**auth_headers, "Accept-Encoding": "identity"})) as resp:
                    tags_after = [o["tag"] for o in json.loads(resp.read().decode())["outbounds"]]
                self.assertNotIn("socks-preview-99", tags_after)
            finally:
                httpd.shutdown()
                httpd.server_close()
                httpd.access_archive.close()
                mgmt.close()
                server.request_credential_admin = orig_req
                server.LogHandler._analyze_range = orig_analyze

    def test_07_geo_and_notifier_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = geo.GeoResolver(f"{tmp}/geo.json")
            res = g.resolve_many(["127.0.0.1", "8.8.8.8"], wait_seconds=0.0)
            self.assertEqual(res["127.0.0.1"]["status"], "local")
            self.assertIn("8.8.8.8", res)
            g._executor.shutdown(wait=False)

            n = notifier.AlertNotifier(lambda: {"webhook_url": "file:///etc/passwd"})
            with self.assertRaises(RuntimeError):
                n.deliver("t", "m")

    def test_08_hot_reload_state_diff_protocol_and_fallback(self):
        import copy
        base = {
            "stats": {},
            "api": {"tag": "api", "services": ["StatsService", "HandlerService", "RoutingService"]},
            "inbounds": [
                {
                    "tag": "vless-reality-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
                    "settings": {"clients": [{"id": "u-1", "email": "legacy-shared@internal", "flow": "xtls-rprx-vision"}], "decryption": "none"},
                },
                {"tag": "api-in", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door"},
            ],
            "outbounds": [
                {"tag": "socks-egress", "protocol": "socks", "settings": {"servers": [{"address": "198.51.100.1", "port": 1080}]}},
                {"tag": "block", "protocol": "blackhole", "settings": {}},
            ],
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
                {"type": "field", "inboundTag": ["vless-reality-in"], "outboundTag": "socks-egress"},
            ]},
        }
        self.assertEqual(credential_admin.discover_xray_api_server(base), "127.0.0.1:10085")

        # Add credential + dedicated egress -> must be hot-reloadable and run ado -> adrules -> adu
        after_add = copy.deepcopy(base)
        reg = {"version": 1, "devices": [{"id": "legacy-shared@internal", "name": "默认", "enabled": True}]}
        cid = credential_admin.add_credential(after_add, reg, "HotNode", egress_proxy="203.0.113.77:7777:u:p")
        new_uuid = next(c["id"] for c in after_add["inbounds"][0]["settings"]["clients"] if c["email"] == cid)
        self.assertEqual(credential_admin._can_hot_reload(base, after_add), "127.0.0.1:10085")

        calls: list[str] = []
        orig_call = credential_admin._xray_api_call

        def fake_api_call(api_srv: str, sub: str, *args: str, allow_not_found: bool = False) -> str:
            calls.append(sub)
            if sub == "inbounduser":
                return json.dumps({"users": [
                    {"email": "legacy-shared@internal", "account": {"id": "u-1"}},
                    {"email": cid, "account": {"id": new_uuid}},
                ]})
            if sub == "lso":
                return json.dumps({"outbounds": [
                    {"tag": "socks-egress"}, {"tag": "block"}, {"tag": "socks-residential-77"},
                ]})
            return "{}"

        credential_admin._xray_api_call = fake_api_call
        try:
            credential_admin.hot_apply_config_diff(base, after_add, "127.0.0.1:10085")
            self.assertEqual(calls, ["ado", "adrules", "adu", "inbounduser", "lso"])

            # Delete credential -> must run rmu BEFORE adrules BEFORE rmo (zero IP-leak order!)
            calls.clear()

            def fake_api_del(api_srv: str, sub: str, *args: str, allow_not_found: bool = False) -> str:
                calls.append(sub)
                if sub == "inbounduser":
                    return json.dumps({"users": [{"email": "legacy-shared@internal", "account": {"id": "u-1"}}]})
                if sub == "lso":
                    return json.dumps({"outbounds": [{"tag": "socks-egress"}, {"tag": "block"}]})
                return "{}"

            credential_admin._xray_api_call = fake_api_del
            credential_admin.hot_apply_config_diff(after_add, base, "127.0.0.1:10085")
            self.assertEqual(calls, ["rmu", "adrules", "rmo", "inbounduser", "lso"])
        finally:
            credential_admin._xray_api_call = orig_call

        # Structural port change -> _can_hot_reload returns '' (triggers restart fallback)
        port_changed = copy.deepcopy(base)
        port_changed["inbounds"][0]["port"] = 8443
        self.assertEqual(credential_admin._can_hot_reload(base, port_changed), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
