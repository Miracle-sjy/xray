#!/usr/bin/env python3
"""Run the two portals locally with disposable accounts and simulated credentials."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import tempfile
import threading
import uuid

from archive import AccessArchive
from management import ManagementStore
import server as application


class CredentialSimulator:
    def __init__(self) -> None:
        self.items = [{
            "id": "legacy-shared@internal",
            "name": "服务器旧凭据",
            "owner_user_id": "",
            "created_at": "",
            "protected": True,
            "configured": True,
            "uri": "vless://local-preview-only@example.invalid:443#preview",
        }]

    def __call__(self, payload: dict, socket_path: str = "") -> dict:
        action = str(payload.get("action") or "list")
        changed_id = str(payload.get("id") or "")
        if action == "add":
            changed_id = f"device-{uuid.uuid4().hex[:12]}@internal"
            self.items.append({
                "id": changed_id, "name": str(payload.get("name") or "Device"),
                "owner_user_id": str(payload.get("owner_user_id") or ""),
                "created_at": application.datetime.now(
                    application.timezone.utc
                ).isoformat(timespec="seconds"),
                "protected": False, "configured": True,
                "uri": f"vless://local-preview-{uuid.uuid4()}@example.invalid:443#preview",
            })
        else:
            item = next((value for value in self.items if value["id"] == changed_id), None)
            if item is None and action != "list":
                return {"ok": False, "kind": "request", "error": "找不到该凭据"}
            if action == "rename":
                item["name"] = str(payload.get("name") or item["name"])
            elif action == "assign":
                item["owner_user_id"] = str(payload.get("owner_user_id") or "")
            elif action == "delete":
                self.items.remove(item)
            elif action != "list":
                return {"ok": False, "kind": "request", "error": "不支持的操作"}
        return {"ok": True, "changed_id": changed_id, "credentials": list(self.items)}


class PreviewGeoResolver:
    """Keep the disposable preview self-contained; production uses ipwho.is."""

    @staticmethod
    def _unavailable(note: str) -> dict:
        return {"label": "本地预览", "isp": "", "asn": "", "available": False, "note": note}

    def resolve_many(self, ips: list[str], max_items: int = 32) -> dict:
        return {ip: self._unavailable("本地预览未请求外部地理服务") for ip in ips[:max_items]}


class PreviewJournalCollector:
    def status(self) -> dict:
        return {
            "running": False, "syncing": False,
            "last_error": "", "last_sync": "本地示例数据",
        }


def preview_analysis(
    handler, since_key: str, since: str, active: bool, force: bool,
    allowed_credential_ids=None,
):
    """Return representative analysis without requiring systemd/journald on Windows."""
    now = application.datetime.now(application.timezone.utc)
    stamps = [
        now.replace(second=0, microsecond=0).isoformat(),
        now.replace(minute=max(0, now.minute - 3), second=0, microsecond=0).isoformat(),
        now.replace(minute=max(0, now.minute - 8), second=0, microsecond=0).isoformat(),
    ]
    lines = [
        f"{stamps[0]} from tcp:198.51.100.24:43122 accepted tcp:example.com:443 [direct] email:device-demo@internal",
        f"{stamps[1]} from tcp:198.51.100.24:43123 accepted tcp:api.example.com:443 [direct] email:device-demo@internal",
        f"{stamps[2]} from tcp:203.0.113.42:51220 accepted tcp:example.net:443 [direct] email:legacy-shared@internal",
    ]
    if allowed_credential_ids is not None:
        lines = [
            line for line in lines
            if (application.ACCEPT_RE.search(line).group("email") or "").strip()
            in allowed_credential_ids
        ]
    analysis = application.analyze_log_lines(lines, True, since_key)
    registered = handler.server.registered_devices
    if allowed_credential_ids is not None:
        registered = [item for item in registered if item["id"] in allowed_credential_ids]
    application.merge_registered_devices(analysis, registered)
    locations = handler.server.geo_resolver.resolve_many(
        [item["ip"] for item in analysis["top_clients"]], max_items=32
    )
    for item in analysis["top_clients"]:
        item["geo"] = locations.get(item["ip"], PreviewGeoResolver._unavailable("本地预览"))
    for device in analysis["devices"]:
        for source in device["sources"]:
            source["geo"] = locations.get(source["ip"], PreviewGeoResolver._unavailable("本地预览"))
    for target in analysis["top_targets"]:
        for source in target["sources"]:
            source["geo"] = locations.get(source["ip"], PreviewGeoResolver._unavailable("本地预览"))
    analysis["geolocation"] = {
        "provider": "本地预览", "cache_hours": 0, "lookup_limit": 0,
        "note": "本地预览不会请求外部地理服务。",
    }
    return analysis, False


def main() -> None:
    temporary = tempfile.TemporaryDirectory(prefix="xray-admin-dev-")
    management = ManagementStore(temporary.name + "/management.db")
    management.create_user(
        username="admin", display_name="本地管理员",
        password="local-development-password", role="admin", max_devices=100,
    )
    member = management.create_user(
        username="member", display_name="演示用户",
        password="local-user-password", role="user", max_devices=3,
    )
    simulator = CredentialSimulator()
    simulator.items.append({
        "id": "device-demo@internal", "name": "演示手机",
        "owner_user_id": member["id"],
        "created_at": application.datetime.now(
            application.timezone.utc
        ).isoformat(timespec="seconds"),
        "protected": False, "configured": True,
        "uri": "vless://local-demo-only@example.invalid:443#preview",
    })
    application.request_credential_admin = simulator
    application.LogHandler._analyze_range = preview_analysis
    httpd = ThreadingHTTPServer(("127.0.0.1", 8765), application.LogHandler)
    httpd.management = management
    httpd.login_lock = threading.Lock()
    httpd.login_failures = {}
    httpd.analysis_cache = {}
    httpd.analysis_lock = threading.Lock()
    httpd.preview_mode = True
    httpd.registry_path = temporary.name + "/devices.json"
    httpd.registered_devices = [
        {"id": item["id"], "name": item["name"], "owner_user_id": item.get("owner_user_id", "")}
        for item in simulator.items
    ]
    httpd.access_archive = AccessArchive(temporary.name + "/access.db")
    httpd.journal_collector = PreviewJournalCollector()
    httpd.geo_resolver = PreviewGeoResolver()
    preview_now = application.datetime.now(application.timezone.utc)
    httpd.access_archive.ingest([
        {
            "journal_cursor": "preview-1", "timestamp": preview_now.isoformat(timespec="seconds"),
            "epoch_us": int(preview_now.timestamp() * 1_000_000), "device_id": "device-demo@internal",
            "source_ip": "198.51.100.24", "target": "example.com", "target_port": 443,
            "transport": "tcp", "route": "direct",
        },
        {
            "journal_cursor": "preview-2", "timestamp": preview_now.isoformat(timespec="seconds"),
            "epoch_us": int(preview_now.timestamp() * 1_000_000) - 1_000_000, "device_id": "legacy-shared@internal",
            "source_ip": "203.0.113.42", "target": "example.net", "target_port": 443,
            "transport": "tcp", "route": "direct",
        },
    ], "preview-2")
    print("Local preview: http://127.0.0.1:8765/login")
    print("Login: admin / local-development-password")
    print("User: member / local-user-password")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        temporary.cleanup()


if __name__ == "__main__":
    main()
