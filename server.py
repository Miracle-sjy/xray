#!/usr/bin/env python3
"""Small authenticated HTTPS analyzer for the Xray systemd journal."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
from http.cookies import SimpleCookie
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from analyzer import ACCEPT_RE, analyze_log_lines
from archive import AccessArchive, JournalCollector
from geo import GeoResolver
from management import ManagementStore
from metering import XrayStatsMeter
from notifier import AlertNotifier
from qr_gen import QRCache

# The page lives separately so UI changes do not obscure the request handler.
BASE_DIR = Path(__file__).resolve().parent


def _load_asset(filename: str, content_type: str, cacheable: bool = False) -> dict:
    raw = (BASE_DIR / filename).read_bytes()
    gz = gzip.compress(raw, compresslevel=6)
    etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
    return {
        "raw": raw,
        "gz": gz,
        "etag": etag,
        "content_type": content_type,
        "cacheable": cacheable,
    }


ASSETS = {
    "admin": _load_asset("admin.html", "text/html; charset=utf-8", cacheable=False),
    "user": _load_asset("user.html", "text/html; charset=utf-8", cacheable=False),
    "login": _load_asset("login.html", "text/html; charset=utf-8", cacheable=False),
    "ops": _load_asset("operations.js", "text/javascript; charset=utf-8", cacheable=True),
    "icon": _load_asset("favicon.svg", "image/svg+xml; charset=utf-8", cacheable=True),
    "css": _load_asset("app.css", "text/css; charset=utf-8", cacheable=True),
}
PAGE = ASSETS["admin"]["raw"].decode("utf-8")
USER_PAGE = ASSETS["user"]["raw"].decode("utf-8")
LOGIN_PAGE = ASSETS["login"]["raw"].decode("utf-8")
OPS_MODULE = ASSETS["ops"]["raw"].decode("utf-8")
ICON = ASSETS["icon"]["raw"]
STYLES = ASSETS["css"]["raw"]
QR_DIR = Path(__file__).with_name("qr").resolve()
QR_MANIFEST_PATH = QR_DIR / "manifest.json"
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def load_qr_manifest() -> dict[str, dict]:
    try:
        payload = json.loads(QR_MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    credentials = payload.get("credentials") if isinstance(payload, dict) else None
    if not isinstance(credentials, dict):
        return {}
    return {
        str(credential_id): value
        for credential_id, value in credentials.items()
        if isinstance(value, dict)
    }


SINCE = {"15m": "15 minutes ago", "1h": "1 hour ago", "6h": "6 hours ago", "24h": "24 hours ago"}
CACHE_SECONDS = 300
CREDENTIAL_CACHE_SECONDS = 30.0
SERVICE_STATUS_CACHE_SECONDS = 5.0
MAX_ANALYSIS_CACHE_ENTRIES = 16
GEO_LOOKUP_MAX_ITEMS = 8
GEO_LOOKUP_TIMEOUT_SECONDS = 1.5
CREDENTIAL_SOCKET = os.environ.get(
    "CREDENTIAL_SOCKET_PATH", "/run/xray-credential-admin.sock"
)
JOURNAL_UNIT = os.environ.get("XRAY_SYSTEMD_UNIT", "xray")
TLS_HANDSHAKE_SECONDS = 5
CLIENT_IDLE_SECONDS = 20
MAX_CONNECTIONS = 16
SESSION_COOKIE = "__Host-xray-session"


def parse_datetime_us(value: str) -> int:
    if not value:
        return 0
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid date filter") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1_000_000)


def load_device_registry(path: str) -> list[dict]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    devices = []
    seen = set()
    for item in payload.get("devices", []):
        if not isinstance(item, dict):
            continue
        device_id = str(item.get("id") or "").strip()
        name = str(item.get("name") or device_id).strip()
        if not device_id or device_id in seen:
            continue
        seen.add(device_id)
        devices.append({
            "id": device_id,
            "name": name or device_id,
            "owner_user_id": str(item.get("owner_user_id") or ""),
            "enabled": bool(item.get("enabled", True)),
            "protected": device_id == "legacy-shared@internal",
            "expires_at": str(item.get("expires_at") or ""),
        })
    return devices


def merge_registered_devices(analysis: dict, registered_devices: list[dict]) -> None:
    observed = {item["id"]: item for item in analysis.get("devices", [])}
    merged = []
    for registered in registered_devices:
        item = observed.pop(registered["id"], None)
        if item is None:
            item = {
                "id": registered["id"], "count": 0, "source_count": 0,
                "target_count": 0, "last_seen": "", "sources": [], "targets": [],
            }
        item.update({
            "name": registered["name"], "identified": True, "registered": True,
        })
        merged.append(item)
    merged.extend(observed.values())
    analysis["devices"] = merged


def request_credential_admin(payload: dict, socket_path: str = CREDENTIAL_SOCKET) -> dict:
    request = (json.dumps(payload, ensure_ascii=False) + "\n").encode()
    if len(request) > 8192:
        raise ValueError("credential request is too large")
    chunks = []
    total = 0
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(35)
        client.connect(socket_path)
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > 1024 * 1024:
                raise RuntimeError("credential response is too large")
            chunks.append(chunk)
    response = json.loads(b"".join(chunks).decode("utf-8"))
    if not isinstance(response, dict):
        raise RuntimeError("credential response is invalid")
    return response


class SecureThreadingHTTPServer(ThreadingHTTPServer):
    """Bounded HTTPS server that cannot be stalled by one slow TLS client."""

    daemon_threads = True
    block_on_close = False
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        ssl_context: ssl.SSLContext,
        *,
        handshake_timeout: float = TLS_HANDSHAKE_SECONDS,
        client_timeout: float = CLIENT_IDLE_SECONDS,
        max_connections: int = MAX_CONNECTIONS,
    ) -> None:
        self.ssl_context = ssl_context
        self.handshake_timeout = handshake_timeout
        self.client_timeout = client_timeout
        self.connection_slots = threading.BoundedSemaphore(max_connections)
        super().__init__(server_address, handler_class)

    def process_request(self, request: socket.socket, client_address: tuple) -> None:
        if not self.connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple) -> None:
        secure_request = None
        active_request = request
        try:
            request.settimeout(self.handshake_timeout)
            secure_request = self.ssl_context.wrap_socket(request, server_side=True)
            active_request = secure_request
            secure_request.settimeout(self.client_timeout)
            self.finish_request(secure_request, client_address)
        except (TimeoutError, ssl.SSLError, ConnectionError, OSError):
            # Internet scanners routinely abandon TLS handshakes. They must not
            # block the accept loop or produce noisy tracebacks.
            pass
        except Exception:
            self.handle_error(active_request, client_address)
        finally:
            self.shutdown_request(active_request)
            self.connection_slots.release()


class LogHandler(BaseHTTPRequestHandler):
    server_version = "XrayAdmin/3.0"
    protocol_version = "HTTP/1.1"

    def handle_one_request(self) -> None:
        # Clear per-request caches so HTTP/1.1 keep-alive never leaks auth state.
        if hasattr(self, "_identity_cache"):
            delattr(self, "_identity_cache")
        if hasattr(self, "_current_request_id"):
            delattr(self, "_current_request_id")
        super().handle_one_request()

    def _accepts_gzip(self) -> bool:
        return "gzip" in (self.headers.get("Accept-Encoding") or "").lower()

    def _request_id(self) -> str:
        if not hasattr(self, "_current_request_id"):
            self._current_request_id = uuid.uuid4().hex
        return self._current_request_id

    def _session_token(self) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else ""

    def _identity(self) -> tuple[dict, str] | None:
        if not hasattr(self, "_identity_cache"):
            self._identity_cache = self.server.management.session_user(
                self._session_token()
            )
        return self._identity_cache

    def _user(self) -> dict | None:
        identity = self._identity()
        return identity[0] if identity else None

    def _headers(
        self, status: int, content_type: str, length: int = 0,
        extra_headers: dict[str, str] | None = None,
        *, cache_control: str = "no-store",
    ) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'",
        )
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def _send_bytes(
        self, status: int, content_type: str, body: bytes,
        extra_headers: dict[str, str] | None = None,
        *, cache_control: str = "no-store", compress: bool = True,
    ) -> None:
        headers = dict(extra_headers or {})
        payload = body
        if compress and len(body) >= 512 and self._accepts_gzip():
            payload = gzip.compress(body, compresslevel=5)
            headers["Content-Encoding"] = "gzip"
            headers["Vary"] = "Accept-Encoding"
        self._headers(status, content_type, len(payload), headers, cache_control=cache_control)
        self.wfile.write(payload)

    def _send_asset(self, key: str) -> None:
        asset = ASSETS[key]
        if asset["cacheable"] and self.headers.get("If-None-Match") == asset["etag"]:
            self._headers(
                304, "", 0,
                {"ETag": asset["etag"], "Vary": "Accept-Encoding"},
                cache_control="private, max-age=300, must-revalidate",
            )
            return
        headers = {"Vary": "Accept-Encoding"}
        if asset["cacheable"]:
            headers["ETag"] = asset["etag"]
            cache_control = "private, max-age=300, must-revalidate"
        else:
            cache_control = "no-store"
        if self._accepts_gzip():
            body = asset["gz"]
            headers["Content-Encoding"] = "gzip"
        else:
            body = asset["raw"]
        self._headers(200, asset["content_type"], len(body), headers, cache_control=cache_control)
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _send_page(self, page: str) -> None:
        body = page.encode("utf-8")
        self._send_bytes(200, "text/html; charset=utf-8", body)

    def _redirect(self, location: str) -> None:
        self._headers(303, "text/plain; charset=utf-8", 0, {"Location": location})

    def _require_user(self, *, admin: bool = False) -> dict | None:
        user = self._user()
        if user is None:
            self._send_json(401, {"ok": False, "error": "请先登录"})
            return None
        if admin and user["role"] != "admin":
            self._send_json(403, {"ok": False, "error": "需要管理员权限"})
            return None
        return user

    def _csrf_valid(self) -> bool:
        identity = self._identity()
        if identity is None:
            return False
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), identity[1]):
            return False
        if self.headers.get("Sec-Fetch-Site", "") == "cross-site":
            return False
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlparse(origin)
            same_host = parsed.netloc == self.headers.get("Host")
            loopback_http = (
                parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            )
            if not same_host or (parsed.scheme != "https" and not loopback_http):
                return False
        return True

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("无效请求长度") from exc
        if not 2 <= length <= 8192:
            raise ValueError("无效请求大小")
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("请求必须是对象")
        return payload

    def _audit(
        self, action: str, *, target_type: str = "system", target_id: str = "",
        outcome: str = "success", details: dict | None = None,
        actor: dict | None = None, actor_username: str = "",
    ) -> None:
        self.server.management.audit(
            actor=self._user() if actor is None else actor,
            actor_username=actor_username,
            action=action, target_type=target_type, target_id=target_id,
            outcome=outcome, source_ip=self.client_address[0],
            user_agent=self.headers.get("User-Agent", ""),
            request_id=self._request_id(), details=details,
        )

    @staticmethod
    def _public_credential(
        item: dict, *, is_admin: bool = False, egress_health: dict[str, dict] | None = None,
    ) -> dict:
        visible = dict(item)
        uri = str(visible.pop("uri", "") or "")
        configured = bool(item.get("configured"))
        visible["can_reveal"] = configured
        visible["can_show_qr"] = bool(configured and uri)
        if not is_admin:
            visible.pop("egress", None)
        elif isinstance(visible.get("egress"), dict) and egress_health:
            eg = dict(visible["egress"])
            probe = egress_health.get(str(eg.get("tag") or ""))
            if probe:
                eg["health"] = probe
            visible["egress"] = eg
        return visible

    def _set_credentials_cache(self, credentials: list[dict]) -> None:
        lock = getattr(self.server, "credentials_lock", None)
        if lock is None:
            return
        with lock:
            self.server.credentials_cache = {
                "expires_at": time.monotonic() + CREDENTIAL_CACHE_SECONDS,
                "items": list(credentials),
            }

    def _all_credentials(self, *, force: bool = False) -> list[dict]:
        lock = getattr(self.server, "credentials_lock", None)
        now = time.monotonic()
        if not force and lock is not None:
            with lock:
                cached = getattr(self.server, "credentials_cache", None)
                if cached and cached["expires_at"] > now:
                    return list(cached["items"])
        fetch_lock = getattr(self.server, "credentials_fetch_lock", None)
        if fetch_lock is not None:
            with fetch_lock:
                if not force and lock is not None:
                    with lock:
                        cached = getattr(self.server, "credentials_cache", None)
                        if cached and cached["expires_at"] > time.monotonic():
                            return list(cached["items"])
                result = request_credential_admin({"action": "list"})
                if not result.get("ok"):
                    raise RuntimeError(result.get("error") or "凭据读取失败")
                items = list(result.get("credentials") or [])
                self._set_credentials_cache(items)
                return items
        result = request_credential_admin({"action": "list"})
        if not result.get("ok"):
            raise RuntimeError(result.get("error") or "凭据读取失败")
        items = list(result.get("credentials") or [])
        self._set_credentials_cache(items)
        return items

    def _is_xray_active(self) -> bool:
        if getattr(self.server, "preview_mode", False):
            return True
        lock = getattr(self.server, "service_status_lock", None)
        now = time.monotonic()
        if lock is not None:
            with lock:
                cached = getattr(self.server, "service_status_cache", None)
                if cached and cached["expires_at"] > now:
                    return bool(cached["active"])
        state = subprocess.run(
            ["/usr/bin/systemctl", "is-active", JOURNAL_UNIT],
            capture_output=True, text=True, timeout=3, check=False,
        )
        active = state.returncode == 0
        if lock is not None:
            with lock:
                self.server.service_status_cache = {
                    "expires_at": time.monotonic() + SERVICE_STATUS_CACHE_SECONDS,
                    "active": active,
                }
        return active

    def _render_credential_qr(self, credential: dict, fmt: str = "png") -> tuple[bytes, str, str] | None:
        uri = str(credential.get("uri") or "")
        if not uri or not credential.get("configured"):
            return None
        qr_cache = getattr(self.server, "qr_cache", None)
        if qr_cache is None:
            qr_cache = QRCache()
            self.server.qr_cache = qr_cache
        normalized = "svg" if fmt == "svg" else "png"
        body, digest = qr_cache.get_or_render(uri, normalized)
        content_type = "image/svg+xml; charset=utf-8" if normalized == "svg" else "image/png"
        return body, content_type, digest

    @staticmethod
    def _credential_allowed(user: dict, credential: dict) -> bool:
        return user["role"] == "admin" or credential.get("owner_user_id") == user["id"]

    def _visible_credentials(self, user: dict, credentials: list[dict]) -> list[dict]:
        is_admin = user["role"] == "admin"
        egress_health = self._cached_egress_health() if is_admin else None
        visible = []
        for item in credentials:
            if not self._credential_allowed(user, item):
                continue
            visible.append(self._public_credential(item, is_admin=is_admin, egress_health=egress_health))
        return visible

    def _cached_egress_health(self) -> dict[str, dict]:
        lock = getattr(self.server, "egress_health_lock", None)
        if lock is None:
            return {}
        with lock:
            return dict(getattr(self.server, "egress_health_map", {}))

    def _run_egress_probe(self, tag: str = "") -> list[dict]:
        result = request_credential_admin({"action": "probe_egress", "tag": tag})
        if not result.get("ok"):
            raise RuntimeError(result.get("error") or "出口探测失败")
        probes = list(result.get("probes") or [])
        exit_ips = [p["exit_ip"] for p in probes if p.get("exit_ip")]
        geo_map = self.server.geo_resolver.resolve_many(exit_ips, max_items=16, wait_seconds=0.8) if exit_ips else {}
        for p in probes:
            ip = p.get("exit_ip") or ""
            p["geo"] = geo_map.get(ip, {}) if ip else {}
        lock = getattr(self.server, "egress_health_lock", None)
        if lock is not None:
            with lock:
                if not tag:
                    self.server.egress_health_map = {p["tag"]: p for p in probes}
                else:
                    current = dict(getattr(self.server, "egress_health_map", {}))
                    for p in probes:
                        current[p["tag"]] = p
                    self.server.egress_health_map = current
        return probes

    def _prune_stale_egress_health(self, credentials: list[dict]) -> None:
        lock = getattr(self.server, "egress_health_lock", None)
        if lock is None:
            return
        active_tags = {
            str((c.get("egress") or {}).get("tag") or "")
            for c in credentials
            if isinstance(c.get("egress"), dict)
        } | {"socks-egress"}
        with lock:
            current = getattr(self.server, "egress_health_map", {})
            self.server.egress_health_map = {
                k: v for k, v in current.items() if k in active_tags
            }

    def _egress_health_payload(self) -> dict:
        credentials = self._all_credentials()
        health_map = self._cached_egress_health()
        by_tag: dict[str, dict] = {}
        for cred in credentials:
            eg = cred.get("egress") or {}
            tag = str(eg.get("tag") or "").strip()
            if not tag:
                continue
            entry = by_tag.setdefault(tag, {
                "tag": tag,
                "protocol": eg.get("protocol", ""),
                "address": eg.get("address", ""),
                "port": eg.get("port", 0),
                "dedicated": bool(eg.get("dedicated")),
                "in_use": True,
                "credentials": [],
                "health": health_map.get(tag) or None,
            })
            entry["credentials"].append({"id": cred["id"], "name": cred["name"]})
        for tag, probe in health_map.items():
            if tag not in by_tag:
                by_tag[tag] = {
                    "tag": tag,
                    "protocol": "socks",
                    "address": probe.get("address", ""),
                    "port": probe.get("port", 0),
                    "dedicated": tag != "socks-egress",
                    # Outbounds no routing rule points at are leftovers: show them,
                    # but never count them as incidents or alert on them.
                    "in_use": bool(probe.get("referenced", False)),
                    "credentials": [],
                    "health": probe,
                }
        items = sorted(
            by_tag.values(),
            key=lambda x: (not x["in_use"], x["tag"] == "socks-egress", x["tag"]),
        )
        return {"ok": True, "outbounds": items}

    def _cached_backups(self, *, force: bool = False) -> list[dict]:
        """Snapshot list changes only on config writes; avoid spawning the root helper per page view."""
        lock = getattr(self.server, "backups_lock", None)
        now = time.monotonic()
        if lock is not None and not force:
            with lock:
                cached = getattr(self.server, "backups_cache", None)
                if cached and cached[0] > now:
                    return list(cached[1])
        resp = request_credential_admin({"action": "list_backups"})
        backups = list(resp.get("backups") or []) if resp.get("ok") else []
        if lock is not None:
            with lock:
                self.server.backups_cache = (now + 120.0, backups)
        return backups

    def _invalidate_backups_cache(self) -> None:
        lock = getattr(self.server, "backups_lock", None)
        if lock is not None:
            with lock:
                self.server.backups_cache = None

    def _system_overview_payload(self, user: dict) -> dict:
        metrics = collect_system_metrics(
            getattr(self.server, "cert_path", ""),
            self.server.access_archive.path,
            self.server.management.path,
        )
        archive_stats = self.server.access_archive.stats()
        backups = self._cached_backups()
        return {
            "ok": True,
            "host": metrics,
            "archive": archive_stats,
            "settings": self.server.management.get_public_settings(),
            "sessions": self.server.management.list_sessions(user["id"], self._session_token()),
            "backups": backups,
        }

    def _owned_credential_ids(
        self, user: dict, credentials: list[dict] | None = None,
    ) -> set[str]:
        items = self._all_credentials() if credentials is None else credentials
        return {
            str(item.get("id") or "")
            for item in items
            if self._credential_allowed(user, item) and item.get("id")
        }

    def _billing_summary(
        self, user: dict, credentials: list[dict] | None = None,
    ) -> dict:
        summary = self.server.management.billing_summary(user["id"])
        period = summary["subscription"]
        try:
            from_us = parse_datetime_us(period["period_start"])
            to_us = parse_datetime_us(period["period_end"])
        except ValueError:
            from_us = to_us = 0
        credential_ids = self._owned_credential_ids(user, credentials)
        live_connections = self.server.access_archive.count_connections(
            credential_ids, from_us=from_us, to_us=to_us,
        )
        return self.server.management.billing_summary(
            user["id"], live_connections=live_connections,
        )

    def _billing_users_payload(self) -> list[dict]:
        credentials = self._all_credentials()
        return [
            {"user": user, "billing": self._billing_summary(user, credentials)}
            for user in self.server.management.list_users()
            if user["role"] == "user"
        ]

    @staticmethod
    def _month_bounds_us(month: str) -> tuple[int, int]:
        if not month or month == "all":
            return 0, 0
        try:
            year_s, mon_s = month.split("-", 1)
            year, mon = int(year_s), int(mon_s)
            if not (2000 <= year <= 2100 and 1 <= mon <= 12):
                raise ValueError("invalid month")
            start_dt = datetime(year, mon, 1).astimezone()
            if mon == 12:
                end_dt = datetime(year + 1, 1, 1).astimezone()
            else:
                end_dt = datetime(year, mon + 1, 1).astimezone()
            return int(start_dt.timestamp() * 1_000_000), int(end_dt.timestamp() * 1_000_000) - 1
        except (ValueError, OSError):
            raise ValueError("月份格式无效，应为 YYYY-MM 或 all")

    def _credential_usage_payload(self, user: dict, month: str = "") -> dict:
        selected_month = str(month or "").strip() or self.server.management.current_month()
        from_us, to_us = self._month_bounds_us(selected_month)
        is_admin = user["role"] == "admin"

        credentials = [
            item for item in self._all_credentials()
            if self._credential_allowed(user, item)
        ]
        traffic_by_id = self.server.management.list_credential_traffic(selected_month)
        plans = self.server.management.list_plans()
        plans_by_id = {p["id"]: p for p in plans}
        cred_plan_map = self.server.management.list_credential_plans()

        cred_ids = [str(c.get("id") or "") for c in credentials if c.get("id")]
        live_counts = self.server.access_archive.count_connections_by_device(
            cred_ids, from_us=from_us, to_us=to_us,
        )

        result = []
        total_bytes_in = total_bytes_out = total_connections = total_amount_cents = billed_count = 0
        for credential in credentials:
            credential_id = str(credential.get("id") or "")
            traffic = traffic_by_id.get(credential_id) or {}
            b_in = int(traffic.get("bytes_in", 0))
            b_out = int(traffic.get("bytes_out", 0))
            b_total = b_in + b_out
            connections = int(live_counts.get(credential_id, 0))

            plan_id = cred_plan_map.get(credential_id, "")
            plan = plans_by_id.get(plan_id) if plan_id else None
            if plan is not None:
                charge = self.server.management.calculate_plan_charge(plan, b_total)
                plan_name = plan["name"]
                billed_count += 1
            else:
                charge = {
                    "included_bytes": 0,
                    "overage_bytes": 0,
                    "base_amount_cents": 0,
                    "usage_amount_cents": 0,
                    "total_amount_cents": 0,
                    "currency": "CNY",
                }
                plan_name = "未绑定套餐"

            total_bytes_in += b_in
            total_bytes_out += b_out
            total_connections += connections
            total_amount_cents += charge["total_amount_cents"]

            row = {
                "id": credential_id,
                "credential_id": credential_id,
                "name": credential.get("name") or credential_id,
                "configured": bool(credential.get("configured")),
                "connections": connections,
                "bytes_in": b_in,
                "bytes_out": b_out,
                "total_bytes": b_total,
                "last_recorded_at": traffic.get("last_recorded_at", ""),
                "sources": traffic.get("sources") or (["access-archive"] if connections else []),
                "plan_id": plan_id,
                "plan_name": plan_name,
                **charge,
            }
            if is_admin and isinstance(credential.get("egress"), dict):
                row["egress"] = credential["egress"]
            result.append(row)

        result.sort(key=lambda item: (-int(item["total_bytes"]), -int(item["connections"]), item["name"]))
        meter = getattr(self.server, "usage_meter", None)
        meter_status = meter.status() if meter and hasattr(meter, "status") else {
            "enabled": False, "stats_server": "", "interval_seconds": 30, "last_sync": "", "last_error": "",
        }
        return {
            "month": selected_month,
            "available_months": self.server.management.available_traffic_months(),
            "measured_bytes": any(item["total_bytes"] for item in result),
            "meter": meter_status,
            "plans": plans if is_admin else [],
            "daily_traffic": self.server.management.daily_traffic_series(14) if is_admin else [],
            "summary": {
                "total_bytes_in": total_bytes_in,
                "total_bytes_out": total_bytes_out,
                "total_bytes": total_bytes_in + total_bytes_out,
                "total_connections": total_connections,
                "total_amount_cents": total_amount_cents,
                "currency": "CNY",
                "billed_credentials": billed_count,
                "credential_count": len(result),
            },
            "credentials": result,
        }

    def _analyze_range(
        self, since_key: str, since: str, active: bool, force: bool,
        allowed_credential_ids: set[str] | None = None,
    ) -> tuple[dict, bool]:
        scope_key = tuple(sorted(allowed_credential_ids)) if allowed_credential_ids is not None else ()
        cache_key = (since_key, active, scope_key)
        now = time.monotonic()

        # Cache reads never wait behind an unrelated slow analysis (e.g. a 24h scan):
        # the global lock only guards the dict, and a per-key lock coalesces
        # concurrent requests for the same window into a single journalctl run.
        with self.server.analysis_lock:
            cached = self.server.analysis_cache.get(cache_key)
            if not force and cached and cached["expires_at"] > now:
                return cached["analysis"], True
            key_locks = getattr(self.server, "analysis_key_locks", None)
            if key_locks is None:
                key_locks = self.server.analysis_key_locks = {}
            if len(key_locks) > 64:
                for stale_k in [k for k, lk in key_locks.items() if k != cache_key and not lk.locked()]:
                    key_locks.pop(stale_k, None)
            key_lock = key_locks.setdefault(cache_key, threading.Lock())

        with key_lock:
            if not force:
                with self.server.analysis_lock:
                    cached = self.server.analysis_cache.get(cache_key)
                    if cached and cached["expires_at"] > time.monotonic():
                        return cached["analysis"], True

            journal = subprocess.Popen(
                [
                    "/usr/bin/journalctl", f"--unit={JOURNAL_UNIT}", f"--since={since}",
                    "--no-pager", "--quiet", "--output=short-iso",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if journal.stdout is None or journal.stderr is None:
                journal.kill()
                raise RuntimeError("journalctl pipes unavailable")

            try:
                if allowed_credential_ids is None:
                    source_lines = journal.stdout
                else:
                    def owned_lines():
                        for line in journal.stdout:
                            match = ACCEPT_RE.search(line)
                            if match and (match.group("email") or "").strip() in allowed_credential_ids:
                                yield line
                    source_lines = owned_lines()
                analysis = analyze_log_lines(source_lines, active, since_key)
                stderr = journal.stderr.read()
                returncode = journal.wait(timeout=5)
            except Exception:
                journal.kill()
                journal.wait()
                raise

            if returncode != 0:
                raise RuntimeError(stderr.strip() or "journalctl failed")

            registered_devices = self.server.registered_devices
            if allowed_credential_ids is not None:
                registered_devices = [
                    item for item in registered_devices if item["id"] in allowed_credential_ids
                ]
            merge_registered_devices(analysis, registered_devices)
            client_ips = [item["ip"] for item in analysis["top_clients"]]
            device_source_ips = [
                source["ip"]
                for device in analysis["devices"]
                for source in device["sources"]
            ]
            target_source_ips = [
                source["ip"]
                for target in analysis["top_targets"]
                for source in target["sources"]
            ]
            locations = self.server.geo_resolver.resolve_many(
                client_ips + device_source_ips + target_source_ips,
                max_items=GEO_LOOKUP_MAX_ITEMS,
            )
            for item in analysis["top_clients"]:
                item["geo"] = locations.get(
                    item["ip"], GeoResolver._unavailable("为控制性能，本次未查询该 IP")
                )
            for device in analysis["devices"]:
                for source in device["sources"]:
                    source["geo"] = locations.get(
                        source["ip"], GeoResolver._unavailable("为控制性能，本次未查询该设备来源 IP")
                    )
            for target in analysis["top_targets"]:
                for source in target["sources"]:
                    source["geo"] = locations.get(
                        source["ip"], GeoResolver._unavailable("为控制性能，本次未查询该来源 IP")
                    )
            analysis["geolocation"] = {
                "provider": "ipwho.is",
                "cache_hours": 24,
                "lookup_limit": 32,
                "note": "仅估算来源 IP 位置，不解析目标地址；位置不代表设备或人员的真实所在地。",
            }
            with self.server.analysis_lock:
                self.server.analysis_cache[cache_key] = {
                    "expires_at": time.monotonic() + CACHE_SECONDS,
                    "analysis": analysis,
                }
                if len(self.server.analysis_cache) > MAX_ANALYSIS_CACHE_ENTRIES:
                    oldest_key = min(
                        self.server.analysis_cache,
                        key=lambda k: self.server.analysis_cache[k]["expires_at"],
                    )
                    self.server.analysis_cache.pop(oldest_key, None)
            return analysis, False

    def _search_access_events(self, query: dict[str, list[str]]) -> dict:
        def text_parameter(name: str, maximum: int) -> str:
            value = str(query.get(name, [""])[0]).strip()
            if len(value) > maximum or any(ord(char) < 32 for char in value):
                raise ValueError(f"invalid {name} filter")
            return value

        try:
            before_id = int(query.get("before", ["0"])[0] or 0)
            limit = int(query.get("limit", ["25"])[0] or 25)
        except ValueError as exc:
            raise ValueError("invalid pagination") from exc
        if before_id < 0 or not 1 <= limit <= 50:
            raise ValueError("invalid pagination")
        from_us = parse_datetime_us(text_parameter("from", 40))
        to_us = parse_datetime_us(text_parameter("to", 40))
        if from_us and to_us and from_us > to_us:
            raise ValueError("start date is later than end date")
        result = self.server.access_archive.search(
            device_id=text_parameter("device", 160),
            source_ip=text_parameter("source", 64),
            target=text_parameter("target", 200),
            from_us=from_us,
            to_us=to_us,
            before_id=before_id,
            limit=limit,
        )
        names = {item["id"]: item["name"] for item in self.server.registered_devices}
        source_ips = [item["source_ip"] for item in result["events"]]
        locations = self.server.geo_resolver.resolve_many(source_ips, max_items=50)
        for item in result["events"]:
            item["device_name"] = names.get(item["device_id"], item["device_id"])
            item["geo"] = locations.get(
                item["source_ip"], GeoResolver._unavailable("本页未能解析该来源 IP")
            )
        result.update({
            "ok": True,
            "archive": self.server.access_archive.stats(),
            "collector": self.server.journal_collector.status(),
        })
        return result

    def _handle_login(self, payload: dict) -> None:
        username = str(payload.get("username") or "").strip().lower()
        password = str(payload.get("password") or "")
        source_ip = self.client_address[0]
        now = time.monotonic()
        with self.server.login_lock:
            # Bound memory against internet-wide password scanners.
            if len(self.server.login_failures) > 2000:
                self.server.login_failures = {
                    ip: stamps for ip, stamps in self.server.login_failures.items()
                    if stamps and now - stamps[-1] < 300
                }
            attempts = [
                stamp for stamp in self.server.login_failures.get(source_ip, [])
                if now - stamp < 300
            ]
            if attempts:
                self.server.login_failures[source_ip] = attempts
            else:
                self.server.login_failures.pop(source_ip, None)
            if len(attempts) >= 5:
                self._audit(
                    "auth.login", outcome="failure", actor_username=username,
                    details={"reason": "rate_limited"}, actor={},
                )
                self._send_json(429, {"ok": False, "error": "尝试次数过多，请五分钟后重试"})
                return
        user = self.server.management.authenticate(username, password)
        if user is None:
            with self.server.login_lock:
                self.server.login_failures.setdefault(source_ip, []).append(now)
            self._audit(
                "auth.login", outcome="failure", actor_username=username,
                details={"reason": "invalid_credentials"}, actor={},
            )
            self._send_json(401, {"ok": False, "error": "用户名或密码错误"})
            return
        with self.server.login_lock:
            self.server.login_failures.pop(source_ip, None)
        token, csrf = self.server.management.create_session(
            user["id"], source_ip, self.headers.get("User-Agent", "")
        )
        self._identity_cache = (user, csrf)
        self._audit("auth.login", actor=user)
        body = json.dumps({
            "ok": True, "user": user, "csrf_token": csrf,
            "next": "/admin" if user["role"] == "admin" else "/app",
        }, ensure_ascii=False).encode()
        cookie = (
            f"{SESSION_COOKIE}={token}; Path=/; Max-Age=43200; "
            "Secure; HttpOnly; SameSite=Strict"
        )
        self._headers(
            200, "application/json; charset=utf-8", len(body), {"Set-Cookie": cookie}
        )
        self.wfile.write(body)

    def _users_payload(self) -> list[dict]:
        users = self.server.management.list_users()
        try:
            credentials = self._all_credentials()
        except Exception:
            credentials = []
        counts: dict[str, int] = {}
        for credential in credentials:
            owner_id = str(credential.get("owner_user_id") or "")
            if owner_id:
                counts[owner_id] = counts.get(owner_id, 0) + 1
        for user in users:
            user["device_count"] = counts.get(user["id"], 0)
        return users

    def _handle_admin_users(self, actor: dict, payload: dict) -> None:
        action = str(payload.get("action") or "add")
        target_id = str(payload.get("id") or "")
        try:
            if action == "add":
                changed = self.server.management.create_user(
                    username=str(payload.get("username") or ""),
                    display_name=str(payload.get("display_name") or ""),
                    password=str(payload.get("password") or ""),
                    role="user", max_devices=int(payload.get("max_devices", 3)),
                    expires_at=str(payload.get("expires_at") or ""),
                )
                target_id = changed["id"]
            elif action == "update":
                if self.server.management.get_user(target_id)["role"] != "user":
                    raise ValueError("管理员账号不能通过普通用户接口修改")
                changed = self.server.management.update_user(
                    target_id, display_name=payload.get("display_name"),
                    status=payload.get("status"), max_devices=payload.get("max_devices"),
                    expires_at=payload.get("expires_at"),
                )
            elif action == "reset_password":
                if self.server.management.get_user(target_id)["role"] != "user":
                    raise ValueError("管理员账号请在账户安全页面修改密码")
                self.server.management.reset_password(
                    target_id, str(payload.get("password") or "")
                )
                changed = self.server.management.get_user(target_id)
            elif action == "delete":
                target = self.server.management.get_user(target_id)
                if target["role"] != "user":
                    raise ValueError("管理员账号不能删除")
                # Credentials live in Xray's registry rather than the account
                # database. Refuse deletion while any live credential still
                # points at the account, so an orphaned access identity cannot
                # survive a seemingly successful account removal.
                owned_credentials = [
                    item for item in self._all_credentials()
                    if str(item.get("owner_user_id") or "") == target_id
                ]
                if owned_credentials:
                    raise ValueError(
                        f"该用户仍有 {len(owned_credentials)} 个凭据，请先转移或删除凭据"
                    )
                changed = self.server.management.delete_user(target_id)
            else:
                raise ValueError("不支持的用户操作")
            self._audit(
                f"user.{action}", target_type="user", target_id=target_id,
                details={"username": changed["username"]}, actor=actor,
            )
            self._send_json(200, {"ok": True, "users": self._users_payload()})
        except Exception as exc:
            self._audit(
                f"user.{action}", target_type="user", target_id=target_id,
                outcome="failure", details={"error": str(exc)[:200]}, actor=actor,
            )
            raise

    def _handle_credentials(self, actor: dict, payload: dict) -> None:
        action = str(payload.get("action") or "")
        credential_id = str(payload.get("id") or "").strip()
        credentials = self._all_credentials()
        current = next((item for item in credentials if item.get("id") == credential_id), None)
        root_payload: dict = {"action": action}
        target_owner = ""
        try:
            if action == "add":
                target_owner = actor["id"] if actor["role"] == "user" else str(
                    payload.get("owner_user_id") or ""
                )
                if target_owner:
                    owner = self.server.management.get_user(target_owner)
                    if owner["role"] != "user" or owner["status"] != "active":
                        raise ValueError("只能向有效普通用户分配凭据")
                    count = sum(
                        item.get("owner_user_id") == target_owner for item in credentials
                    )
                    if count >= owner["max_devices"]:
                        raise ValueError("该用户已达到设备数量上限")
                root_payload.update({
                    "name": payload.get("name"), "owner_user_id": target_owner,
                })
                if actor["role"] == "admin":
                    raw_egress = str(payload.get("egress_proxy") or "").strip()
                    if raw_egress:
                        root_payload["egress_proxy"] = raw_egress
                    if "note" in payload:
                        root_payload["note"] = payload.get("note")
                    if "expires_at" in payload:
                        root_payload["expires_at"] = payload.get("expires_at")
                elif str(payload.get("egress_proxy") or "").strip():
                    raise PermissionError("只有管理员可以指定出口代理")
            else:
                if current is None:
                    raise ValueError("找不到该凭据")
                if not self._credential_allowed(actor, current):
                    raise PermissionError("无权操作该凭据")
                if current.get("protected") and action in ("delete", "toggle", "rotate_uuid"):
                    raise ValueError("受保护凭据不支持此操作")
                root_payload["id"] = credential_id
                if action == "rename":
                    root_payload["name"] = payload.get("name")
                elif action == "toggle":
                    if actor["role"] != "admin":
                        raise PermissionError("只有管理员可以停用或启用凭据")
                    root_payload["enabled"] = bool(payload.get("enabled"))
                elif action == "rotate_uuid":
                    if actor["role"] != "admin":
                        raise PermissionError("只有管理员可以轮换 UUID")
                elif action == "update_meta":
                    if actor["role"] != "admin":
                        raise PermissionError("只有管理员可以修改凭据策略")
                    for key in ("note", "expires_at"):
                        if key in payload:
                            root_payload[key] = payload.get(key)
                elif action == "set_egress":
                    if actor["role"] != "admin":
                        raise PermissionError("只有管理员可以配置出口代理")
                    root_payload["egress_proxy"] = str(payload.get("egress_proxy") or "").strip()
                elif action == "assign":
                    if actor["role"] != "admin":
                        raise PermissionError("只有管理员可以分配凭据")
                    target_owner = str(payload.get("owner_user_id") or "")
                    if target_owner:
                        owner = self.server.management.get_user(target_owner)
                        if owner["role"] != "user" or owner["status"] != "active":
                            raise ValueError("凭据只能分配给有效普通用户")
                        owned_count = sum(
                            item.get("owner_user_id") == target_owner
                            and item.get("id") != credential_id
                            for item in credentials
                        )
                        if owned_count >= owner["max_devices"]:
                            raise ValueError("该用户已达到设备数量上限")
                    root_payload["owner_user_id"] = target_owner
                elif action != "delete":
                    raise ValueError("不支持的凭据操作")
            result = request_credential_admin(root_payload)
            if not result.get("ok"):
                raise ValueError(result.get("error") or "凭据操作失败")
            self.server.registered_devices = load_device_registry(self.server.registry_path)
            refreshed = list(result.get("credentials") or [])
            self._set_credentials_cache(refreshed)
            if action in ("delete", "set_egress", "add"):
                self._prune_stale_egress_health(refreshed)
            self._invalidate_backups_cache()
            with self.server.analysis_lock:
                self.server.analysis_cache.clear()
            changed_id = str(result.get("changed_id") or credential_id)
            apply_mode = str(result.get("apply_mode") or "")
            changed_item = next((c for c in refreshed if c.get("id") == changed_id), None)
            audit_details: dict = {"owner_user_id": target_owner}
            if apply_mode:
                audit_details["apply_mode"] = apply_mode
            if changed_item and isinstance(changed_item.get("egress"), dict):
                eg = changed_item["egress"]
                audit_details["egress_tag"] = eg.get("tag", "")
                audit_details["egress_dedicated"] = bool(eg.get("dedicated"))
            self._audit(
                f"credential.{action}", target_type="credential",
                target_id=changed_id,
                details=audit_details, actor=actor,
            )
            self._send_json(200, {
                "ok": True,
                "changed_id": changed_id,
                "apply_mode": apply_mode,
                "credentials": self._visible_credentials(actor, refreshed),
            })
        except Exception as exc:
            self._audit(
                f"credential.{action or 'unknown'}", target_type="credential",
                target_id=credential_id, outcome="failure",
                details={"error": str(exc)[:200]}, actor=actor,
            )
            raise

    def _handle_admin_billing(self, actor: dict, payload: dict) -> None:
        action = str(payload.get("action") or "")
        target_id = str(payload.get("credential_id") or payload.get("user_id") or "")
        month = str(payload.get("month") or "")
        try:
            if action == "poll_now":
                meter = getattr(self.server, "usage_meter", None)
                if meter is None:
                    raise RuntimeError("流量采集器未初始化")
                changed = meter.poll_once()
                target_id = "xray-stats"
                audit_action = "billing.poll_now"
            elif action == "create_plan":
                changed = self.server.management.create_plan(
                    plan_id=str(payload.get("id") or ""),
                    name=str(payload.get("name") or ""),
                    price_cents=int(payload.get("price_cents", 0)),
                    included_bytes=int(payload.get("included_bytes", 0)),
                    overage_cents_per_gib=int(payload.get("overage_cents_per_gib", 0)),
                    billing_cycle_days=int(payload.get("billing_cycle_days", 30)),
                )
                target_id = changed["id"]
                audit_action = "billing.plan_create"
            elif action == "assign_credential_plan":
                credential_id = str(payload.get("credential_id") or "").strip()
                if not credential_id:
                    raise ValueError("缺少凭据 ID")
                changed = self.server.management.assign_credential_plan(
                    credential_id, str(payload.get("plan_id") or ""),
                )
                target_id = credential_id
                audit_action = "billing.credential_plan_assign"
            elif action == "record_credential_usage":
                credential_id = str(payload.get("credential_id") or "").strip()
                if not credential_id:
                    raise ValueError("缺少凭据 ID")
                self.server.management.add_credential_traffic(
                    credential_id,
                    bytes_in=int(payload.get("bytes_in", 0)),
                    bytes_out=int(payload.get("bytes_out", 0)),
                    source=str(payload.get("source") or "admin-manual"),
                    month=month,
                )
                changed = {"credential_id": credential_id}
                target_id = credential_id
                audit_action = "billing.credential_usage_record"
            elif action == "assign_plan":
                user_id = str(payload.get("user_id") or "")
                if not user_id:
                    raise ValueError("缺少用户 ID")
                changed = self.server.management.assign_plan(
                    user_id, str(payload.get("plan_id") or "")
                )
                audit_action = "billing.plan_assign"
            elif action == "record_usage":
                user_id = str(payload.get("user_id") or "")
                if not user_id:
                    raise ValueError("缺少用户 ID")
                credential_id = str(payload.get("credential_id") or "").strip()
                credential = next(
                    (item for item in self._all_credentials() if item.get("id") == credential_id),
                    None,
                )
                if credential is None or credential.get("owner_user_id") != user_id:
                    raise ValueError("凭据不属于该用户")
                changed = self.server.management.add_usage(
                    user_id=user_id, credential_id=credential_id,
                    bytes_in=int(payload.get("bytes_in", 0)),
                    bytes_out=int(payload.get("bytes_out", 0)),
                    connections=int(payload.get("connections", 0)),
                    source=str(payload.get("source") or "manual"),
                    period_start=payload.get("period_start") or None,
                    period_end=payload.get("period_end") or None,
                )
                audit_action = "billing.usage_record"
            else:
                raise ValueError("不支持的计费操作")
            self._audit(
                audit_action, target_type="billing", target_id=target_id,
                details={"action": action}, actor=actor,
            )
            usage_payload = self._credential_usage_payload(actor, month=month)
            self._send_json(200, {
                "ok": True,
                "changed": changed,
                **usage_payload,
            })
        except Exception as exc:
            self._audit(
                f"billing.{action or 'unknown'}", target_type="billing", target_id=target_id,
                outcome="failure", details={"error": str(exc)[:200]}, actor=actor,
            )
            raise

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/favicon.svg":
            self._send_asset("icon")
            return
        if parsed.path == "/app.css":
            self._send_asset("css")
            return
        if parsed.path == "/login":
            user = self._user()
            if user:
                self._redirect("/admin" if user["role"] == "admin" else "/app")
            else:
                self._send_asset("login")
            return
        if parsed.path == "/api/auth/me":
            identity = self._identity()
            if identity is None:
                self._send_json(401, {"ok": False, "error": "未登录"})
            else:
                self._send_json(200, {
                    "ok": True, "user": identity[0], "csrf_token": identity[1],
                })
            return

        user = self._user()
        if parsed.path == "/app":
            self._redirect("/admin" if user and user["role"] == "admin" else "/user" if user else "/login")
            return
        if parsed.path == "/user":
            if user is None:
                self._redirect("/login")
            elif user["role"] == "admin":
                self._redirect("/admin")
            else:
                self._send_asset("user")
            return
        if parsed.path in ("/", "/admin"):
            if user is None:
                self._redirect("/login")
            elif user["role"] != "admin":
                self._redirect("/user")
            else:
                self._send_asset("admin")
            return
        if parsed.path == "/operations.js":
            if user is None:
                self._send_json(401, {"ok": False, "error": "请先登录"})
            elif user["role"] != "admin":
                self._send_json(403, {"ok": False, "error": "需要管理员权限"})
            else:
                self._send_asset("ops")
            return
        if user is None:
            self._send_json(401, {"ok": False, "error": "请先登录"})
            return

        try:
            if parsed.path == "/api/billing/summary":
                self._send_json(200, {"ok": True, **self._billing_summary(user)})
                return
            if parsed.path == "/api/credentials/usage":
                month = parse_qs(parsed.query).get("month", [""])[0]
                self._send_json(200, {"ok": True, **self._credential_usage_payload(user, month=month)})
                return
            if parsed.path == "/api/admin/billing":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                month = parse_qs(parsed.query).get("month", [""])[0]
                self._send_json(200, {
                    "ok": True,
                    **self._credential_usage_payload(user, month=month),
                })
                return
            if parsed.path == "/api/egress/health":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, self._egress_health_payload())
                return
            if parsed.path == "/api/trends":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, {
                    "ok": True,
                    "hourly_connections": self.server.access_archive.hourly_connection_trend(24),
                    "daily_traffic": self.server.management.daily_traffic_series(14),
                })
                return
            if parsed.path == "/api/system/overview":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, self._system_overview_payload(user))
                return
            if parsed.path == "/api/credentials":
                credentials = self._all_credentials()
                self._send_json(200, {
                    "ok": True, "credentials": self._visible_credentials(user, credentials),
                })
                return
            if parsed.path == "/api/credentials/qr":
                qs = parse_qs(parsed.query)
                credential_id = qs.get("id", [""])[0]
                fmt = "svg" if qs.get("format", ["png"])[0].lower() == "svg" else "png"
                credential = next(
                    (item for item in self._all_credentials() if item.get("id") == credential_id),
                    None,
                )
                if credential is None:
                    raise ValueError("找不到该凭据")
                if not self._credential_allowed(user, credential):
                    raise PermissionError("无权查看该凭据")
                rendered = self._render_credential_qr(credential, fmt)
                if rendered is None:
                    self._send_json(404, {"ok": False, "error": "该凭据暂无可用二维码"})
                    return
                body, content_type, digest = rendered
                self._audit(
                    "credential.qr_reveal", target_type="credential", target_id=credential_id,
                    actor=user, details={"format": fmt},
                )
                download = qs.get("download", [""])[0] == "1"
                disposition = "attachment" if download else "inline"
                raw_name = str(credential.get("name") or credential_id).strip()
                ascii_fallback = SAFE_FILENAME_RE.sub("-", raw_name).strip("-") or f"qr-{digest[:8]}"
                ext = "svg" if fmt == "svg" else "png"
                utf8_name = quote(f"{raw_name}-qr.{ext}", safe="")
                headers = {
                    "Content-Disposition": (
                        f'{disposition}; filename="{ascii_fallback}-qr.{ext}"; '
                        f"filename*=UTF-8''{utf8_name}"
                    ),
                    "ETag": f'"{digest[:16]}-{ext}"',
                }
                self._send_bytes(
                    200, content_type, body, headers,
                    compress=(fmt == "svg"),
                )
                return
            if parsed.path == "/api/credentials/reveal":
                credential_id = parse_qs(parsed.query).get("id", [""])[0]
                credential = next(
                    (item for item in self._all_credentials() if item.get("id") == credential_id),
                    None,
                )
                if credential is None:
                    raise ValueError("找不到该凭据")
                if not self._credential_allowed(user, credential):
                    raise PermissionError("无权查看该凭据")
                self._audit(
                    "credential.reveal", target_type="credential", target_id=credential_id,
                    actor=user,
                )
                self._send_json(200, {"ok": True, "uri": credential.get("uri", "")})
                return
            if parsed.path == "/api/admin/users":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, {"ok": True, "users": self._users_payload()})
                return
            if parsed.path == "/api/audit":
                events = self.server.management.list_audit(
                    actor_user_id="" if user["role"] == "admin" else user["id"],
                    limit=int(parse_qs(parsed.query).get("limit", ["100"])[0]),
                )
                self._send_json(200, {"ok": True, "events": events})
                return
            if parsed.path == "/api/access-events":
                query = parse_qs(parsed.query)
                if user["role"] != "admin":
                    device_id = str(query.get("device", [""])[0])
                    credential = next(
                        (item for item in self._all_credentials() if item.get("id") == device_id),
                        None,
                    )
                    if credential is None or not self._credential_allowed(user, credential):
                        raise PermissionError("用户端必须选择自己的设备凭据")
                self._send_json(200, self._search_access_events(query))
                return
            if parsed.path not in ("/api/analysis", "/api/logs"):
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            query = parse_qs(parsed.query)
            since_key = query.get("since", ["1h"])[0]
            if since_key not in SINCE:
                since_key = "1h"
            active = self._is_xray_active()
            allowed_ids = None if user["role"] == "admin" else self._owned_credential_ids(user)
            analysis, cached = self._analyze_range(
                since_key, SINCE[since_key], active,
                query.get("refresh", ["0"])[0] == "1",
                allowed_credential_ids=allowed_ids,
            )
            self._send_json(200, {
                "active": active, "analysis": analysis, "cached": cached,
                "cache_seconds": CACHE_SECONDS,
            })
        except PermissionError as exc:
            self._send_json(403, {"ok": False, "error": str(exc)})
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            payload = self._read_json()
            if parsed.path == "/api/auth/login":
                self._handle_login(payload)
                return
            user = self._require_user()
            if user is None:
                return
            if not self._csrf_valid():
                self._send_json(403, {"ok": False, "error": "安全令牌无效，请刷新页面"})
                return
            if parsed.path == "/api/auth/logout":
                self._audit("auth.logout", actor=user)
                self.server.management.delete_session(self._session_token())
                body = json.dumps({"ok": True}).encode()
                self._headers(200, "application/json; charset=utf-8", len(body), {
                    "Set-Cookie": (
                        f"{SESSION_COOKIE}=; Path=/; Max-Age=0; "
                        "Secure; HttpOnly; SameSite=Strict"
                    )
                })
                self.wfile.write(body)
                return
            if parsed.path == "/api/account/password":
                new_password = str(payload.get("new_password") or payload.get("password") or "")
                current_password = str(payload.get("current_password") or "")
                if not current_password:
                    raise ValueError("请输入当前密码")
                self.server.management.change_own_password(user["id"], current_password, new_password)
                self._audit("account.password_reset", target_type="user", target_id=user["id"], actor=user)
                self._send_json(200, {"ok": True, "reauthenticate": True})
                return
            if parsed.path == "/api/egress/probe":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                tag = str(payload.get("tag") or "").strip()
                self._run_egress_probe(tag)
                self._audit("egress.probe", target_type="egress", target_id=tag or "all", actor=user)
                self._send_json(200, self._egress_health_payload())
                return
            if parsed.path == "/api/system/settings":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                updated = self.server.management.update_settings(payload)
                self._audit("system.settings_update", target_type="system", actor=user)
                self._send_json(200, {"ok": True, "settings": updated})
                return
            if parsed.path == "/api/system/notify-test":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                res = self.server.notifier.deliver("测试告警通知", "这是一条来自 Xray Console 控制台的连通性测试消息。")
                self._audit("system.notify_test", target_type="system", actor=user)
                self._send_json(200, {"ok": True, **res})
                return
            if parsed.path == "/api/system/prune":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                days = int(payload.get("days", 30))
                if not 1 <= days <= 3650:
                    raise ValueError("保留天数必须在 1–3650 之间")
                res = self.server.access_archive.prune_older_than_days(days, max_batches=4)
                self._audit("system.archive_prune", target_type="archive", details={"days": days, **res}, actor=user)
                self._send_json(200, {"ok": True, **res, "archive": self.server.access_archive.stats()})
                return
            if parsed.path == "/api/system/sessions/revoke":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                revoked = self.server.management.revoke_other_sessions(user["id"], self._session_token())
                self._audit("security.sessions_revoke", target_type="session", details={"revoked": revoked}, actor=user)
                self._send_json(200, {
                    "ok": True,
                    "revoked": revoked,
                    "sessions": self.server.management.list_sessions(user["id"], self._session_token()),
                })
                return
            if parsed.path == "/api/system/backups/restore":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                name = str(payload.get("name") or "").strip()
                res = request_credential_admin({"action": "restore_backup", "name": name})
                if not res.get("ok"):
                    raise ValueError(res.get("error") or "快照回滚失败")
                self.server.registered_devices = load_device_registry(self.server.registry_path)
                refreshed = list(res.get("credentials") or [])
                self._set_credentials_cache(refreshed)
                self._prune_stale_egress_health(refreshed)
                self._invalidate_backups_cache()
                with self.server.analysis_lock:
                    self.server.analysis_cache.clear()
                apply_mode = str(res.get("apply_mode") or "")
                self._audit(
                    "system.backup_restore", target_type="backup", target_id=name,
                    details={"apply_mode": apply_mode} if apply_mode else None, actor=user,
                )
                self._send_json(200, {"ok": True, "restored": name, "apply_mode": apply_mode})
                return
            if parsed.path == "/api/admin/users":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._handle_admin_users(user, payload)
                return
            if parsed.path == "/api/admin/billing":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._handle_admin_billing(user, payload)
                return
            if parsed.path == "/api/egress/health":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, self._egress_health_payload())
                return
            if parsed.path == "/api/trends":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, {
                    "ok": True,
                    "hourly_connections": self.server.access_archive.hourly_connection_trend(24),
                    "daily_traffic": self.server.management.daily_traffic_series(14),
                })
                return
            if parsed.path == "/api/system/overview":
                if user["role"] != "admin":
                    raise PermissionError("需要管理员权限")
                self._send_json(200, self._system_overview_payload(user))
                return
            if parsed.path == "/api/credentials":
                self._handle_credentials(user, payload)
                return
            self._send_json(404, {"ok": False, "error": "not found"})
        except PermissionError as exc:
            self._send_json(403, {"ok": False, "error": str(exc)})
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.client_address[0]} {fmt % args}", flush=True)

    def log_error(self, fmt: str, *args: object) -> None:
        if args and isinstance(args[0], TimeoutError):
            return
        if "Request timed out" in fmt:
            return
        self.log_message(fmt, *args)


_SYS_CACHE_LOCK = threading.Lock()
_SYS_CACHE: tuple[float, dict] | None = None


def _inspect_tls_cert(cert_path: str) -> dict:
    """Report certificate validity relative to its own lifetime.

    Let's Encrypt short-lived IP certificates live ~6 days and renew at ~2/3 of
    their lifetime, so absolute "days left" thresholds would raise false alarms.
    """
    empty = {
        "valid": False, "subject": "", "not_before": "", "not_after": "",
        "days_left": None, "hours_left": None, "lifetime_days": None,
        "remaining_ratio": None, "state": "unknown",
    }
    if not cert_path or not Path(cert_path).is_file():
        return empty
    try:
        out = subprocess.run(
            ["/usr/bin/openssl", "x509", "-startdate", "-enddate", "-subject", "-noout", "-in", cert_path],
            capture_output=True, text=True, timeout=3, check=False,
        )
        if out.returncode != 0:
            return empty
        fields: dict[str, str] = {}
        for line in out.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()

        def parse(raw: str) -> datetime | None:
            try:
                return datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            except (ValueError, TypeError):
                return None

        not_before = parse(fields.get("notBefore", ""))
        not_after = parse(fields.get("notAfter", ""))
        now = datetime.now(timezone.utc)
        result = dict(empty)
        result.update({"valid": True, "subject": fields.get("subject", "")[:120]})
        if not_after:
            seconds_left = (not_after - now).total_seconds()
            result["not_after"] = not_after.isoformat(timespec="seconds")
            result["days_left"] = int(seconds_left // 86400)
            result["hours_left"] = round(seconds_left / 3600, 1)
            state = "ok"
            if not_before:
                lifetime = max(1.0, (not_after - not_before).total_seconds())
                ratio = max(0.0, seconds_left / lifetime)
                result["not_before"] = not_before.isoformat(timespec="seconds")
                result["lifetime_days"] = round(lifetime / 86400, 1)
                result["remaining_ratio"] = round(ratio, 3)
                # Renewal normally happens with ~1/3 lifetime left.
                if ratio < 0.12 or seconds_left < 12 * 3600:
                    state = "critical"
                elif ratio < 0.25:
                    state = "renew_due"
            elif seconds_left < 7 * 86400:
                state = "renew_due"
            if seconds_left <= 0:
                state = "expired"
            result["state"] = state
        return result
    except Exception:
        return empty


def collect_system_metrics(cert_path: str, access_db: Path, mgmt_db: Path) -> dict:
    global _SYS_CACHE
    now = time.monotonic()
    with _SYS_CACHE_LOCK:
        if _SYS_CACHE and now - _SYS_CACHE[0] < 5.0:
            return dict(_SYS_CACHE[1])

    load1 = load5 = load15 = 0.0
    try:
        parts = Path("/proc/loadavg").read_text().split()
        load1, load5, load15 = float(parts[0]), float(parts[1]), float(parts[2])
    except Exception:
        pass
    cpu_count = os.cpu_count() or 1

    mem_total = mem_avail = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) * 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) * 1024
    except Exception:
        pass
    mem_used = max(0, mem_total - mem_avail)

    rss_bytes = 0
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss_bytes = int(line.split()[1]) * 1024
                break
    except Exception:
        pass

    host_uptime_s = 0
    try:
        host_uptime_s = int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception:
        pass

    disk = shutil.disk_usage(str(access_db.parent if access_db.parent.exists() else Path("/")))
    access_bytes = sum(p.stat().st_size for p in access_db.parent.glob(access_db.name + "*") if p.is_file()) if access_db.parent.exists() else 0
    mgmt_bytes = sum(p.stat().st_size for p in mgmt_db.parent.glob(mgmt_db.name + "*") if p.is_file()) if mgmt_db.parent.exists() else 0

    xray_started = ""
    try:
        st = subprocess.run(
            ["/usr/bin/systemctl", "show", JOURNAL_UNIT, "-p", "ActiveEnterTimestamp", "--value"],
            capture_output=True, text=True, timeout=2, check=False,
        )
        if st.returncode == 0:
            xray_started = st.stdout.strip()
    except Exception:
        pass

    tcp_cc = ""
    tcp_qdisc = ""
    try:
        tcp_cc = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
        tcp_qdisc = Path("/proc/sys/net/core/default_qdisc").read_text().strip()
    except Exception:
        pass

    payload = {
        "cpu_count": cpu_count,
        "load": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "mem_total_bytes": mem_total,
        "mem_used_bytes": mem_used,
        "mem_percent": round(mem_used * 100 / mem_total, 1) if mem_total else 0.0,
        "console_rss_bytes": rss_bytes,
        "disk_total_bytes": disk.total,
        "disk_used_bytes": disk.used,
        "disk_free_bytes": disk.free,
        "disk_percent": round(disk.used * 100 / disk.total, 1) if disk.total else 0.0,
        "access_db_bytes": access_bytes,
        "management_db_bytes": mgmt_bytes,
        "host_uptime_seconds": host_uptime_s,
        "xray_started_at": xray_started,
        "tcp_congestion_control": tcp_cc,
        "tcp_qdisc": tcp_qdisc,
        "tls_cert": _inspect_tls_cert(cert_path),
    }
    with _SYS_CACHE_LOCK:
        _SYS_CACHE = (now, payload)
    return dict(payload)


def _start_background_monitor(server: SecureThreadingHTTPServer) -> None:
    """Single lightweight daemon thread for warmup, egress probes, policy enforcement, and retention."""
    def _loop() -> None:
        # 1. Warm current month billing cache immediately
        try:
            ids = [item["id"] for item in server.registered_devices if item.get("id")]
            if ids:
                month = server.management.current_month()
                from_us, to_us = LogHandler._month_bounds_us(month)
                server.access_archive.count_connections_by_device(ids, from_us=from_us, to_us=to_us)
                server.access_archive.hourly_connection_trend(24)
        except Exception:
            pass

        last_probe = 0.0
        last_policy = 0.0
        last_retention = 0.0
        last_cert = 0.0
        prev_probe_status: dict[str, str] = {}

        time.sleep(6.0)
        while True:
            now = time.monotonic()

            # 2. Periodic egress health probe (every 10 min)
            if now - last_probe >= 600.0:
                last_probe = now
                try:
                    resp = request_credential_admin({"action": "probe_egress"})
                    if resp.get("ok"):
                        probes = list(resp.get("probes") or [])
                        exit_ips = [p["exit_ip"] for p in probes if p.get("exit_ip")]
                        geo_map = server.geo_resolver.resolve_many(exit_ips, max_items=16, wait_seconds=0.8) if exit_ips else {}
                        for p in probes:
                            ip = p.get("exit_ip") or ""
                            p["geo"] = geo_map.get(ip, {}) if ip else {}
                        with server.egress_health_lock:
                            server.egress_health_map = {p["tag"]: p for p in probes}
                        for p in probes:
                            tag = p["tag"]
                            st = p["status"]
                            if (
                                st == "error"
                                and p.get("referenced", True)
                                and prev_probe_status.get(tag) != "error"
                            ):
                                server.notifier.notify(
                                    f"egress:{tag}",
                                    f"出口代理异常：{tag}",
                                    f"地址 {p['address']}:{p['port']} 探测失败：{p.get('error') or '未知错误'}",
                                    setting_flag="alert_on_egress_down",
                                )
                            prev_probe_status[tag] = st
                except Exception:
                    pass

            # 2b. TLS certificate watchdog (every 30 min). The certbot deploy hook
            # restarts this console after renewal; alert only if renewal is late.
            if now - last_cert >= 1800.0:
                last_cert = now
                try:
                    cert = _inspect_tls_cert(getattr(server, "cert_path", ""))
                    if cert.get("state") in ("critical", "expired"):
                        server.notifier.notify(
                            "tls:cert",
                            "控制台 HTTPS 证书未按时续期",
                            f"证书将于 {cert.get('not_after')} 到期（剩余 {cert.get('hours_left')} 小时），"
                            "请检查 certbot-xray-renew.timer 与 80 端口挑战是否可用。",
                        )
                except Exception:
                    pass

            # 3. Credential expiry enforcement (every 60s; reads devices.json directly so
            # zero root socket / xray subprocesses are spawned unless a credential actually expired)
            if now - last_policy >= 60.0:
                last_policy = now
                try:
                    reg_items = load_device_registry(server.registry_path)
                    if reg_items:
                        server.registered_devices = reg_items
                    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    for c in reg_items:
                        exp = str(c.get("expires_at") or "")
                        if c.get("protected") or not c.get("enabled", True) or not exp or exp > now_iso:
                            continue
                        tr = request_credential_admin({
                            "action": "toggle", "id": c["id"], "enabled": False, "reason": "expired",
                        })
                        if not tr.get("ok"):
                            continue
                        server.registered_devices = load_device_registry(server.registry_path)
                        with server.credentials_lock:
                            server.credentials_cache = {
                                "expires_at": time.monotonic() + CREDENTIAL_CACHE_SECONDS,
                                "items": list(tr.get("credentials") or []),
                            }
                        server.management.audit(
                            actor=None, actor_username="policy-enforcer",
                            action="credential.auto_disable", target_type="credential",
                            target_id=c["id"], details={"reason": "expired", "name": c.get("name", "")},
                        )
                        server.notifier.notify(
                            f"policy:{c['id']}:expired",
                            f"凭据已到期自动停用：{c.get('name', c['id'])}",
                            f"凭据 {c['id']} 已到期并自动暂停，可在控制台延长到期时间后恢复。",
                            setting_flag="alert_on_policy",
                        )
                except Exception:
                    pass

            # 4. Automatic archive retention cleanup (every 6 hours, only if configured >= 7 days)
            if now - last_retention >= 21600.0:
                last_retention = now
                try:
                    settings = server.management.get_settings()
                    days = int(settings.get("access_retention_days") or 0)
                    if days >= 7:
                        server.access_archive.prune_older_than_days(days, max_batches=2)
                except Exception:
                    pass

            time.sleep(15.0)

    threading.Thread(target=_loop, name="xray-bg-monitor", daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()

    management = ManagementStore(
        os.environ.get("MANAGEMENT_DB_PATH", "/var/lib/xray-logview/management.db")
    )
    if not management.has_admin():
        bootstrap_user = os.environ.get("LOGVIEW_USER", "")
        bootstrap_password = os.environ.get("LOGVIEW_PASSWORD", "")
        if not bootstrap_user or not bootstrap_password:
            raise SystemExit(
                "首次启动需要 LOGVIEW_USER 和 LOGVIEW_PASSWORD 来创建管理员"
            )
        created = management.bootstrap_admin(bootstrap_user, bootstrap_password)
        if created:
            management.audit(
                actor=None, actor_username="system", action="admin.bootstrap",
                target_type="user", target_id=created["id"],
                details={"username": created["username"]},
            )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server = SecureThreadingHTTPServer((args.host, args.port), LogHandler, context)
    server.cert_path = args.cert
    server.management = management
    server.login_lock = threading.Lock()
    server.login_failures = {}
    server.analysis_cache = {}
    server.analysis_lock = threading.Lock()
    server.credentials_lock = threading.Lock()
    server.credentials_fetch_lock = threading.Lock()
    server.credentials_cache = None
    server.service_status_lock = threading.Lock()
    server.service_status_cache = None
    server.egress_health_lock = threading.Lock()
    server.egress_health_map = {}
    server.backups_lock = threading.Lock()
    server.backups_cache = None
    server.analysis_key_locks = {}
    server.qr_cache = QRCache(max_entries=128)
    server.notifier = AlertNotifier(management.get_settings)
    server.registry_path = os.environ.get(
        "DEVICE_REGISTRY_PATH", "/etc/xray-logview-devices.json"
    )
    server.registered_devices = load_device_registry(server.registry_path)
    server.qr_manifest = load_qr_manifest()
    server.geo_resolver = GeoResolver(
        os.environ.get("GEO_CACHE_PATH", "/var/cache/xray-logview/geo.json"),
        timeout_seconds=GEO_LOOKUP_TIMEOUT_SECONDS,
    )
    server.access_archive = AccessArchive(
        os.environ.get("ACCESS_DB_PATH", "/var/lib/xray-logview/access.db")
    )
    server.journal_collector = JournalCollector(server.access_archive)
    server.journal_collector.start()
    server.usage_meter = XrayStatsMeter.from_environment(
        management, lambda: server.registered_devices,
    )
    server.usage_meter.start()
    _start_background_monitor(server)
    server.serve_forever()


if __name__ == "__main__":
    main()
