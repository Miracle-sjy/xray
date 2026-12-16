"""Small HTTPS IP geolocation client with non-blocking bounded background cache."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, wait
import ipaddress
import json
import os
from pathlib import Path
import threading
import time
from urllib.parse import quote
from urllib.request import Request, urlopen


class GeoResolver:
    """Resolve public IPs through ipwho.is without blocking requests or exhausting threads."""

    API_URL = (
        "https://ipwho.is/{ip}?"
        "fields=success,message,country,country_code,region,city,connection&lang=zh-CN"
    )

    def __init__(
        self,
        cache_path: str,
        ttl_seconds: int = 24 * 60 * 60,
        failure_ttl_seconds: int = 60 * 60,
        timeout_seconds: float = 2.5,
        max_workers: int = 2,
    ) -> None:
        self.cache_path = Path(cache_path)
        self.ttl_seconds = ttl_seconds
        self.failure_ttl_seconds = failure_ttl_seconds
        self.timeout_seconds = timeout_seconds
        self._lock = threading.Lock()
        self._entries = self._load()
        self._in_flight: dict[str, Future] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, min(max_workers, 4)),
            thread_name_prefix="xray-geo",
        )
        self._last_save = 0.0

    def _load(self) -> dict:
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
            entries = payload.get("entries", {})
            return entries if isinstance(entries, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _save_locked(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_save < 5.0:
            return
        if len(self._entries) > 4096:
            now_wall = time.time()
            expired = [k for k, v in self._entries.items() if v.get("expires_at", 0) <= now_wall]
            for k in expired:
                self._entries.pop(k, None)
            while len(self._entries) > 4096:
                oldest = min(self._entries, key=lambda k: self._entries[k].get("expires_at", 0))
                self._entries.pop(oldest, None)
        snapshot = dict(self._entries)
        self._last_save = now
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.cache_path.with_suffix(".tmp")
            temporary.write_text(
                json.dumps({"version": 1, "entries": snapshot}, ensure_ascii=False),
                encoding="utf-8",
            )
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.cache_path)
        except OSError:
            pass

    @staticmethod
    def _local_result(ip: str) -> dict | None:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return {
                "status": "invalid", "label": "无效地址", "country_code": "",
                "isp": "", "asn": "", "estimated": True,
            }
        if address.is_global:
            return None
        return {
            "status": "local", "label": "内网或保留地址", "country_code": "",
            "isp": "不发送至地理数据库", "asn": "", "estimated": True,
        }

    def _lookup(self, ip: str) -> dict:
        url = self.API_URL.format(ip=quote(ip, safe=""))
        request = Request(url, headers={"User-Agent": "XrayLogView/2.0"})
        with urlopen(request, timeout=self.timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if not payload.get("success"):
            raise RuntimeError(payload.get("message") or "geolocation lookup failed")

        parts = []
        for value in (payload.get("country"), payload.get("region"), payload.get("city")):
            if value and value not in parts:
                parts.append(str(value))
        connection = payload.get("connection") or {}
        asn = connection.get("asn")
        return {
            "status": "ok",
            "label": " · ".join(parts) or "位置未知",
            "country_code": str(payload.get("country_code") or ""),
            "isp": str(connection.get("org") or connection.get("isp") or "运营商未知"),
            "asn": f"AS{asn}" if asn else "",
            "estimated": True,
        }

    def _fetch_and_store(self, ip: str) -> dict:
        now = time.time()
        try:
            data = self._lookup(ip)
            expires_at = now + self.ttl_seconds
        except Exception as exc:
            with self._lock:
                stale = self._entries.get(ip, {}).get("data")
            if isinstance(stale, dict) and stale.get("status") == "ok":
                data = dict(stale)
                data["stale"] = True
            else:
                data = self._unavailable(str(exc))
            expires_at = now + self.failure_ttl_seconds

        with self._lock:
            self._entries[ip] = {"expires_at": expires_at, "data": data}
            self._in_flight.pop(ip, None)
            self._save_locked(force=True)
        return data

    @staticmethod
    def _unavailable(message: str = "") -> dict:
        return {
            "status": "unavailable", "label": "位置暂不可用", "country_code": "",
            "isp": message[:100] or "地理数据库查询失败", "asn": "", "estimated": True,
        }

    def resolve_many(
        self, ips: list[str], max_items: int = 8, wait_seconds: float = 0.6,
    ) -> dict[str, dict]:
        unique_ips = list(dict.fromkeys(ip for ip in ips if ip))[:max_items]
        now = time.time()
        results: dict[str, dict] = {}
        pending: dict[Future, str] = {}

        with self._lock:
            for ip in unique_ips:
                local = self._local_result(ip)
                if local:
                    results[ip] = local
                    continue
                cached = self._entries.get(ip, {})
                if cached.get("expires_at", 0) > now and isinstance(cached.get("data"), dict):
                    results[ip] = cached["data"]
                    continue
                future = self._in_flight.get(ip)
                if future is None or future.done():
                    future = self._executor.submit(self._fetch_and_store, ip)
                    self._in_flight[ip] = future
                pending[future] = ip

        if pending:
            if wait_seconds > 0:
                done, not_done = wait(pending.keys(), timeout=wait_seconds)
            else:
                done, not_done = set(), set(pending.keys())
            for future in done:
                ip = pending[future]
                try:
                    results[ip] = future.result()
                except Exception as exc:
                    results[ip] = self._unavailable(str(exc))
            if not_done:
                with self._lock:
                    for future in not_done:
                        ip = pending[future]
                        stale = self._entries.get(ip, {}).get("data")
                        if isinstance(stale, dict) and stale.get("status") == "ok":
                            data = dict(stale)
                            data["stale"] = True
                            results[ip] = data
                        else:
                            results[ip] = self._unavailable("正在后台解析位置，稍后刷新可显示")
        return results
