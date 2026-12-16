"""Xray Stats API collector for byte-accurate per-credential usage metering."""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from typing import Callable

from management import ManagementStore


STAT_RE = re.compile(r"^user>>>(?P<credential>.+?)>>>traffic>>>(?P<direction>uplink|downlink)$")


def parse_stats_payload(payload: dict) -> dict[str, dict[str, int]]:
    """Normalize Xray's statsquery response by credential email."""
    result: dict[str, dict[str, int]] = {}
    for item in payload.get("stat", []) if isinstance(payload, dict) else []:
        if not isinstance(item, dict):
            continue
        match = STAT_RE.match(str(item.get("name") or ""))
        if not match:
            continue
        try:
            value = max(0, int(item.get("value", 0)))
        except (TypeError, ValueError):
            continue
        credential = match.group("credential")
        direction = match.group("direction")
        result.setdefault(credential, {})[direction] = value
    return result


class XrayStatsMeter:
    """Poll Xray StatsService periodically and record real byte deltas per credential."""

    def __init__(
        self, management: ManagementStore, credential_loader: Callable[[], list[dict]],
        *, xray_bin: str = "/usr/local/bin/xray", stats_server: str = "",
        interval_seconds: int = 30,
    ) -> None:
        self.management = management
        self.credential_loader = credential_loader
        self.xray_bin = xray_bin
        self.stats_server = stats_server.strip()
        self.interval_seconds = max(10, int(interval_seconds))
        self._stop = threading.Event()
        self._poll_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.last_error = ""
        self.last_sync = ""

    @classmethod
    def from_environment(cls, management: ManagementStore, credential_loader: Callable[[], list[dict]]):
        return cls(
            management, credential_loader,
            xray_bin=os.environ.get("XRAY_BIN", "/usr/local/bin/xray"),
            stats_server=os.environ.get("XRAY_STATS_SERVER", ""),
            interval_seconds=int(os.environ.get("XRAY_STATS_INTERVAL_SECONDS", "30")),
        )

    def status(self) -> dict:
        return {
            "enabled": bool(self.stats_server),
            "stats_server": self.stats_server,
            "interval_seconds": self.interval_seconds,
            "last_sync": self.last_sync,
            "last_error": self.last_error,
        }

    def start(self) -> None:
        if not self.stats_server or (self._thread and self._thread.is_alive()):
            return
        self._thread = threading.Thread(target=self._run, name="xray-usage-meter", daemon=True)
        self._thread.start()

    def _query(self) -> dict[str, dict[str, int]]:
        result = subprocess.run(
            [self.xray_bin, "api", "statsquery", "--server", self.stats_server],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "Xray StatsService 查询失败")
        text = result.stdout.strip()
        if not text:
            return {}
        return parse_stats_payload(json.loads(text))

    def _record(self, stats: dict[str, dict[str, int]]) -> int:
        owners = {
            str(item.get("id") or ""): str(item.get("owner_user_id") or "")
            for item in self.credential_loader()
            if item.get("id")
        }
        updated_credentials = 0
        for credential_id, directions in stats.items():
            deltas = {"bytes_in": 0, "bytes_out": 0}
            for direction, current in directions.items():
                previous = self.management.usage_checkpoint(credential_id, direction)
                self.management.save_usage_checkpoint(credential_id, direction, current)
                if previous is None:
                    delta = current
                elif current >= previous:
                    delta = current - previous
                else:
                    # Xray process restarted and reset its in-memory counter
                    delta = current
                if delta > 0:
                    deltas["bytes_in" if direction == "downlink" else "bytes_out"] += delta
            if deltas["bytes_in"] or deltas["bytes_out"]:
                self.management.add_credential_traffic(
                    credential_id,
                    bytes_in=deltas["bytes_in"],
                    bytes_out=deltas["bytes_out"],
                    source="xray-stats",
                )
                updated_credentials += 1
                owner_id = owners.get(credential_id, "")
                if owner_id:
                    try:
                        self.management.add_usage(
                            user_id=owner_id, credential_id=credential_id,
                            bytes_in=deltas["bytes_in"], bytes_out=deltas["bytes_out"],
                            source="xray-stats",
                        )
                    except Exception:
                        pass
        return updated_credentials

    def poll_once(self) -> dict:
        if not self.stats_server:
            raise RuntimeError("未配置 XRAY_STATS_SERVER，无法采集字节流量")
        with self._poll_lock:
            try:
                stats = self._query()
                updated = self._record(stats)
                self.last_error = ""
                self.last_sync = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                return {"observed": len(stats), "updated": updated, "last_sync": self.last_sync}
            except Exception as exc:
                self.last_error = str(exc)[:300]
                raise

    def _run(self) -> None:
        # Initial poll shortly after startup so UI gets real data immediately
        if not self._stop.wait(2.0):
            try:
                self.poll_once()
            except Exception:
                pass
        while not self._stop.wait(self.interval_seconds):
            try:
                self.poll_once()
            except Exception:
                pass


__all__ = ["STAT_RE", "parse_stats_payload", "XrayStatsMeter"]
