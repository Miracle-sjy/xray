"""Zero-dependency Telegram Bot & generic Webhook alert dispatcher with cooldown."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import threading
import time
from urllib.parse import quote
from urllib.request import Request, urlopen


class AlertNotifier:
    """Send operational alerts via Telegram Bot and/or JSON Webhook without blocking callers."""

    def __init__(self, settings_loader, *, cooldown_seconds: float = 1800.0, timeout: float = 6.0) -> None:
        self.settings_loader = settings_loader
        self.cooldown_seconds = cooldown_seconds
        self.timeout = timeout
        self._lock = threading.Lock()
        self._last_sent: dict[str, float] = {}

    def _send_telegram(self, token: str, chat_id: str, text: str) -> None:
        url = f"https://api.telegram.org/bot{quote(token, safe=':')}/sendMessage"
        payload = json.dumps({"chat_id": chat_id, "text": text, "disable_web_page_preview": True}).encode("utf-8")
        req = Request(url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "XrayConsole/3.0"})
        with urlopen(req, timeout=self.timeout) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Telegram HTTP {resp.status}")

    def _send_webhook(self, url: str, title: str, text: str) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError("Webhook URL 必须使用 http:// 或 https://")
        body = json.dumps({
            "title": title,
            "text": text,
            "msgtype": "text",
            "content": {"text": f"{title}\n{text}"},
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }, ensure_ascii=False).encode("utf-8")
        req = Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "XrayConsole/3.0"})
        with urlopen(req, timeout=self.timeout) as resp:
            if resp.status >= 400:
                raise RuntimeError(f"Webhook HTTP {resp.status}")

    def deliver(self, title: str, message: str) -> dict:
        cfg = self.settings_loader()
        token = str(cfg.get("telegram_bot_token") or "").strip()
        chat_id = str(cfg.get("telegram_chat_id") or "").strip()
        webhook = str(cfg.get("webhook_url") or "").strip()
        if not (token and chat_id) and not webhook:
            raise ValueError("尚未配置 Telegram Bot 或 Webhook 通知渠道")

        full_text = f"[Xray Console] {title}\n{message}"
        results: dict[str, str] = {}
        errors: list[str] = []

        if token and chat_id:
            try:
                self._send_telegram(token, chat_id, full_text)
                results["telegram"] = "ok"
            except Exception as exc:
                results["telegram"] = str(exc)[:120]
                errors.append(f"Telegram: {exc}")

        if webhook:
            try:
                self._send_webhook(webhook, title, message)
                results["webhook"] = "ok"
            except Exception as exc:
                results["webhook"] = str(exc)[:120]
                errors.append(f"Webhook: {exc}")

        if errors and len(errors) == len(results):
            raise RuntimeError("；".join(errors))
        return {"channels": results, "warnings": errors}

    def notify(self, key: str, title: str, message: str, *, setting_flag: str = "") -> None:
        cfg = self.settings_loader()
        if setting_flag and cfg.get(setting_flag, "1") != "1":
            return
        token = str(cfg.get("telegram_bot_token") or "").strip()
        chat_id = str(cfg.get("telegram_chat_id") or "").strip()
        webhook = str(cfg.get("webhook_url") or "").strip()
        if not (token and chat_id) and not webhook:
            return
        now = time.monotonic()
        with self._lock:
            if len(self._last_sent) > 256:
                cutoff = now - self.cooldown_seconds * 2
                self._last_sent = {k: ts for k, ts in self._last_sent.items() if ts > cutoff}
            last = self._last_sent.get(key, 0.0)
            if now - last < self.cooldown_seconds:
                return
            self._last_sent[key] = now
        try:
            self.deliver(title, message)
        except Exception:
            pass


__all__ = ["AlertNotifier"]
