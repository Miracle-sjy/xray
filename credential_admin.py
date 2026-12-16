#!/usr/bin/env python3
"""Root-only, socket-activated credential manager for the Xray dashboard."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
from urllib.parse import unquote, urlparse
import uuid

try:
    import fcntl
except ImportError:  # Windows test environment only; production is Linux.
    fcntl = None

from provision_devices import (
    LEGACY_ID,
    build_share_uri,
    derive_public_key,
    find_vless_inbound,
    users_for,
)


CONFIG_PATH = Path(os.environ.get(
    "XRAY_CREDENTIAL_CONFIG_PATH", "/usr/local/etc/xray/config.json"
))
REGISTRY_PATH = Path(os.environ.get(
    "XRAY_CREDENTIAL_REGISTRY_PATH", "/etc/xray-logview/devices.json"
))
LOCK_PATH = Path(os.environ.get(
    "XRAY_CREDENTIAL_LOCK_PATH", "/run/lock/xray-credential-admin.lock"
))
BACKUP_DIR = Path(os.environ.get(
    "XRAY_CREDENTIAL_BACKUP_DIR", "/var/lib/xray-credential-admin/backups"
))
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
PUBLIC_HOST = os.environ.get("XRAY_PUBLIC_HOST", "127.0.0.1")
XRAY_SERVICE = os.environ.get("XRAY_SERVICE", "xray")


class RequestError(ValueError):
    pass


def clean_name(value: object) -> str:
    name = " ".join(str(value or "").split())
    if not 1 <= len(name) <= 40:
        raise RequestError("名称长度必须为 1–40 个字符")
    if any(ord(char) < 32 for char in name):
        raise RequestError("名称包含无效控制字符")
    return name


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json_atomic(path: Path, payload: dict) -> None:
    original = path.stat()
    safe_mode = (stat.S_IMODE(original.st_mode) & 0o640) or 0o640
    temporary = path.with_name(f"{path.stem}.credential-new{path.suffix}")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, safe_mode)
    if hasattr(os, "chown"):
        os.chown(temporary, original.st_uid, original.st_gid)
    os.replace(temporary, path)


def registry_devices(registry: dict) -> list[dict]:
    devices = registry.setdefault("devices", [])
    if not isinstance(devices, list):
        raise RequestError("设备登记文件格式无效")
    return devices


def clean_owner_id(value: object) -> str:
    owner_id = str(value or "").strip()
    if len(owner_id) > 80 or any(ord(char) < 33 for char in owner_id):
        raise RequestError("无效的用户归属")
    return owner_id


def clean_note(value: object) -> str:
    note = " ".join(str(value or "").split())
    if len(note) > 120 or any(ord(char) < 32 for char in note):
        raise RequestError("备注长度不能超过 120 个字符且不能包含控制字符")
    return note


def clean_expires_at(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) > 40:
        raise RequestError("到期时间格式无效")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise RequestError("到期时间格式无效") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def clean_quota_bytes(value: object) -> int:
    if value is None or value == "":
        return 0
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise RequestError("流量配额必须为非负整数") from exc
    if num < 0 or num > 100 * (1024 ** 4):
        raise RequestError("流量配额超出允许范围")
    return num


def _resolve_egress_by_credential(config: dict, inbound_tag: str) -> dict[str, dict]:
    """Extract read-only egress summary (never proxy secrets) per credential."""
    outbounds_by_tag: dict[str, dict] = {}
    for outbound in config.get("outbounds", []):
        tag = str(outbound.get("tag") or "").strip()
        if not tag:
            continue
        protocol = str(outbound.get("protocol") or "").strip().lower()
        address = ""
        port = 0
        settings = outbound.get("settings") or {}
        if protocol in ("socks", "http"):
            servers = settings.get("servers") or []
            if servers and isinstance(servers[0], dict):
                address = str(servers[0].get("address") or "")
                try:
                    port = int(servers[0].get("port") or 0)
                except (TypeError, ValueError):
                    port = 0
        outbounds_by_tag[tag] = {
            "tag": tag,
            "protocol": protocol,
            "address": address,
            "port": port,
        }

    default_tag = ""
    user_tags: dict[str, str] = {}
    for rule in config.get("routing", {}).get("rules", []):
        outbound_tag = str(rule.get("outboundTag") or "").strip()
        if not outbound_tag:
            continue
        rule_users = rule.get("user") or []
        if isinstance(rule_users, list) and rule_users:
            for user_email in rule_users:
                email = str(user_email or "").strip()
                if email and email not in user_tags:
                    user_tags[email] = outbound_tag
        elif not default_tag:
            inbound_tags = rule.get("inboundTag") or []
            if inbound_tag and isinstance(inbound_tags, list) and inbound_tag in inbound_tags:
                default_tag = outbound_tag

    if not default_tag and config.get("outbounds"):
        default_tag = str(config["outbounds"][0].get("tag") or "")

    return {
        "__default__": outbounds_by_tag.get(default_tag, {"tag": default_tag, "protocol": "", "address": "", "port": 0}),
        **{
            email: outbounds_by_tag.get(tag, {"tag": tag, "protocol": "", "address": "", "port": 0})
            for email, tag in user_tags.items()
        },
    }


def list_credentials(config: dict, registry: dict) -> list[dict]:
    inbound = find_vless_inbound(config)
    inbound_tag = str(inbound.get("tag") or "")
    egress_map = _resolve_egress_by_credential(config, inbound_tag)
    default_egress = egress_map.get("__default__", {})
    users = {
        str(user.get("email") or "").strip(): user
        for user in users_for(inbound)
        if str(user.get("email") or "").strip()
    }
    reality = inbound.get("streamSettings", {}).get("realitySettings", {})
    private_key = str(reality.get("privateKey") or "")
    if not private_key:
        raise RequestError("Reality 私钥缺失，无法生成导入链接")
    public_key = derive_public_key(XRAY_BIN, private_key)

    credentials = []
    for registered in registry_devices(registry):
        credential_id = str(registered.get("id") or "").strip()
        if not credential_id:
            continue
        user = users.get(credential_id)
        dedicated = credential_id in egress_map
        egress = dict(egress_map.get(credential_id) or default_egress)
        egress["dedicated"] = dedicated
        enabled_flag = bool(registered.get("enabled", True))
        paused = not enabled_flag
        item = {
            "id": credential_id,
            "name": str(registered.get("name") or credential_id),
            "owner_user_id": str(registered.get("owner_user_id") or ""),
            "created_at": str(registered.get("created_at") or ""),
            "note": str(registered.get("note") or ""),
            "expires_at": str(registered.get("expires_at") or ""),
            "quota_bytes": int(registered.get("quota_bytes") or 0),
            "enabled": enabled_flag and user is not None,
            "paused": paused,
            "auto_disabled_reason": str(registered.get("auto_disabled_reason") or ""),
            "protected": credential_id == LEGACY_ID,
            "configured": user is not None,
            "egress": egress,
            "uri": "",
        }
        if user is not None:
            profile = {
                "id": credential_id,
                "name": item["name"],
                "uuid": str(user.get("id") or ""),
            }
            item["uri"] = build_share_uri(inbound, PUBLIC_HOST, profile, public_key)
        credentials.append(item)
    return credentials


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("SOCKS5 连接意外中断")
        buf.extend(chunk)
    return bytes(buf)


def probe_socks5_outbound(outbound: dict, *, timeout: float = 5.5) -> dict:
    """Perform a pure-stdlib RFC1928/1929 SOCKS5 probe to verify reachability, latency, and exit IP."""
    tag = str(outbound.get("tag") or "")
    servers = (outbound.get("settings") or {}).get("servers") or []
    srv = servers[0] if servers and isinstance(servers[0], dict) else {}
    address = str(srv.get("address") or "")
    port = int(srv.get("port") or 0)
    users = srv.get("users") or []
    auth_user = str(users[0].get("user") or "") if users and isinstance(users[0], dict) else ""
    auth_pass = str(users[0].get("pass") or "") if users and isinstance(users[0], dict) else ""
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if not address or not port:
        return {
            "tag": tag, "address": address, "port": port,
            "status": "error", "latency_ms": 0, "exit_ip": "",
            "error": "缺少代理地址或端口", "checked_at": checked_at,
        }

    started = time.perf_counter()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
        sock.settimeout(timeout)

        # Greeting
        if auth_user:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5:
            raise RuntimeError("非 SOCKS5 协议响应")
        if method == 0x02:
            if not auth_user:
                raise RuntimeError("代理要求认证但未配置账号")
            ub = auth_user.encode("utf-8")
            pb = auth_pass.encode("utf-8")
            sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aver, astatus = _recv_exact(sock, 2)
            if aver != 1 or astatus != 0:
                raise RuntimeError("SOCKS5 账号密码认证失败")
        elif method != 0x00:
            raise RuntimeError(f"不支持的 SOCKS5 认证方式 ({method})")

        # CONNECT to api.ipify.org:80 (fast plain HTTP IP echo)
        target_host = b"api.ipify.org"
        req = b"\x05\x01\x00\x03" + bytes([len(target_host)]) + target_host + struct.pack(">H", 80)
        sock.sendall(req)
        rver, rep, _, atyp = _recv_exact(sock, 4)
        if rver != 5 or rep != 0:
            raise RuntimeError(f"SOCKS5 连接目标失败 (code={rep})")
        if atyp == 1:
            _recv_exact(sock, 4 + 2)
        elif atyp == 3:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        elif atyp == 4:
            _recv_exact(sock, 16 + 2)

        sock.sendall(
            b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: XrayHealth/1.0\r\nConnection: close\r\n\r\n"
        )
        chunks: list[bytes] = []
        total = 0
        while total < 4096:
            try:
                chunk = sock.recv(1024)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if b"\r\n\r\n" in b"".join(chunks) and total > 64:
                # Response body is just an IP string (<45 bytes)
                raw_so_far = b"".join(chunks)
                body_part = raw_so_far.split(b"\r\n\r\n", 1)[1].strip()
                if body_part:
                    break
        raw_resp = b"".join(chunks).decode("latin1", errors="replace")
        if "\r\n\r\n" not in raw_resp:
            raise RuntimeError("探测目标未返回有效 HTTP 响应")
        header, body = raw_resp.split("\r\n\r\n", 1)
        if "200" not in header.splitlines()[0]:
            raise RuntimeError(f"探测返回异常状态: {header.splitlines()[0][:40]}")
        exit_ip = body.strip().splitlines()[0].strip()
        latency_ms = round((time.perf_counter() - started) * 1000)
        return {
            "tag": tag, "address": address, "port": port,
            "status": "ok", "latency_ms": latency_ms, "exit_ip": exit_ip,
            "error": "", "checked_at": checked_at,
        }
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000)
        return {
            "tag": tag, "address": address, "port": port,
            "status": "error", "latency_ms": latency_ms, "exit_ip": "",
            "error": str(exc)[:140], "checked_at": checked_at,
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_egress_outbounds(config: dict, target_tag: str = "", registry: dict | None = None) -> list[dict]:
    socks_outbounds = [
        ob for ob in config.get("outbounds", [])
        if str(ob.get("protocol") or "").lower() == "socks"
        and (not target_tag or str(ob.get("tag") or "") == target_tag)
    ]
    if not socks_outbounds:
        return []
    results: list[dict] = []
    workers = min(4, len(socks_outbounds))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_socks5_outbound, ob): str(ob.get("tag") or "") for ob in socks_outbounds}
        for future in as_completed(futures):
            results.append(future.result())
    order = {str(ob.get("tag") or ""): i for i, ob in enumerate(socks_outbounds)}
    results.sort(key=lambda r: order.get(r["tag"], 999))
    # An outbound is "referenced" only by rules that can still match traffic:
    # rules without a user filter (inbound/default rules), or user rules naming
    # a credential that still exists (active client or paused registry entry).
    known_users: set[str] = set()
    for inbound in config.get("inbounds", []):
        for client in (inbound.get("settings") or {}).get("clients", []) or []:
            email = str(client.get("email") or "").strip()
            if email:
                known_users.add(email)
    if registry:
        known_users.update(
            str(d.get("id") or "").strip() for d in registry.get("devices", []) if d.get("id")
        )
    referenced: set[str] = set()
    for rule in config.get("routing", {}).get("rules", []):
        tag = str(rule.get("outboundTag") or "").strip()
        if not tag:
            continue
        rule_users = rule.get("user")
        if not isinstance(rule_users, list) or not rule_users:
            referenced.add(tag)
        elif any(str(u or "").strip() in known_users for u in rule_users):
            referenced.add(tag)
    for item in results:
        item["referenced"] = item["tag"] in referenced
    return results


def list_backups() -> list[dict]:
    if not BACKUP_DIR.is_dir():
        return []
    items = []
    for path in sorted(BACKUP_DIR.glob("config-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:30]:
        if not path.is_file():
            continue
        st = path.stat()
        suffix = path.name[len("config-"):]
        has_devices = (BACKUP_DIR / f"devices-{suffix}").is_file()
        items.append({
            "name": path.name,
            "size_bytes": st.st_size,
            "modified_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
            "has_devices": has_devices,
        })
    return items


def restore_backup_snapshot(name: str) -> None:
    clean = Path(str(name or "")).name
    if not clean or clean != str(name or "") or not clean.startswith("config-") or not clean.endswith(".json"):
        raise RequestError("无效的快照文件名")
    cfg_src = (BACKUP_DIR / clean).resolve()
    if cfg_src.parent != BACKUP_DIR.resolve() or not cfg_src.is_file():
        raise RequestError("找不到指定的配置快照")
    restored_config = load_json(cfg_src)
    suffix = clean[len("config-"):]
    dev_src = BACKUP_DIR / f"devices-{suffix}"
    restored_registry = load_json(dev_src) if dev_src.is_file() else load_json(REGISTRY_PATH)
    commit_config_and_registry(restored_config, restored_registry)


def validate_config(path: Path) -> None:
    result = subprocess.run(
        [XRAY_BIN, "run", "-test", "-config", str(path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or result.stdout.strip() or "Xray 配置校验失败"
        )


def restart_xray() -> None:
    result = subprocess.run(
        ["/usr/bin/systemctl", "restart", XRAY_SERVICE],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Xray 重启失败")


def commit_config_and_registry(config: dict, registry: dict) -> None:
    original_config = load_json(CONFIG_PATH)
    original_registry = load_json(REGISTRY_PATH)
    temporary = CONFIG_PATH.with_name(
        f"{CONFIG_PATH.stem}.credential-validate{CONFIG_PATH.suffix}"
    )
    original_stat = CONFIG_PATH.stat()
    safe_mode = (stat.S_IMODE(original_stat.st_mode) & 0o640) or 0o640
    temporary.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, safe_mode)
    if hasattr(os, "chown"):
        os.chown(temporary, original_stat.st_uid, original_stat.st_gid)
    try:
        validate_config(temporary)
    finally:
        temporary.unlink(missing_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    config_backup = BACKUP_DIR / f"config-{stamp}.json"
    registry_backup = BACKUP_DIR / f"devices-{stamp}.json"
    shutil.copy2(CONFIG_PATH, config_backup)
    shutil.copy2(REGISTRY_PATH, registry_backup)
    os.chmod(config_backup, 0o600)
    os.chmod(registry_backup, 0o600)
    try:
        write_json_atomic(REGISTRY_PATH, registry)
        write_json_atomic(CONFIG_PATH, config)
        restart_xray()
    except Exception:
        write_json_atomic(REGISTRY_PATH, original_registry)
        write_json_atomic(CONFIG_PATH, original_config)
        restart_xray()
        raise


PROTECTED_OUTBOUND_TAGS = {"socks-egress", "block", "direct"}
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def parse_egress_proxy(value: object) -> dict | None:
    """Parse optional SOCKS5 egress proxy in 'IP:PORT:USER:PASS', 'IP:PORT', or socks5:// URI."""
    raw = str(value or "").strip()
    if not raw:
        return None
    if len(raw) > 512 or any(ord(ch) < 32 for ch in raw):
        raise RequestError("出口代理包含无效字符或长度超限")

    host = ""
    port_str = ""
    user = ""
    password = ""

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("socks", "socks5", "socks5h"):
            raise RequestError("出口代理协议仅支持 SOCKS5（推荐格式：IP:端口:用户名:密码）")
        host = (parsed.hostname or "").strip()
        try:
            port_val = parsed.port
        except ValueError as exc:
            raise RequestError("出口代理端口无效（需为 1–65535）") from exc
        if not port_val:
            raise RequestError("出口代理缺少端口号")
        port_str = str(port_val)
        user = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
    else:
        parts = raw.split(":", 3)
        if len(parts) == 2:
            host, port_str = parts[0].strip(), parts[1].strip()
        elif len(parts) == 4:
            host, port_str, user, password = (
                parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip(),
            )
        else:
            raise RequestError("出口代理格式无效，请使用 IP:端口:用户名:密码（或 IP:端口）")

    if not host:
        raise RequestError("出口代理缺少主机地址")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOSTNAME_RE.match(host):
            raise RequestError("出口代理主机地址无效")

    try:
        port = int(port_str)
    except ValueError as exc:
        raise RequestError("出口代理端口必须为数字") from exc
    if not 1 <= port <= 65535:
        raise RequestError("出口代理端口必须为 1–65535")

    if (user and not password) or (password and not user):
        raise RequestError("出口代理认证需同时提供用户名和密码")
    if len(user) > 128 or len(password) > 128:
        raise RequestError("出口代理用户名或密码过长")

    return {"address": host, "port": port, "user": user, "pass": password}


def _outbound_matches_socks(outbound: dict, spec: dict) -> bool:
    if str(outbound.get("protocol") or "").lower() != "socks":
        return False
    servers = (outbound.get("settings") or {}).get("servers") or []
    if len(servers) != 1 or not isinstance(servers[0], dict):
        return False
    srv = servers[0]
    if str(srv.get("address") or "") != spec["address"] or int(srv.get("port") or 0) != spec["port"]:
        return False
    users = srv.get("users") or []
    if not spec["user"] and not users:
        return True
    if len(users) == 1 and isinstance(users[0], dict):
        return (
            str(users[0].get("user") or "") == spec["user"]
            and str(users[0].get("pass") or "") == spec["pass"]
        )
    return False


def _generate_outbound_tag(config: dict, spec: dict) -> str:
    existing = {str(o.get("tag") or "") for o in config.get("outbounds", [])}
    candidates: list[str] = []
    try:
        ip = ipaddress.ip_address(spec["address"])
        if ip.version == 4:
            last_octet = spec["address"].split(".")[-1]
            candidates.append(f"socks-residential-{last_octet}")
            candidates.append(f"socks-residential-{last_octet}-{spec['port']}")
    except ValueError:
        pass
    for tag in candidates:
        if tag not in existing:
            return tag
    while True:
        tag = f"socks-egress-{uuid.uuid4().hex[:6]}"
        if tag not in existing:
            return tag


def _remove_user_routing_rules(config: dict, credential_id: str) -> set[str]:
    """Remove per-user routing rules for credential_id; return tags that were unreferenced."""
    routing = config.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    removed_tags: set[str] = set()
    kept_rules: list[dict] = []
    for rule in rules:
        rule_users = rule.get("user")
        if isinstance(rule_users, list) and credential_id in rule_users:
            remaining = [u for u in rule_users if u != credential_id]
            if remaining:
                updated = dict(rule)
                updated["user"] = remaining
                kept_rules.append(updated)
            else:
                tag = str(rule.get("outboundTag") or "").strip()
                if tag:
                    removed_tags.add(tag)
        else:
            kept_rules.append(rule)
    rules[:] = kept_rules
    return removed_tags


def _prune_unused_outbounds(config: dict, candidate_tags: set[str]) -> None:
    if not candidate_tags:
        return
    referenced = {
        str(rule.get("outboundTag") or "").strip()
        for rule in config.get("routing", {}).get("rules", [])
        if rule.get("outboundTag")
    }
    outbounds = config.setdefault("outbounds", [])
    outbounds[:] = [
        ob for ob in outbounds
        if not (
            str(ob.get("tag") or "") in candidate_tags
            and str(ob.get("tag") or "") not in referenced
            and str(ob.get("tag") or "") not in PROTECTED_OUTBOUND_TAGS
            and str(ob.get("protocol") or "").lower() == "socks"
        )
    ]


def apply_credential_egress(config: dict, credential_id: str, raw_egress: object) -> None:
    """Attach a dedicated SOCKS5 egress to credential_id, or revert to default when blank."""
    spec = parse_egress_proxy(raw_egress)
    removed_tags = _remove_user_routing_rules(config, credential_id)

    if spec is not None:
        outbounds = config.setdefault("outbounds", [])
        matched = next((ob for ob in outbounds if _outbound_matches_socks(ob, spec)), None)
        if matched is not None:
            outbound_tag = str(matched["tag"])
        else:
            outbound_tag = _generate_outbound_tag(config, spec)
            server_entry: dict = {
                "address": spec["address"],
                "port": spec["port"],
            }
            if spec["user"]:
                server_entry["users"] = [{"user": spec["user"], "pass": spec["pass"]}]
            outbounds.append({
                "tag": outbound_tag,
                "protocol": "socks",
                "settings": {"servers": [server_entry]},
            })
        rules = config.setdefault("routing", {}).setdefault("rules", [])
        insert_at = 0
        while insert_at < len(rules):
            inbound_tags = rules[insert_at].get("inboundTag") or []
            if isinstance(inbound_tags, list) and "api-in" in inbound_tags:
                insert_at += 1
            else:
                break
        rules.insert(insert_at, {
            "type": "field",
            "user": [credential_id],
            "outboundTag": outbound_tag,
        })

    _prune_unused_outbounds(config, removed_tags)


def add_credential(
    config: dict,
    registry: dict,
    name: str,
    owner_user_id: str = "",
    egress_proxy: object = "",
    note: object = "",
    expires_at: object = "",
    quota_bytes: object = 0,
) -> str:
    # Validate optional fields before mutating config/registry
    parse_egress_proxy(egress_proxy)
    cleaned_note = clean_note(note)
    cleaned_expires = clean_expires_at(expires_at)
    cleaned_quota = clean_quota_bytes(quota_bytes)
    inbound = find_vless_inbound(config)
    users = users_for(inbound)
    if not users:
        raise RequestError("VLESS 入站没有可继承的基础用户")
    existing_ids = {
        str(item.get("email") or "").strip() for item in users
    }
    while True:
        credential_id = f"device-{uuid.uuid4().hex[:12]}@internal"
        if credential_id not in existing_ids:
            break
    new_user = {"id": str(uuid.uuid4()), "email": credential_id}
    flow = str(users[0].get("flow") or "")
    if flow:
        new_user["flow"] = flow
    users.append(new_user)
    registry_devices(registry).append({
        "id": credential_id,
        "name": name,
        "owner_user_id": clean_owner_id(owner_user_id),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "enabled": True,
        "note": cleaned_note,
        "expires_at": cleaned_expires,
        "quota_bytes": cleaned_quota,
        "auto_disabled_reason": "",
    })
    if str(egress_proxy or "").strip():
        apply_credential_egress(config, credential_id, egress_proxy)
    return credential_id


def toggle_credential(
    config: dict, registry: dict, credential_id: str, enabled: bool, reason: str = "",
) -> bool:
    """Pause or resume a credential while preserving its UUID and egress routing. Returns True if config changed."""
    if credential_id == LEGACY_ID and not enabled:
        raise RequestError("受保护的默认凭据不能停用")
    device = next((d for d in registry_devices(registry) if d.get("id") == credential_id), None)
    if device is None:
        raise RequestError("找不到该凭据")
    inbound = find_vless_inbound(config)
    users = users_for(inbound)
    existing_user = next((u for u in users if u.get("email") == credential_id), None)

    if not enabled:
        device["enabled"] = False
        device["auto_disabled_reason"] = str(reason or "")[:40]
        if existing_user is not None:
            device["saved_uuid"] = str(existing_user.get("id") or "")
            if existing_user.get("flow"):
                device["saved_flow"] = str(existing_user.get("flow") or "")
            users[:] = [u for u in users if u.get("email") != credential_id]
            return True
        return False

    # Enable / resume
    device["enabled"] = True
    device["auto_disabled_reason"] = ""
    if existing_user is None:
        restored_uuid = str(device.pop("saved_uuid", "") or str(uuid.uuid4()))
        restored_flow = str(device.pop("saved_flow", "") or (users[0].get("flow") if users else "xtls-rprx-vision"))
        new_user = {"id": restored_uuid, "email": credential_id}
        if restored_flow:
            new_user["flow"] = restored_flow
        users.append(new_user)
        return True
    device.pop("saved_uuid", None)
    device.pop("saved_flow", None)
    return False


def rotate_credential_uuid(config: dict, registry: dict, credential_id: str) -> bool:
    """Generate a brand new UUID for a credential without changing its name or egress."""
    if credential_id == LEGACY_ID:
        raise RequestError("受保护的默认凭据不支持一键轮换 UUID")
    device = next((d for d in registry_devices(registry) if d.get("id") == credential_id), None)
    if device is None:
        raise RequestError("找不到该凭据")
    new_uuid = str(uuid.uuid4())
    inbound = find_vless_inbound(config)
    users = users_for(inbound)
    existing_user = next((u for u in users if u.get("email") == credential_id), None)
    if existing_user is not None:
        existing_user["id"] = new_uuid
        return True
    device["saved_uuid"] = new_uuid
    return False


def update_credential_meta(
    registry: dict,
    credential_id: str,
    *,
    note: object | None = None,
    expires_at: object | None = None,
    quota_bytes: object | None = None,
) -> None:
    device = next((d for d in registry_devices(registry) if d.get("id") == credential_id), None)
    if device is None:
        raise RequestError("找不到该凭据")
    if note is not None:
        device["note"] = clean_note(note)
    if expires_at is not None:
        device["expires_at"] = clean_expires_at(expires_at)
    if quota_bytes is not None:
        device["quota_bytes"] = clean_quota_bytes(quota_bytes)


def rename_credential(registry: dict, credential_id: str, name: str) -> None:
    for item in registry_devices(registry):
        if item.get("id") == credential_id:
            item["name"] = name
            return
    raise RequestError("找不到该凭据")


def assign_credential(registry: dict, credential_id: str, owner_user_id: str) -> None:
    for item in registry_devices(registry):
        if item.get("id") == credential_id:
            item["owner_user_id"] = clean_owner_id(owner_user_id)
            return
    raise RequestError("找不到该凭据")


def set_credential_egress(config: dict, registry: dict, credential_id: str, egress_proxy: object) -> None:
    if not any(item.get("id") == credential_id for item in registry_devices(registry)):
        raise RequestError("找不到该凭据")
    apply_credential_egress(config, credential_id, egress_proxy)


def delete_credential(config: dict, registry: dict, credential_id: str) -> None:
    if credential_id == LEGACY_ID:
        raise RequestError("共享旧凭据受保护，迁移完成后需由管理员手动撤销")
    inbound = find_vless_inbound(config)
    users = users_for(inbound)
    devices = registry_devices(registry)
    in_registry = any(item.get("id") == credential_id for item in devices)
    remaining_users = [user for user in users if user.get("email") != credential_id]
    if len(remaining_users) == len(users) and not in_registry:
        raise RequestError("找不到该凭据")
    users[:] = remaining_users
    devices[:] = [item for item in devices if item.get("id") != credential_id]
    removed_tags = _remove_user_routing_rules(config, credential_id)
    _prune_unused_outbounds(config, removed_tags)


def handle_request(request: dict) -> dict:
    action = str(request.get("action") or "list")
    if action == "probe_egress":
        config = load_json(CONFIG_PATH)
        try:
            registry = load_json(REGISTRY_PATH)
        except (OSError, ValueError):
            registry = None
        target_tag = str(request.get("tag") or "").strip()
        return {"ok": True, "action": action, "probes": probe_egress_outbounds(config, target_tag, registry)}
    if action == "list_backups":
        return {"ok": True, "action": action, "backups": list_backups()}

    with LOCK_PATH.open("a+") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        config = load_json(CONFIG_PATH)
        registry = load_json(REGISTRY_PATH)

        if action == "list":
            return {"ok": True, "credentials": list_credentials(config, registry)}

        credential_id = str(request.get("id") or "").strip()
        if action == "add":
            changed_id = add_credential(
                config, registry, clean_name(request.get("name")),
                clean_owner_id(request.get("owner_user_id")),
                egress_proxy=request.get("egress_proxy") or "",
                note=request.get("note") or "",
                expires_at=request.get("expires_at") or "",
                quota_bytes=request.get("quota_bytes", 0),
            )
            commit_config_and_registry(config, registry)
        elif action == "toggle":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            enabled = bool(request.get("enabled"))
            reason = str(request.get("reason") or "")
            config_changed = toggle_credential(config, registry, credential_id, enabled, reason=reason)
            if config_changed:
                commit_config_and_registry(config, registry)
            else:
                write_json_atomic(REGISTRY_PATH, registry)
            changed_id = credential_id
        elif action == "rotate_uuid":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            config_changed = rotate_credential_uuid(config, registry, credential_id)
            if config_changed:
                commit_config_and_registry(config, registry)
            else:
                write_json_atomic(REGISTRY_PATH, registry)
            changed_id = credential_id
        elif action == "update_meta":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            update_credential_meta(
                registry, credential_id,
                note=request.get("note"),
                expires_at=request.get("expires_at"),
                quota_bytes=request.get("quota_bytes"),
            )
            write_json_atomic(REGISTRY_PATH, registry)
            changed_id = credential_id
        elif action == "set_egress":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            set_credential_egress(config, registry, credential_id, request.get("egress_proxy") or "")
            commit_config_and_registry(config, registry)
            changed_id = credential_id
        elif action == "rename":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            rename_credential(registry, credential_id, clean_name(request.get("name")))
            write_json_atomic(REGISTRY_PATH, registry)
            changed_id = credential_id
        elif action == "assign":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            assign_credential(registry, credential_id, request.get("owner_user_id"))
            write_json_atomic(REGISTRY_PATH, registry)
            changed_id = credential_id
        elif action == "delete":
            if not credential_id:
                raise RequestError("缺少凭据 ID")
            delete_credential(config, registry, credential_id)
            commit_config_and_registry(config, registry)
            changed_id = credential_id
        elif action == "restore_backup":
            restore_backup_snapshot(str(request.get("name") or ""))
            changed_id = str(request.get("name") or "")
        else:
            raise RequestError("不支持的操作")

        refreshed_config = load_json(CONFIG_PATH)
        refreshed_registry = load_json(REGISTRY_PATH)
        return {
            "ok": True,
            "action": action,
            "changed_id": changed_id,
            "credentials": list_credentials(refreshed_config, refreshed_registry),
        }


def main() -> None:
    try:
        raw = sys.stdin.buffer.readline(8193)
        if len(raw) > 8192:
            raise RequestError("请求过大")
        request = json.loads(raw.decode("utf-8"))
        if not isinstance(request, dict):
            raise RequestError("请求格式无效")
        response = handle_request(request)
    except RequestError as exc:
        response = {"ok": False, "error": str(exc), "kind": "request"}
    except Exception as exc:
        response = {"ok": False, "error": str(exc), "kind": "server"}
    sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
