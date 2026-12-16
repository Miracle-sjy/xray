#!/usr/bin/env python3
"""Safely add labelled VLESS device identities without exposing server secrets."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from urllib.parse import quote, urlencode
import uuid


LEGACY_ID = "legacy-shared@internal"


def find_vless_inbound(config: dict) -> dict:
    for inbound in config.get("inbounds", []):
        if inbound.get("protocol") == "vless":
            return inbound
    raise ValueError("no VLESS inbound found")


def users_for(inbound: dict) -> list[dict]:
    settings = inbound.setdefault("settings", {})
    if "clients" in settings:
        return settings["clients"]
    return settings.setdefault("users", [])


def ensure_device_users(config: dict, registry: list[dict]) -> tuple[list[dict], int]:
    inbound = find_vless_inbound(config)
    users = users_for(inbound)
    if not users:
        raise ValueError("VLESS inbound has no existing user to preserve")

    if not str(users[0].get("email") or "").strip():
        users[0]["email"] = LEGACY_ID

    by_email = {
        str(user.get("email") or "").strip(): user
        for user in users if str(user.get("email") or "").strip()
    }
    default_flow = str(users[0].get("flow") or "")
    created = 0
    profiles = []
    for device in registry:
        device_id = str(device.get("id") or "").strip()
        if not device_id or device_id == LEGACY_ID:
            continue
        user = by_email.get(device_id)
        if user is None:
            user = {"id": str(uuid.uuid4()), "email": device_id}
            if default_flow:
                user["flow"] = default_flow
            users.append(user)
            by_email[device_id] = user
            created += 1
        profiles.append({
            "id": device_id,
            "name": str(device.get("name") or device_id),
            "uuid": str(user["id"]),
        })
    return profiles, created


def derive_public_key(xray: str, private_key: str) -> str:
    result = subprocess.run(
        [xray, "x25519", "-i", private_key],
        capture_output=True, text=True, timeout=10, check=True,
    )
    for line in result.stdout.splitlines():
        label = line.split(":", 1)[0].strip().lower()
        if "publickey" in label:
            return line.split(":", 1)[1].strip()
    raise RuntimeError("xray did not return a Reality public key")


def build_share_uri(inbound: dict, host: str, profile: dict, public_key: str) -> str:
    stream = inbound.get("streamSettings", {})
    reality = stream.get("realitySettings", {})
    server_names = reality.get("serverNames") or []
    short_ids = reality.get("shortIds") or []
    if not server_names:
        raise ValueError("Reality serverNames is empty")
    short_id = next((value for value in short_ids if value), "")
    params = {
        "encryption": "none",
        "security": "reality",
        "sni": server_names[0],
        "fp": "chrome",
        "pbk": public_key,
        "type": stream.get("network") or "tcp",
        "headerType": "none",
        "spx": "/",
    }
    flow = next(
        (user.get("flow") for user in users_for(inbound) if user.get("email") == profile["id"]),
        "",
    )
    if flow:
        params["flow"] = flow
    if short_id:
        params["sid"] = short_id
    return (
        f"vless://{quote(profile['uuid'], safe='')}@{host}:{inbound['port']}?"
        f"{urlencode(params)}#{quote(profile['name'], safe='')}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--xray", default="/usr/local/bin/xray")
    args = parser.parse_args()

    config_path = Path(args.config)
    registry_path = Path(args.registry)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    registry = json.loads(registry_path.read_text(encoding="utf-8")).get("devices", [])
    profiles, created = ensure_device_users(config, registry)
    inbound = find_vless_inbound(config)
    private_key = inbound.get("streamSettings", {}).get("realitySettings", {}).get("privateKey")
    if not private_key:
        raise ValueError("Reality privateKey is missing")
    public_key = derive_public_key(args.xray, private_key)
    for profile in profiles:
        profile["uri"] = build_share_uri(inbound, args.host, profile, public_key)

    original_stat = config_path.stat()
    original_mode = stat.S_IMODE(original_stat.st_mode)
    temporary = config_path.with_name(f"{config_path.stem}.device-new{config_path.suffix}")
    temporary.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, original_mode)
    if hasattr(os, "chown"):
        os.chown(temporary, original_stat.st_uid, original_stat.st_gid)
    validation = subprocess.run(
        [args.xray, "run", "-test", "-config", str(temporary)],
        capture_output=True, text=True, timeout=15, check=False,
    )
    if validation.returncode != 0:
        raise RuntimeError(validation.stderr.strip() or validation.stdout.strip() or "xray config test failed")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = config_path.with_name(f"{config_path.name}.pre-devices-{stamp}")
    shutil.copy2(config_path, backup)
    os.replace(temporary, config_path)

    output = Path(args.output)
    output.write_text(
        json.dumps({"version": 1, "profiles": profiles}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(output, 0o600)
    print(json.dumps({
        "created": created, "profiles": len(profiles),
        "backup": str(backup), "output": str(output),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
