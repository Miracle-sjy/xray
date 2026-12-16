#!/usr/bin/env python3
"""Keep emergency free space by pruning logs before unrelated server data."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import subprocess

from archive import AccessArchive

try:
    import pwd
except ImportError:  # Windows test environment only; production is Linux.
    pwd = None


GIB = 1024 ** 3


def archive_file_bytes(path: Path) -> int:
    return sum(
        candidate.stat().st_size
        for candidate in path.parent.glob(path.name + "*")
        if candidate.is_file()
    )


def restore_owner(path: Path, user: str = "") -> None:
    uid = gid = -1
    if user and pwd is not None:
        account = pwd.getpwnam(user)
        uid, gid = account.pw_uid, account.pw_gid
    elif hasattr(os, "chown") and path.parent.exists():
        parent_stat = path.parent.stat()
        uid, gid = parent_stat.st_uid, parent_stat.st_gid
    for candidate in path.parent.glob(path.name + "*"):
        if candidate.is_file():
            candidate.chmod(0o600)
            if hasattr(os, "chown") and uid >= 0 and gid >= 0:
                os.chown(candidate, uid, gid)


def enforce_storage_floor(
    archive_path: str,
    min_free_bytes: int,
    target_free_bytes: int,
    *,
    journalctl: str = "/usr/bin/journalctl",
) -> dict:
    path = Path(archive_path)
    before = shutil.disk_usage(path.parent).free
    result = {
        "triggered": before < min_free_bytes,
        "free_before": before,
        "free_after": before,
        "journal_vacuumed": False,
        "events_deleted": 0,
    }
    if before >= min_free_bytes:
        return result

    subprocess.run(
        [journalctl, "--vacuum-size=128M"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    result["journal_vacuumed"] = True
    free = shutil.disk_usage(path.parent).free
    if free < target_free_bytes and path.exists():
        archive = AccessArchive(str(path))
        while free < target_free_bytes:
            stats = archive.stats()
            total = int(stats["total"])
            if total <= 0:
                break
            average_bytes = max(256, archive_file_bytes(path) // total)
            estimated = math.ceil((target_free_bytes - free) / average_bytes * 1.25)
            batch = max(1_000, min(estimated, 250_000, total))
            deleted = archive.prune_oldest(batch)
            if deleted <= 0:
                break
            result["events_deleted"] += deleted
            free = shutil.disk_usage(path.parent).free
        restore_owner(path)
    result["free_after"] = shutil.disk_usage(path.parent).free
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", default="/var/lib/xray-logview-isolated/access.db")
    parser.add_argument("--user", default="")
    parser.add_argument("--min-free-gib", type=float, default=3.0)
    parser.add_argument("--target-free-gib", type=float, default=4.0)
    args = parser.parse_args()
    if args.min_free_gib <= 0 or args.target_free_gib < args.min_free_gib:
        raise SystemExit("target free space must be at least the minimum")
    result = enforce_storage_floor(
        args.archive,
        int(args.min_free_gib * GIB),
        int(args.target_free_gib * GIB),
    )
    if args.user:
        restore_owner(Path(args.archive), user=args.user)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
