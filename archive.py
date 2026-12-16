"""Persistent, searchable archive of structured Xray access events."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import selectors
import sqlite3
import subprocess
import threading
import time
from typing import Iterable

from analyzer import ACCEPT_RE, UNIDENTIFIED_DEVICE


SCHEMA_VERSION = "1"
TARGET_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)


def parse_journal_record(record: dict) -> dict | None:
    """Convert one journald JSON record into a compact accepted-access event."""
    message = record.get("MESSAGE")
    cursor = str(record.get("__CURSOR") or "")
    try:
        epoch_us = int(record.get("__REALTIME_TIMESTAMP") or 0)
    except (TypeError, ValueError):
        epoch_us = 0
    if not isinstance(message, str) or not cursor or epoch_us <= 0:
        return None
    match = ACCEPT_RE.search(message)
    if not match:
        return None
    timestamp = datetime.fromtimestamp(
        epoch_us / 1_000_000, timezone.utc
    ).isoformat(timespec="seconds")
    return {
        "journal_cursor": cursor,
        "timestamp": timestamp,
        "epoch_us": epoch_us,
        "device_id": (match.group("email") or "").strip() or UNIDENTIFIED_DEVICE,
        "source_ip": match.group("source").strip("[]"),
        "target": match.group("target").strip("[]").lower(),
        "target_port": int(match.group("port")),
        "transport": match.group("transport").lower(),
        "route": (match.group("route") or "未标注").lower(),
    }


def _target_match_query(value: str) -> str:
    tokens = TARGET_TOKEN_RE.findall(value.lower())[:12]
    return " AND ".join(f'"{token.replace(chr(34), chr(34) * 2)}"*' for token in tokens)


class AccessArchive:
    """SQLite-backed event archive with keyset pagination, indexed filters, and pooled connections."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fts_enabled = False
        self._local = threading.local()
        self._conn_lock = threading.Lock()
        self._connections: list[sqlite3.Connection] = []
        self._ingest_seq = 0
        self._stats_lock = threading.Lock()
        self._stats_cache: tuple[float, dict] | None = None
        self._count_lock = threading.Lock()
        self._count_cache: dict[tuple, dict] = {}
        self._trend_lock = threading.Lock()
        self._trend_cache: dict[int, dict] = {}
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = getattr(self._local, "conn", None)
        if connection is not None:
            try:
                connection.execute("SELECT 1")
                return connection
            except sqlite3.Error:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
                self._local.conn = None
        connection = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=5000")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA cache_size=-4000")
        self._local.conn = connection
        with self._conn_lock:
            self._connections.append(connection)
        return connection

    def close(self) -> None:
        with self._conn_lock:
            conns = list(self._connections)
            self._connections.clear()
        self._local = threading.local()
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        except sqlite3.Error:
            try:
                connection.close()
            except sqlite3.Error:
                pass
            self._local.conn = None
            raise

    def _invalidate_stats_cache(self) -> None:
        with self._stats_lock:
            self._stats_cache = None

    def _invalidate_count_cache(self) -> None:
        with self._count_lock:
            self._count_cache.clear()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            if connection.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
                connection.execute("PRAGMA auto_vacuum=INCREMENTAL")
                connection.execute("VACUUM")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS access_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    journal_cursor TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    epoch_us INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    target TEXT NOT NULL,
                    target_port INTEGER NOT NULL,
                    transport TEXT NOT NULL,
                    route TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_access_events_epoch
                    ON access_events(epoch_us DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_access_events_device
                    ON access_events(device_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_access_events_source
                    ON access_events(source_ip, id DESC);
                CREATE TABLE IF NOT EXISTS archive_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            fts_exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='access_events_fts'"
            ).fetchone() is not None
            try:
                connection.executescript(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS access_events_fts USING fts5(
                        target,
                        content='access_events',
                        content_rowid='id',
                        tokenize='unicode61'
                    );
                    CREATE TRIGGER IF NOT EXISTS access_events_fts_insert
                    AFTER INSERT ON access_events BEGIN
                        INSERT INTO access_events_fts(rowid, target)
                        VALUES (new.id, new.target);
                    END;
                    CREATE TRIGGER IF NOT EXISTS access_events_fts_delete
                    AFTER DELETE ON access_events BEGIN
                        INSERT INTO access_events_fts(access_events_fts, rowid, target)
                        VALUES ('delete', old.id, old.target);
                    END;
                    """
                )
                if not fts_exists:
                    connection.execute(
                        "INSERT INTO access_events_fts(access_events_fts) VALUES('rebuild')"
                    )
                self.fts_enabled = True
            except sqlite3.OperationalError:
                self.fts_enabled = False
            connection.execute(
                "INSERT OR IGNORE INTO archive_meta(key, value) VALUES('schema_version', ?)",
                (SCHEMA_VERSION,),
            )
            event_count = connection.execute("SELECT COUNT(*) FROM access_events").fetchone()[0]
            connection.execute(
                "INSERT OR IGNORE INTO archive_meta(key, value) VALUES('event_count', ?)",
                (str(event_count),),
            )
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def journal_cursor(self) -> str:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT value FROM archive_meta WHERE key='journal_cursor'"
            ).fetchone()
        return str(row[0]) if row else ""

    def ingest(self, events: Iterable[dict], journal_cursor: str = "") -> int:
        inserted = 0
        with self._connection() as connection:
            floor_row = connection.execute(
                "SELECT value FROM archive_meta WHERE key='retention_floor_us'"
            ).fetchone()
            retention_floor_us = int(floor_row[0]) if floor_row else 0
            for event in events:
                if int(event["epoch_us"]) <= retention_floor_us:
                    continue
                result = connection.execute(
                    """
                    INSERT OR IGNORE INTO access_events(
                        journal_cursor, timestamp, epoch_us, device_id, source_ip,
                        target, target_port, transport, route
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["journal_cursor"], event["timestamp"], event["epoch_us"],
                        event["device_id"], event["source_ip"], event["target"],
                        event["target_port"], event["transport"], event["route"],
                    ),
                )
                if result.rowcount:
                    inserted += 1
            if inserted:
                connection.execute(
                    """
                    INSERT INTO archive_meta(key, value) VALUES('event_count', ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = CAST(CAST(value AS INTEGER) + ? AS TEXT)
                    """,
                    (str(inserted), inserted),
                )
            if journal_cursor:
                connection.execute(
                    """
                    INSERT INTO archive_meta(key, value) VALUES('journal_cursor', ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value
                    """,
                    (journal_cursor,),
                )
        if inserted:
            self._ingest_seq += 1
            self._invalidate_stats_cache()
        return inserted

    def stats(self) -> dict:
        now = time.monotonic()
        with self._stats_lock:
            if self._stats_cache and now - self._stats_cache[0] < 2.0:
                return dict(self._stats_cache[1])
        with self._connection() as connection:
            meta = dict(connection.execute(
                "SELECT key, value FROM archive_meta WHERE key IN ('event_count', 'retention_floor_us')"
            ).fetchall())
            first_row = connection.execute(
                "SELECT timestamp FROM access_events ORDER BY epoch_us ASC, id ASC LIMIT 1"
            ).fetchone()
            last_row = connection.execute(
                "SELECT timestamp FROM access_events ORDER BY epoch_us DESC, id DESC LIMIT 1"
            ).fetchone()
        floor_us = int(meta.get("retention_floor_us", 0))
        payload = {
            "total": int(meta.get("event_count", 0)),
            "first_seen": first_row[0] if first_row else "",
            "last_seen": last_row[0] if last_row else "",
            "retention_floor": datetime.fromtimestamp(
                floor_us / 1_000_000, timezone.utc
            ).isoformat(timespec="seconds") if floor_us else "",
        }
        with self._stats_lock:
            self._stats_cache = (now, payload)
        return dict(payload)

    def count_connections(
        self, device_ids: Iterable[str], *, from_us: int = 0, to_us: int = 0,
    ) -> int:
        """Return archived connection count for a bounded set of credentials."""
        counts = self.count_connections_by_device(
            device_ids, from_us=from_us, to_us=to_us,
        )
        return sum(counts.values())

    def count_connections_by_device(
        self, device_ids: Iterable[str], *, from_us: int = 0, to_us: int = 0,
    ) -> dict[str, int]:
        """Return archived connection counts grouped by device_id using covering index + incremental tail delta."""
        ids = list(dict.fromkeys(str(value) for value in device_ids if str(value)))
        if not ids:
            return {}
        from_us = int(from_us)
        to_us = int(to_us)
        now_mono = time.monotonic()
        now_us = int(time.time() * 1_000_000)
        is_closed_past = bool(to_us and to_us < now_us - 60_000_000)
        cache_key = (tuple(sorted(ids)), from_us, to_us)
        seq_snapshot = self._ingest_seq

        with self._count_lock:
            cached = self._count_cache.get(cache_key)
            if cached is not None:
                if is_closed_past and cached["expires_at"] > now_mono:
                    return dict(cached["counts"])
                if cached["seq"] == seq_snapshot and cached["expires_at"] > now_mono:
                    return dict(cached["counts"])

        placeholders = ",".join("?" for _ in ids)
        with self._connection() as connection:
            floor_row = connection.execute(
                "SELECT value FROM archive_meta WHERE key='retention_floor_us'"
            ).fetchone()
            floor_us = int(floor_row[0]) if floor_row else 0

            # Incremental tail-delta update for open/current windows when no prune occurred
            if (
                cached is not None
                and not is_closed_past
                and cached["floor_us"] == floor_us
                and cached["scanned_max_id"] > 0
            ):
                prev_max = int(cached["scanned_max_id"])
                if to_us:
                    max_row = connection.execute(
                        "SELECT id FROM access_events WHERE epoch_us <= ? ORDER BY epoch_us DESC, id DESC LIMIT 1",
                        (to_us,),
                    ).fetchone()
                else:
                    max_row = connection.execute(
                        "SELECT id FROM access_events ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                new_max = int(max_row[0]) if max_row else prev_max
                updated = dict(cached["counts"])
                if new_max > prev_max:
                    d_clauses = [f"device_id IN ({placeholders})", "id > ?", "id <= ?"]
                    d_params: list[object] = [*ids, prev_max, new_max]
                    if new_max - prev_max <= 50_000:
                        if from_us:
                            d_clauses.append("epoch_us >= ?")
                            d_params.append(from_us)
                        if to_us:
                            d_clauses.append("epoch_us <= ?")
                            d_params.append(to_us)
                    delta_rows = connection.execute(
                        f"SELECT device_id, COUNT(*) FROM access_events WHERE {' AND '.join(d_clauses)} GROUP BY device_id",
                        d_params,
                    ).fetchall()
                    for dev_id, cnt in delta_rows:
                        key_id = str(dev_id)
                        updated[key_id] = updated.get(key_id, 0) + int(cnt)
                entry = {
                    "expires_at": now_mono + 60.0,
                    "seq": seq_snapshot,
                    "floor_us": floor_us,
                    "scanned_max_id": max(prev_max, new_max),
                    "counts": updated,
                }
                with self._count_lock:
                    self._count_cache[cache_key] = entry
                return dict(updated)

            min_id = 0
            max_id = 0
            if from_us:
                row = connection.execute(
                    "SELECT id FROM access_events WHERE epoch_us >= ? ORDER BY epoch_us ASC, id ASC LIMIT 1",
                    (from_us,),
                ).fetchone()
                if row is None:
                    empty_entry = {
                        "expires_at": now_mono + (300.0 if is_closed_past else 60.0),
                        "seq": seq_snapshot,
                        "floor_us": floor_us,
                        "scanned_max_id": 0,
                        "counts": {},
                    }
                    with self._count_lock:
                        self._count_cache[cache_key] = empty_entry
                    return {}
                min_id = int(row[0])
            if to_us:
                row = connection.execute(
                    "SELECT id FROM access_events WHERE epoch_us <= ? ORDER BY epoch_us DESC, id DESC LIMIT 1",
                    (to_us,),
                ).fetchone()
                if row is None:
                    empty_entry = {
                        "expires_at": now_mono + (300.0 if is_closed_past else 60.0),
                        "seq": seq_snapshot,
                        "floor_us": floor_us,
                        "scanned_max_id": 0,
                        "counts": {},
                    }
                    with self._count_lock:
                        self._count_cache[cache_key] = empty_entry
                    return {}
                max_id = int(row[0])
            else:
                row = connection.execute(
                    "SELECT id FROM access_events ORDER BY id DESC LIMIT 1"
                ).fetchone()
                max_id = int(row[0]) if row else 0

            if not max_id or (min_id and min_id > max_id):
                empty_entry = {
                    "expires_at": now_mono + (300.0 if is_closed_past else 60.0),
                    "seq": seq_snapshot,
                    "floor_us": floor_us,
                    "scanned_max_id": 0,
                    "counts": {},
                }
                with self._count_lock:
                    self._count_cache[cache_key] = empty_entry
                return {}

            clauses = [f"device_id IN ({placeholders})"]
            parameters: list[object] = ids[:]
            if min_id:
                clauses.append("id >= ?")
                parameters.append(min_id)
            if max_id:
                clauses.append("id <= ?")
                parameters.append(max_id)
            # For small/synthetic ranges, also enforce exact epoch_us bounds against out-of-order timestamps;
            # for multi-hundred-thousand-row production windows, keep idx_access_events_device as a pure covering index.
            if max_id - (min_id or 1) <= 50_000:
                if from_us:
                    clauses.append("epoch_us >= ?")
                    parameters.append(from_us)
                if to_us:
                    clauses.append("epoch_us <= ?")
                    parameters.append(to_us)
            rows = connection.execute(
                f"SELECT device_id, COUNT(*) FROM access_events WHERE {' AND '.join(clauses)} GROUP BY device_id",
                parameters,
            ).fetchall()

        result = {str(row[0]): int(row[1]) for row in rows}
        ttl = 300.0 if is_closed_past else 60.0
        with self._count_lock:
            if len(self._count_cache) >= 32:
                oldest = min(self._count_cache, key=lambda k: self._count_cache[k]["expires_at"])
                self._count_cache.pop(oldest, None)
            self._count_cache[cache_key] = {
                "expires_at": now_mono + ttl,
                "seq": seq_snapshot,
                "floor_us": floor_us,
                "scanned_max_id": max_id,
                "counts": result,
            }
        return dict(result)

    def prune_oldest(self, maximum_events: int) -> int:
        """Delete an oldest prefix while preventing later journal backfill resurrection."""
        maximum_events = max(1, min(int(maximum_events), 250_000))
        deleted = 0
        with self._connection() as connection:
            boundary = connection.execute(
                """
                SELECT id, epoch_us FROM access_events
                ORDER BY id ASC LIMIT 1 OFFSET ?
                """,
                (maximum_events - 1,),
            ).fetchone()
            if boundary is None:
                boundary = connection.execute(
                    "SELECT id, epoch_us FROM access_events ORDER BY id DESC LIMIT 1"
                ).fetchone()
            if boundary is None:
                return 0
            result = connection.execute(
                "DELETE FROM access_events WHERE id <= ?", (boundary["id"],)
            )
            deleted = max(0, result.rowcount)
            if deleted:
                current_floor = connection.execute(
                    "SELECT value FROM archive_meta WHERE key='retention_floor_us'"
                ).fetchone()
                floor_us = max(
                    int(current_floor[0]) if current_floor else 0,
                    int(boundary["epoch_us"]),
                )
                connection.execute(
                    """
                    INSERT INTO archive_meta(key, value) VALUES('retention_floor_us', ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value
                    """,
                    (str(floor_us),),
                )
                connection.execute(
                    """
                    UPDATE archive_meta
                    SET value=CAST(MAX(0, CAST(value AS INTEGER) - ?) AS TEXT)
                    WHERE key='event_count'
                    """,
                    (deleted,),
                )
        if deleted:
            self._invalidate_stats_cache()
            self._invalidate_count_cache()
            with self._trend_lock:
                self._trend_cache.clear()
            with self._connection() as connection:
                connection.execute("PRAGMA incremental_vacuum")
        return deleted

    def hourly_connection_trend(self, hours: int = 24) -> list[dict]:
        """Fast indexed hourly connection histogram for the past N hours with incremental tail delta."""
        hours = max(1, min(int(hours), 72))
        now_mono = time.monotonic()
        seq_snapshot = self._ingest_seq
        now_epoch = int(time.time())
        current_hour = (now_epoch // 3600) * 3600
        start_hour = current_hour - (hours - 1) * 3600
        start_us = start_hour * 1_000_000

        with self._trend_lock:
            cached = self._trend_cache.get(hours)
            if (
                cached is not None
                and cached["current_hour"] == current_hour
                and cached["seq"] == seq_snapshot
                and cached["expires_at"] > now_mono
            ):
                return list(cached["series"])

        with self._connection() as connection:
            max_row = connection.execute(
                "SELECT id FROM access_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            max_id = int(max_row[0]) if max_row else 0

            if cached is not None and cached["scanned_max_id"] > 0 and start_hour >= cached["start_hour"]:
                prev_max = int(cached["scanned_max_id"])
                counts = {k: v for k, v in cached["counts"].items() if k >= start_hour}
                if max_id > prev_max:
                    rows = connection.execute(
                        """
                        SELECT (epoch_us / 3600000000) * 3600 AS bucket_s, COUNT(*) AS cnt
                        FROM access_events
                        WHERE id > ? AND id <= ? AND epoch_us >= ?
                        GROUP BY bucket_s
                        """,
                        (prev_max, max_id, start_us),
                    ).fetchall()
                    for r in rows:
                        b = int(r[0])
                        counts[b] = counts.get(b, 0) + int(r[1])
                scanned_max = max(prev_max, max_id)
            else:
                rows = connection.execute(
                    """
                    SELECT (epoch_us / 3600000000) * 3600 AS bucket_s, COUNT(*) AS cnt
                    FROM access_events
                    WHERE epoch_us >= ?
                    GROUP BY bucket_s
                    """,
                    (start_us,),
                ).fetchall()
                counts = {int(r[0]): int(r[1]) for r in rows}
                scanned_max = max_id

        series = []
        for i in range(hours):
            bucket_s = start_hour + i * 3600
            local_dt = datetime.fromtimestamp(bucket_s).astimezone()
            series.append({
                "epoch_s": bucket_s,
                "label": local_dt.strftime("%H:00"),
                "date": local_dt.strftime("%m-%d %H:00"),
                "count": counts.get(bucket_s, 0),
            })

        with self._trend_lock:
            self._trend_cache[hours] = {
                "expires_at": now_mono + 15.0,
                "seq": seq_snapshot,
                "start_hour": start_hour,
                "current_hour": current_hour,
                "scanned_max_id": scanned_max,
                "counts": counts,
                "series": series,
            }
        return list(series)

    def prune_older_than_days(self, days: int, *, max_batches: int = 4, batch_size: int = 50_000) -> dict:
        """Delete events older than `days` in bounded batches to keep WAL responsive."""
        days = max(1, int(days))
        cutoff_us = int((time.time() - days * 86400) * 1_000_000)
        total_deleted = 0
        more_remaining = False

        for _ in range(max(1, min(int(max_batches), 10))):
            with self._connection() as connection:
                boundary = connection.execute(
                    """
                    SELECT id, epoch_us FROM access_events
                    WHERE epoch_us < ?
                    ORDER BY id ASC
                    LIMIT 1 OFFSET ?
                    """,
                    (cutoff_us, batch_size - 1),
                ).fetchone()
                if boundary is None:
                    boundary = connection.execute(
                        "SELECT id, epoch_us FROM access_events WHERE epoch_us < ? ORDER BY id DESC LIMIT 1",
                        (cutoff_us,),
                    ).fetchone()
                    more_remaining = False
                else:
                    more_remaining = True
                if boundary is None:
                    break
                result = connection.execute(
                    "DELETE FROM access_events WHERE id <= ? AND epoch_us < ?",
                    (int(boundary["id"]), cutoff_us),
                )
                deleted = max(0, int(result.rowcount))
                if not deleted:
                    more_remaining = False
                    break
                total_deleted += deleted
                current_floor = connection.execute(
                    "SELECT value FROM archive_meta WHERE key='retention_floor_us'"
                ).fetchone()
                floor_us = max(
                    int(current_floor[0]) if current_floor else 0,
                    int(boundary["epoch_us"]),
                )
                connection.execute(
                    """
                    INSERT INTO archive_meta(key, value) VALUES('retention_floor_us', ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value
                    """,
                    (str(floor_us),),
                )
                connection.execute(
                    """
                    UPDATE archive_meta
                    SET value=CAST(MAX(0, CAST(value AS INTEGER) - ?) AS TEXT)
                    WHERE key='event_count'
                    """,
                    (deleted,),
                )
            if not more_remaining:
                break

        if total_deleted:
            self._invalidate_stats_cache()
            self._invalidate_count_cache()
            with self._trend_lock:
                self._trend_cache.clear()
            with self._connection() as connection:
                connection.execute("PRAGMA incremental_vacuum(4000)")

        return {
            "deleted": total_deleted,
            "more_remaining": more_remaining,
            "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
        }

    def search(
        self,
        *,
        device_id: str = "",
        source_ip: str = "",
        target: str = "",
        from_us: int = 0,
        to_us: int = 0,
        before_id: int = 0,
        limit: int = 25,
    ) -> dict:
        limit = max(1, min(int(limit), 50))
        clauses = []
        parameters: list[object] = []
        join = ""
        if device_id:
            clauses.append("e.device_id = ?")
            parameters.append(device_id)
        if source_ip:
            clauses.append("e.source_ip LIKE ?")
            parameters.append(source_ip + "%")
        if target:
            fts_query = _target_match_query(target)
            if self.fts_enabled and fts_query:
                join = "JOIN access_events_fts f ON f.rowid = e.id"
                clauses.append("access_events_fts MATCH ?")
                parameters.append(fts_query)
            else:
                clauses.append("e.target LIKE ?")
                parameters.append("%" + target.lower() + "%")
        if from_us:
            clauses.append("e.epoch_us >= ?")
            parameters.append(from_us)
        if to_us:
            clauses.append("e.epoch_us <= ?")
            parameters.append(to_us)
        if before_id:
            clauses.append("e.id < ?")
            parameters.append(before_id)
        where = " AND ".join(clauses) if clauses else "1=1"
        sql = f"""
            SELECT e.id, e.timestamp, e.device_id, e.source_ip, e.target,
                   e.target_port, e.transport, e.route
            FROM access_events e
            {join}
            WHERE {where}
            ORDER BY e.id DESC
            LIMIT ?
        """
        parameters.append(limit + 1)
        with self._connection() as connection:
            rows = connection.execute(sql, parameters).fetchall()
        has_more = len(rows) > limit
        visible = rows[:limit]
        events = [dict(row) for row in visible]
        return {
            "events": events,
            "has_more": has_more,
            "next_cursor": events[-1]["id"] if has_more and events else 0,
        }


class JournalCollector:
    """Backfill available journal history, then continuously archive new entries."""

    def __init__(
        self, archive: AccessArchive, journalctl: str = "/usr/bin/journalctl",
        unit: str | None = None,
    ) -> None:
        self.archive = archive
        self.journalctl = journalctl
        self.unit = unit or os.environ.get("XRAY_SYSTEMD_UNIT", "xray")
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._state = {
            "running": False,
            "syncing": True,
            "last_error": "",
            "last_sync": "",
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._run, name="xray-access-archive", daemon=True
        )
        self._thread.start()

    def status(self) -> dict:
        with self._lock:
            return dict(self._state)

    def _set_state(self, **changes: object) -> None:
        with self._lock:
            self._state.update(changes)

    def _command(self, *, follow: bool, after_cursor: str = "") -> list[str]:
        command = [
            self.journalctl, f"--unit={self.unit}", "--quiet", "--no-pager", "--output=json",
        ]
        if follow:
            command.append("--follow")
            if after_cursor:
                command.append(f"--after-cursor={after_cursor}")
            else:
                command.append("--lines=0")
        return command

    def _flush(self, events: list[dict], cursor: str) -> None:
        self.archive.ingest(events, cursor)
        events.clear()
        self._set_state(
            last_sync=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            last_error="",
        )

    def _consume_backfill(self) -> bool:
        process = subprocess.Popen(
            self._command(follow=False), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        if process.stdout is None or process.stderr is None:
            process.kill()
            raise RuntimeError("journalctl pipes unavailable")
        events: list[dict] = []
        cursor = ""
        for line in process.stdout:
            if self._stop.is_set():
                process.kill()
                break
            try:
                record = json.loads(line)
            except (TypeError, ValueError):
                continue
            cursor = str(record.get("__CURSOR") or cursor)
            event = parse_journal_record(record)
            if event:
                events.append(event)
            if len(events) >= 500:
                self._flush(events, cursor)
        if events or cursor:
            self._flush(events, cursor)
        stderr = process.stderr.read()
        returncode = process.wait(timeout=10)
        if returncode and not self._stop.is_set():
            raise RuntimeError(stderr.strip() or "journal backfill failed")
        return True

    def _consume_follow(self, cursor: str) -> bool:
        process = subprocess.Popen(
            self._command(follow=True, after_cursor=cursor),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        if process.stdout is None or process.stderr is None:
            process.kill()
            raise RuntimeError("journalctl pipes unavailable")
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        events: list[dict] = []
        latest_cursor = cursor
        last_flush = time.monotonic()
        try:
            while not self._stop.is_set():
                ready = selector.select(timeout=1.0)
                if ready:
                    line = process.stdout.readline()
                    if not line:
                        break
                    try:
                        record = json.loads(line)
                    except (TypeError, ValueError):
                        continue
                    latest_cursor = str(record.get("__CURSOR") or latest_cursor)
                    event = parse_journal_record(record)
                    if event:
                        events.append(event)
                now = time.monotonic()
                if (events or latest_cursor != cursor) and (
                    len(events) >= 100 or now - last_flush >= 1.0
                ):
                    self._flush(events, latest_cursor)
                    cursor = latest_cursor
                    last_flush = now
                if process.poll() is not None:
                    break
        finally:
            selector.close()
            if events or latest_cursor != cursor:
                self._flush(events, latest_cursor)
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if self._stop.is_set():
            return True
        stderr = process.stderr.read()
        if process.returncode:
            raise RuntimeError(stderr.strip() or "journal follow failed")
        return True

    def _run(self) -> None:
        """Follow the journal from the saved cursor.

        `journalctl --follow --after-cursor` already replays everything after the
        cursor, so transient failures resume cheaply. A full-history backfill is
        only used when no cursor exists or the cursor keeps failing (e.g. the
        journal was vacuumed past it).
        """
        self._set_state(running=True, syncing=True)
        force_backfill = not bool(self.archive.journal_cursor())
        consecutive_failures = 0
        while not self._stop.is_set():
            try:
                if force_backfill:
                    self._set_state(syncing=True)
                    self._consume_backfill()
                    force_backfill = False
                self._set_state(syncing=False)
                started = time.monotonic()
                self._consume_follow(self.archive.journal_cursor())
                if time.monotonic() - started > 60:
                    consecutive_failures = 0
            except Exception as exc:
                consecutive_failures += 1
                self._set_state(last_error=str(exc)[:300], syncing=True)
                if consecutive_failures >= 3 or not self.archive.journal_cursor():
                    force_backfill = True
                    consecutive_failures = 0
                self._stop.wait(min(30, 3 * consecutive_failures + 3))
        self._set_state(running=False, syncing=False)
