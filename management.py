"""Local account, session, and immutable-style audit storage for the dashboard."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import uuid


SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SESSION_HOURS = 12
USAGE_GIB = 1024 ** 3
DEFAULT_PLAN_ID = "starter"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _future(hours: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(
        timespec="seconds"
    )


def hash_password(password: str) -> str:
    if not 10 <= len(password) <= 256:
        raise ValueError("密码长度必须为 10–256 个字符")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R,
        p=SCRYPT_P, dklen=32,
    )
    return "$".join((
        "scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
        salt.hex(), derived.hex(),
    ))


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, expected_hex = encoded.split("$", 5)
        if algorithm != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=int(n), r=int(r), p=int(p), dklen=len(bytes.fromhex(expected_hex)),
        )
        return hmac.compare_digest(derived.hex(), expected_hex)
    except (TypeError, ValueError):
        return False


DUMMY_PASSWORD_HASH = hash_password("invalid-password-placeholder")


def safe_user(row: sqlite3.Row | dict) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "role": row["role"],
        "status": row["status"],
        "max_devices": int(row["max_devices"]),
        "expires_at": row["expires_at"],
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


class ManagementStore:
    """SQLite-backed accounts with hashed sessions and append-only audit rows."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._schema_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._connections: list[sqlite3.Connection] = []
        self._local = threading.local()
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
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA cache_size=-2000")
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

    def _initialize(self) -> None:
        with self._schema_lock, self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                    status TEXT NOT NULL CHECK(status IN ('active', 'disabled')),
                    max_devices INTEGER NOT NULL DEFAULT 3 CHECK(max_devices BETWEEN 0 AND 100),
                    expires_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    csrf_token TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    user_agent TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    occurred_at TEXT NOT NULL,
                    actor_user_id TEXT,
                    actor_username TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    outcome TEXT NOT NULL CHECK(outcome IN ('success', 'failure')),
                    source_ip TEXT NOT NULL,
                    user_agent TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(id DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_events(actor_user_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_events(target_type, target_id, id DESC);
                CREATE TABLE IF NOT EXISTS plans (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'CNY',
                    price_cents INTEGER NOT NULL DEFAULT 0 CHECK(price_cents >= 0),
                    included_bytes INTEGER NOT NULL DEFAULT 0 CHECK(included_bytes >= 0),
                    overage_cents_per_gib INTEGER NOT NULL DEFAULT 0 CHECK(overage_cents_per_gib >= 0),
                    billing_cycle_days INTEGER NOT NULL DEFAULT 30 CHECK(billing_cycle_days BETWEEN 1 AND 366),
                    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'archived')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS subscriptions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    plan_id TEXT NOT NULL REFERENCES plans(id),
                    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'paused', 'cancelled')),
                    started_at TEXT NOT NULL,
                    period_start TEXT NOT NULL,
                    period_end TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_subscriptions_user ON subscriptions(user_id, status);
                CREATE TABLE IF NOT EXISTS usage_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    credential_id TEXT NOT NULL,
                    period_start TEXT NOT NULL,
                    period_end TEXT NOT NULL,
                    bytes_in INTEGER NOT NULL DEFAULT 0 CHECK(bytes_in >= 0),
                    bytes_out INTEGER NOT NULL DEFAULT 0 CHECK(bytes_out >= 0),
                    connections INTEGER NOT NULL DEFAULT 0 CHECK(connections >= 0),
                    source TEXT NOT NULL DEFAULT 'manual',
                    recorded_at TEXT NOT NULL,
                    UNIQUE(user_id, credential_id, period_start, period_end, source)
                );
                CREATE INDEX IF NOT EXISTS idx_usage_user_period
                    ON usage_records(user_id, period_start, period_end);
                CREATE TABLE IF NOT EXISTS usage_checkpoints (
                    credential_id TEXT NOT NULL,
                    direction TEXT NOT NULL CHECK(direction IN ('uplink', 'downlink')),
                    value_bytes INTEGER NOT NULL CHECK(value_bytes >= 0),
                    observed_at TEXT NOT NULL,
                    PRIMARY KEY(credential_id, direction)
                );
                CREATE TABLE IF NOT EXISTS invoices (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
                    period_start TEXT NOT NULL,
                    period_end TEXT NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'CNY',
                    base_amount_cents INTEGER NOT NULL DEFAULT 0 CHECK(base_amount_cents >= 0),
                    usage_amount_cents INTEGER NOT NULL DEFAULT 0 CHECK(usage_amount_cents >= 0),
                    total_amount_cents INTEGER NOT NULL DEFAULT 0 CHECK(total_amount_cents >= 0),
                    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('draft', 'open', 'paid', 'void')),
                    issued_at TEXT NOT NULL,
                    due_at TEXT NOT NULL,
                    paid_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(user_id, period_start, period_end)
                );
                CREATE INDEX IF NOT EXISTS idx_invoices_user_period
                    ON invoices(user_id, period_start DESC);
                CREATE TABLE IF NOT EXISTS credential_traffic (
                    credential_id TEXT NOT NULL,
                    month TEXT NOT NULL,
                    bytes_in INTEGER NOT NULL DEFAULT 0 CHECK(bytes_in >= 0),
                    bytes_out INTEGER NOT NULL DEFAULT 0 CHECK(bytes_out >= 0),
                    source TEXT NOT NULL DEFAULT 'xray-stats',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(credential_id, month, source)
                );
                CREATE INDEX IF NOT EXISTS idx_credential_traffic_month
                    ON credential_traffic(month, credential_id);
                CREATE TABLE IF NOT EXISTS credential_plans (
                    credential_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL REFERENCES plans(id),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS credential_traffic_daily (
                    credential_id TEXT NOT NULL,
                    day TEXT NOT NULL,
                    bytes_in INTEGER NOT NULL DEFAULT 0 CHECK(bytes_in >= 0),
                    bytes_out INTEGER NOT NULL DEFAULT 0 CHECK(bytes_out >= 0),
                    source TEXT NOT NULL DEFAULT 'xray-stats',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(credential_id, day, source)
                );
                CREATE INDEX IF NOT EXISTS idx_credential_traffic_daily_day
                    ON credential_traffic_daily(day, credential_id);
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            now = utc_now()
            connection.execute(
                """
                INSERT OR IGNORE INTO plans(
                    id, name, currency, price_cents, included_bytes,
                    overage_cents_per_gib, billing_cycle_days, status, created_at, updated_at
                ) VALUES (?, ?, 'CNY', 0, ?, 0, 30, 'active', ?, ?)
                """,
                (DEFAULT_PLAN_ID, "基础试用", 10 * USAGE_GIB, now, now),
            )
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def has_admin(self) -> bool:
        with self._connection() as connection:
            return connection.execute(
                "SELECT 1 FROM users WHERE role='admin' LIMIT 1"
            ).fetchone() is not None

    def bootstrap_admin(self, username: str, password: str) -> dict | None:
        if self.has_admin():
            return None
        return self.create_user(
            username=username, display_name="系统管理员", password=password,
            role="admin", max_devices=100,
        )

    @staticmethod
    def _clean_username(value: object) -> str:
        username = str(value or "").strip().lower()
        if not 3 <= len(username) <= 64:
            raise ValueError("用户名长度必须为 3–64 个字符")
        allowed = set("abcdefghijklmnopqrstuvwxyz0123456789._-@")
        if any(char not in allowed for char in username):
            raise ValueError("用户名只能包含字母、数字、点、下划线、短横线和 @")
        return username

    @staticmethod
    def _clean_display_name(value: object) -> str:
        name = " ".join(str(value or "").split())
        if not 1 <= len(name) <= 40 or any(ord(char) < 32 for char in name):
            raise ValueError("显示名称长度必须为 1–40 个字符")
        return name

    def create_user(
        self, *, username: str, display_name: str, password: str,
        role: str = "user", max_devices: int = 3, expires_at: str = "",
    ) -> dict:
        username = self._clean_username(username)
        display_name = self._clean_display_name(display_name)
        if role not in ("admin", "user"):
            raise ValueError("无效角色")
        max_devices = int(max_devices)
        if not 0 <= max_devices <= 100:
            raise ValueError("设备上限必须为 0–100")
        user_id = str(uuid.uuid4())
        now = utc_now()
        try:
            with self._connection() as connection:
                connection.execute(
                    """
                    INSERT INTO users(
                        id, username, display_name, password_hash, role, status,
                        max_devices, expires_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                    """,
                    (
                        user_id, username, display_name, hash_password(password), role,
                        max_devices, str(expires_at or ""), now, now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("用户名已存在") from exc
        if role == "user":
            self.ensure_subscription(user_id)
        return self.get_user(user_id)

    def list_plans(self, *, active_only: bool = False) -> list[dict]:
        query = "SELECT * FROM plans"
        parameters: tuple[object, ...] = ()
        if active_only:
            query += " WHERE status='active'"
        query += " ORDER BY price_cents, included_bytes, name"
        with self._connection() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]

    def get_plan(self, plan_id: str) -> dict:
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        if row is None:
            raise ValueError("找不到计费套餐")
        return dict(row)

    def create_plan(
        self, *, plan_id: str, name: str, price_cents: int = 0,
        included_bytes: int = 0, overage_cents_per_gib: int = 0,
        billing_cycle_days: int = 30,
    ) -> dict:
        plan_id = str(plan_id or "").strip().lower()
        if not 2 <= len(plan_id) <= 40 or any(
            char not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for char in plan_id
        ):
            raise ValueError("套餐 ID 只能包含小写字母、数字、短横线和下划线")
        name = self._clean_display_name(name)
        values = (int(price_cents), int(included_bytes), int(overage_cents_per_gib), int(billing_cycle_days))
        if any(value < 0 for value in values[:3]) or not 1 <= values[3] <= 366:
            raise ValueError("套餐计费参数无效")
        now = utc_now()
        try:
            with self._connection() as connection:
                connection.execute(
                    """
                    INSERT INTO plans(
                        id, name, currency, price_cents, included_bytes,
                        overage_cents_per_gib, billing_cycle_days, status, created_at, updated_at
                    ) VALUES (?, ?, 'CNY', ?, ?, ?, ?, 'active', ?, ?)
                    """,
                    (plan_id, name, *values, now, now),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("套餐 ID 已存在") from exc
        return self.get_plan(plan_id)

    def ensure_subscription(self, user_id: str, plan_id: str = DEFAULT_PLAN_ID) -> dict:
        user = self.get_user(user_id)
        if user["role"] != "user":
            raise ValueError("只有普通用户需要计费订阅")
        now = datetime.now(timezone.utc)
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT s.*, p.name AS plan_name FROM subscriptions s
                JOIN plans p ON p.id=s.plan_id
                WHERE s.user_id=? AND s.status='active'
                ORDER BY s.created_at DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
            if row is not None:
                return dict(row)
            plan = connection.execute("SELECT * FROM plans WHERE id=? AND status='active'", (plan_id,)).fetchone()
            if plan is None:
                raise ValueError("默认套餐不存在或已停用")
            started = now.isoformat(timespec="seconds")
            period_end = (now + timedelta(days=int(plan["billing_cycle_days"]))).isoformat(timespec="seconds")
            subscription_id = str(uuid.uuid4())
            connection.execute(
                """
                INSERT INTO subscriptions(
                    id, user_id, plan_id, status, started_at, period_start,
                    period_end, created_at, updated_at
                ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (subscription_id, user_id, plan_id, started, started, period_end, started, started),
            )
        return self.get_subscription(user_id)

    def get_subscription(self, user_id: str) -> dict:
        self.ensure_subscription(user_id)
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT s.*, p.name AS plan_name, p.currency, p.price_cents,
                       p.included_bytes, p.overage_cents_per_gib, p.billing_cycle_days
                FROM subscriptions s JOIN plans p ON p.id=s.plan_id
                WHERE s.user_id=? AND s.status='active'
                ORDER BY s.created_at DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            raise ValueError("用户没有有效订阅")
        return dict(row)

    def assign_plan(self, user_id: str, plan_id: str) -> dict:
        user = self.get_user(user_id)
        if user["role"] != "user":
            raise ValueError("只能为普通用户分配套餐")
        plan = self.get_plan(plan_id)
        if plan["status"] != "active":
            raise ValueError("只能分配启用中的套餐")
        current = self.get_subscription(user_id)
        now = utc_now()
        with self._connection() as connection:
            connection.execute(
                "UPDATE subscriptions SET status='cancelled', updated_at=? WHERE id=?",
                (now, current["id"]),
            )
            period_end = (
                datetime.now(timezone.utc) + timedelta(days=int(plan["billing_cycle_days"]))
            ).isoformat(timespec="seconds")
            connection.execute(
                """
                INSERT INTO subscriptions(
                    id, user_id, plan_id, status, started_at, period_start,
                    period_end, created_at, updated_at
                ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), user_id, plan_id, now, now, period_end, now, now),
            )
        return self.get_subscription(user_id)

    @staticmethod
    def _amount_for_usage(plan: dict, total_bytes: int) -> tuple[int, int]:
        included = max(0, int(plan["included_bytes"]))
        overage = max(0, int(total_bytes) - included)
        rate = max(0, int(plan["overage_cents_per_gib"]))
        overage_units = (overage + USAGE_GIB - 1) // USAGE_GIB if overage else 0
        return overage, overage_units * rate

    def add_usage(
        self, *, user_id: str, credential_id: str, bytes_in: int = 0,
        bytes_out: int = 0, connections: int = 0, source: str = "manual",
        period_start: str | None = None, period_end: str | None = None,
    ) -> dict:
        subscription = self.get_subscription(user_id)
        start = str(period_start or subscription["period_start"])
        end = str(period_end or subscription["period_end"])
        values = (int(bytes_in), int(bytes_out), int(connections))
        if any(value < 0 for value in values):
            raise ValueError("用量不能为负数")
        source = " ".join(str(source or "manual").split())[:40] or "manual"
        now = utc_now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO usage_records(
                    user_id, credential_id, period_start, period_end,
                    bytes_in, bytes_out, connections, source, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, credential_id, period_start, period_end, source)
                DO UPDATE SET bytes_in=usage_records.bytes_in + excluded.bytes_in,
                    bytes_out=usage_records.bytes_out + excluded.bytes_out,
                    connections=usage_records.connections + excluded.connections,
                    recorded_at=excluded.recorded_at
                """,
                (user_id, str(credential_id)[:160], start, end, *values, source, now),
            )
        return self.billing_summary(user_id)

    def usage_checkpoint(self, credential_id: str, direction: str) -> int | None:
        if direction not in ("uplink", "downlink"):
            raise ValueError("无效流量方向")
        with self._connection() as connection:
            row = connection.execute(
                "SELECT value_bytes FROM usage_checkpoints WHERE credential_id=? AND direction=?",
                (credential_id, direction),
            ).fetchone()
        return int(row[0]) if row else None

    def save_usage_checkpoint(self, credential_id: str, direction: str, value_bytes: int) -> None:
        if direction not in ("uplink", "downlink") or int(value_bytes) < 0:
            raise ValueError("无效流量检查点")
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO usage_checkpoints(credential_id, direction, value_bytes, observed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(credential_id, direction) DO UPDATE SET
                    value_bytes=excluded.value_bytes, observed_at=excluded.observed_at
                """,
                (credential_id, direction, int(value_bytes), utc_now()),
            )

    def record_stats_poll(
        self,
        stats: dict[str, dict[str, int]],
        owners: dict[str, str] | None = None,
        *,
        source: str = "xray-stats",
    ) -> int:
        """Atomically compare & advance checkpoints and persist traffic deltas in one transaction."""
        if not stats:
            return 0
        owners = owners or {}
        with self._connection() as connection:
            existing = {
                (str(r["credential_id"]), str(r["direction"])): int(r["value_bytes"])
                for r in connection.execute(
                    "SELECT credential_id, direction, value_bytes FROM usage_checkpoints"
                ).fetchall()
            }

        checkpoint_updates: list[tuple[str, str, int, str]] = []
        traffic_deltas: list[tuple[str, int, int]] = []
        now = utc_now()
        for raw_cid, directions in stats.items():
            cid = str(raw_cid or "").strip()[:160]
            if not cid or not isinstance(directions, dict):
                continue
            b_in = b_out = 0
            for direction, raw_val in directions.items():
                if direction not in ("uplink", "downlink"):
                    continue
                current = max(0, int(raw_val))
                previous = existing.get((cid, direction))
                if previous != current:
                    checkpoint_updates.append((cid, direction, current, now))
                if previous is None:
                    delta = current
                elif current >= previous:
                    delta = current - previous
                else:
                    delta = current
                if delta > 0:
                    if direction == "downlink":
                        b_in += delta
                    else:
                        b_out += delta
            if b_in or b_out:
                traffic_deltas.append((cid, b_in, b_out))

        if not checkpoint_updates and not traffic_deltas:
            return 0

        target_month = self.current_month()
        target_day = datetime.now().strftime("%Y-%m-%d")
        clean_source = " ".join(str(source or "xray-stats").split())[:40] or "xray-stats"
        owner_usage_queue: list[tuple[str, str, int, int]] = []

        with self._connection() as connection:
            if checkpoint_updates:
                connection.executemany(
                    """
                    INSERT INTO usage_checkpoints(credential_id, direction, value_bytes, observed_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(credential_id, direction) DO UPDATE SET
                        value_bytes=excluded.value_bytes, observed_at=excluded.observed_at
                    """,
                    checkpoint_updates,
                )
            for cid, b_in, b_out in traffic_deltas:
                connection.execute(
                    """
                    INSERT INTO credential_traffic(
                        credential_id, month, bytes_in, bytes_out, source, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(credential_id, month, source)
                    DO UPDATE SET
                        bytes_in = credential_traffic.bytes_in + excluded.bytes_in,
                        bytes_out = credential_traffic.bytes_out + excluded.bytes_out,
                        updated_at = excluded.updated_at
                    """,
                    (cid, target_month, b_in, b_out, clean_source, now),
                )
                connection.execute(
                    """
                    INSERT INTO credential_traffic_daily(
                        credential_id, day, bytes_in, bytes_out, source, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(credential_id, day, source)
                    DO UPDATE SET
                        bytes_in = credential_traffic_daily.bytes_in + excluded.bytes_in,
                        bytes_out = credential_traffic_daily.bytes_out + excluded.bytes_out,
                        updated_at = excluded.updated_at
                    """,
                    (cid, target_day, b_in, b_out, clean_source, now),
                )
                owner_id = owners.get(cid, "")
                if owner_id:
                    owner_usage_queue.append((owner_id, cid, b_in, b_out))

        for owner_id, cid, b_in, b_out in owner_usage_queue:
            try:
                self.add_usage(
                    user_id=owner_id, credential_id=cid,
                    bytes_in=b_in, bytes_out=b_out, source=clean_source,
                )
            except Exception:
                pass
        return len(traffic_deltas)

    @staticmethod
    def current_month() -> str:
        return datetime.now().strftime("%Y-%m")

    def add_credential_traffic(
        self, credential_id: str, *, bytes_in: int = 0, bytes_out: int = 0,
        source: str = "xray-stats", month: str = "",
    ) -> None:
        b_in = int(bytes_in)
        b_out = int(bytes_out)
        if b_in < 0 or b_out < 0:
            raise ValueError("流量字节数不能为负数")
        if not b_in and not b_out:
            return
        cred = str(credential_id or "").strip()[:160]
        if not cred:
            raise ValueError("缺少凭据 ID")
        target_month = str(month or "").strip() or self.current_month()
        target_day = datetime.now().strftime("%Y-%m-%d")
        clean_source = " ".join(str(source or "xray-stats").split())[:40] or "xray-stats"
        now = utc_now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO credential_traffic(
                    credential_id, month, bytes_in, bytes_out, source, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(credential_id, month, source)
                DO UPDATE SET
                    bytes_in = credential_traffic.bytes_in + excluded.bytes_in,
                    bytes_out = credential_traffic.bytes_out + excluded.bytes_out,
                    updated_at = excluded.updated_at
                """,
                (cred, target_month, b_in, b_out, clean_source, now),
            )
            connection.execute(
                """
                INSERT INTO credential_traffic_daily(
                    credential_id, day, bytes_in, bytes_out, source, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(credential_id, day, source)
                DO UPDATE SET
                    bytes_in = credential_traffic_daily.bytes_in + excluded.bytes_in,
                    bytes_out = credential_traffic_daily.bytes_out + excluded.bytes_out,
                    updated_at = excluded.updated_at
                """,
                (cred, target_day, b_in, b_out, clean_source, now),
            )

    def daily_traffic_series(self, days: int = 14) -> list[dict]:
        days = max(1, min(int(days), 60))
        today = datetime.now().date()
        day_keys = [(today - timedelta(days=offset)).isoformat() for offset in range(days - 1, -1, -1)]
        start_day = day_keys[0]
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT day,
                       COALESCE(SUM(bytes_in), 0) AS bytes_in,
                       COALESCE(SUM(bytes_out), 0) AS bytes_out
                FROM credential_traffic_daily
                WHERE day >= ?
                GROUP BY day
                ORDER BY day ASC
                """,
                (start_day,),
            ).fetchall()
        by_day = {
            str(r["day"]): (int(r["bytes_in"]), int(r["bytes_out"]))
            for r in rows
        }
        return [
            {
                "day": d,
                "label": d[5:],
                "bytes_in": by_day.get(d, (0, 0))[0],
                "bytes_out": by_day.get(d, (0, 0))[1],
                "total_bytes": by_day.get(d, (0, 0))[0] + by_day.get(d, (0, 0))[1],
            }
            for d in day_keys
        ]

    SETTING_KEYS = {
        "access_retention_days": "0",
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "webhook_url": "",
        "alert_on_egress_down": "1",
        "alert_on_policy": "1",
    }

    def get_settings(self) -> dict[str, str]:
        result = dict(self.SETTING_KEYS)
        with self._connection() as connection:
            rows = connection.execute("SELECT key, value FROM app_settings").fetchall()
        for row in rows:
            k = str(row["key"])
            if k in result:
                result[k] = str(row["value"])
        return result

    def get_public_settings(self) -> dict:
        raw = self.get_settings()
        token = raw.get("telegram_bot_token", "")
        webhook = raw.get("webhook_url", "")
        return {
            "access_retention_days": int(raw.get("access_retention_days") or 0),
            "telegram_chat_id": raw.get("telegram_chat_id", ""),
            "telegram_configured": bool(token and raw.get("telegram_chat_id")),
            "telegram_token_masked": (f"{token[:6]}…{token[-4:]}" if len(token) > 12 else ("已配置" if token else "")),
            "webhook_configured": bool(webhook),
            "webhook_url_preview": (f"{webhook[:32]}…" if len(webhook) > 36 else webhook),
            "alert_on_egress_down": raw.get("alert_on_egress_down", "1") == "1",
            "alert_on_policy": raw.get("alert_on_policy", "1") == "1",
        }

    def update_settings(self, patch: dict) -> dict:
        updates: dict[str, str] = {}
        if "access_retention_days" in patch:
            try:
                days = int(patch["access_retention_days"])
            except (TypeError, ValueError) as exc:
                raise ValueError("保留天数必须为整数") from exc
            if not (days == 0 or 7 <= days <= 3650):
                raise ValueError("保留天数必须为 0（不自动清理）或 7–3650 天")
            updates["access_retention_days"] = str(days)
        if "telegram_bot_token" in patch:
            token = str(patch["telegram_bot_token"] or "").strip()
            if token != "__KEEP__":
                if len(token) > 200 or any(ord(c) < 33 for c in token):
                    raise ValueError("Telegram Bot Token 格式无效")
                updates["telegram_bot_token"] = token
        if "telegram_chat_id" in patch:
            cid = str(patch["telegram_chat_id"] or "").strip()
            if len(cid) > 64 or any(ord(c) < 33 for c in cid):
                raise ValueError("Telegram Chat ID 格式无效")
            updates["telegram_chat_id"] = cid
        if "webhook_url" in patch:
            url = str(patch["webhook_url"] or "").strip()
            if url != "__KEEP__":
                if url and not (url.startswith("https://") or url.startswith("http://")):
                    raise ValueError("Webhook URL 必须以 http:// 或 https:// 开头")
                if len(url) > 500 or any(ord(c) < 33 for c in url):
                    raise ValueError("Webhook URL 格式无效")
                updates["webhook_url"] = url
        if "alert_on_egress_down" in patch:
            updates["alert_on_egress_down"] = "1" if patch["alert_on_egress_down"] else "0"
        if "alert_on_policy" in patch:
            updates["alert_on_policy"] = "1" if patch["alert_on_policy"] else "0"

        now = utc_now()
        with self._connection() as connection:
            for key, value in updates.items():
                connection.execute(
                    """
                    INSERT INTO app_settings(key, value, updated_at) VALUES(?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                    """,
                    (key, value, now),
                )
        return self.get_public_settings()

    def list_sessions(self, user_id: str, current_token: str = "") -> list[dict]:
        current_hash = self._token_hash(current_token) if current_token else ""
        now = utc_now()
        with self._connection() as connection:
            connection.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            rows = connection.execute(
                """
                SELECT token_hash, created_at, expires_at, last_seen_at, source_ip, user_agent
                FROM sessions
                WHERE user_id=?
                ORDER BY last_seen_at DESC
                """,
                (user_id,),
            ).fetchall()
        return [
            {
                "id": str(r["token_hash"])[:12],
                "current": hmac.compare_digest(str(r["token_hash"]), current_hash) if current_hash else False,
                "created_at": str(r["created_at"]),
                "expires_at": str(r["expires_at"]),
                "last_seen_at": str(r["last_seen_at"]),
                "source_ip": str(r["source_ip"]),
                "user_agent": str(r["user_agent"])[:120],
            }
            for r in rows
        ]

    def revoke_other_sessions(self, user_id: str, current_token: str) -> int:
        current_hash = self._token_hash(current_token)
        with self._connection() as connection:
            res = connection.execute(
                "DELETE FROM sessions WHERE user_id=? AND token_hash!=?",
                (user_id, current_hash),
            )
            return max(0, int(res.rowcount))

    def change_own_password(self, user_id: str, current_password: str, new_password: str) -> None:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT password_hash FROM users WHERE id=?", (user_id,)
            ).fetchone()
            if row is None or not verify_password(current_password, str(row["password_hash"])):
                raise ValueError("当前密码不正确")
        self.reset_password(user_id, new_password)

    def available_traffic_months(self) -> list[str]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT DISTINCT month FROM credential_traffic ORDER BY month DESC"
            ).fetchall()
        months = [str(r[0]) for r in rows if r[0]]
        cur = self.current_month()
        if cur not in months:
            months.insert(0, cur)
        return months

    def list_credential_traffic(self, month: str = "") -> dict[str, dict]:
        target_month = str(month or "").strip() or self.current_month()
        with self._connection() as connection:
            if target_month == "all":
                rows = connection.execute(
                    """
                    SELECT credential_id,
                           COALESCE(SUM(bytes_in), 0) AS bytes_in,
                           COALESCE(SUM(bytes_out), 0) AS bytes_out,
                           MAX(updated_at) AS updated_at,
                           GROUP_CONCAT(DISTINCT source) AS sources
                    FROM credential_traffic
                    GROUP BY credential_id
                    """
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT credential_id,
                           COALESCE(SUM(bytes_in), 0) AS bytes_in,
                           COALESCE(SUM(bytes_out), 0) AS bytes_out,
                           MAX(updated_at) AS updated_at,
                           GROUP_CONCAT(DISTINCT source) AS sources
                    FROM credential_traffic
                    WHERE month=?
                    GROUP BY credential_id
                    """,
                    (target_month,),
                ).fetchall()
        result: dict[str, dict] = {}
        for row in rows:
            b_in = int(row["bytes_in"])
            b_out = int(row["bytes_out"])
            sources = [s for s in str(row["sources"] or "").split(",") if s]
            result[str(row["credential_id"])] = {
                "bytes_in": b_in,
                "bytes_out": b_out,
                "total_bytes": b_in + b_out,
                "last_recorded_at": str(row["updated_at"] or ""),
                "sources": sources,
            }
        return result

    def list_credential_plans(self) -> dict[str, str]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT credential_id, plan_id FROM credential_plans"
            ).fetchall()
        return {str(r["credential_id"]): str(r["plan_id"]) for r in rows}

    def assign_credential_plan(self, credential_id: str, plan_id: str) -> dict:
        cred = str(credential_id or "").strip()[:160]
        if not cred:
            raise ValueError("缺少凭据 ID")
        pid = str(plan_id or "").strip()
        if not pid:
            with self._connection() as connection:
                connection.execute("DELETE FROM credential_plans WHERE credential_id=?", (cred,))
            return {"credential_id": cred, "plan_id": ""}
        plan = self.get_plan(pid)
        if plan["status"] != "active":
            raise ValueError("只能分配启用中的套餐")
        now = utc_now()
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO credential_plans(credential_id, plan_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(credential_id) DO UPDATE SET
                    plan_id=excluded.plan_id, updated_at=excluded.updated_at
                """,
                (cred, pid, now),
            )
        return {"credential_id": cred, "plan_id": pid}

    def calculate_plan_charge(self, plan: dict, total_bytes: int) -> dict:
        overage_bytes, usage_cents = self._amount_for_usage(plan, total_bytes)
        base_cents = int(plan["price_cents"])
        return {
            "included_bytes": int(plan["included_bytes"]),
            "overage_bytes": overage_bytes,
            "base_amount_cents": base_cents,
            "usage_amount_cents": usage_cents,
            "total_amount_cents": base_cents + usage_cents,
            "currency": str(plan.get("currency") or "CNY"),
        }

    def billing_summary(
        self, user_id: str, *, live_connections: int = 0,
        live_bytes_in: int = 0, live_bytes_out: int = 0,
    ) -> dict:
        subscription = self.get_subscription(user_id)
        with self._connection() as connection:
            usage = connection.execute(
                """
                SELECT COALESCE(SUM(bytes_in), 0) AS bytes_in,
                       COALESCE(SUM(bytes_out), 0) AS bytes_out,
                       COALESCE(SUM(connections), 0) AS connections
                FROM usage_records
                WHERE user_id=? AND period_start=? AND period_end=?
                """,
                (user_id, subscription["period_start"], subscription["period_end"]),
            ).fetchone()
        bytes_in = int(usage["bytes_in"]) + max(0, int(live_bytes_in))
        bytes_out = int(usage["bytes_out"]) + max(0, int(live_bytes_out))
        connections = int(usage["connections"]) + max(0, int(live_connections))
        total_bytes = bytes_in + bytes_out
        overage_bytes, usage_cents = self._amount_for_usage(subscription, total_bytes)
        base_cents = int(subscription["price_cents"])
        now = utc_now()
        with self._connection() as connection:
            existing_invoice = connection.execute(
                "SELECT * FROM invoices WHERE user_id=? AND period_start=? AND period_end=?",
                (user_id, subscription["period_start"], subscription["period_end"]),
            ).fetchone()
            if existing_invoice is None:
                invoice_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO invoices(
                        id, user_id, subscription_id, period_start, period_end,
                        currency, base_amount_cents, usage_amount_cents,
                        total_amount_cents, status, issued_at, due_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)
                    """,
                    (
                        invoice_id, user_id, subscription["id"], subscription["period_start"],
                        subscription["period_end"], subscription["currency"], base_cents,
                        usage_cents, base_cents + usage_cents, now, subscription["period_end"],
                        now, now,
                    ),
                )
                invoice_status = "open"
            else:
                invoice_id = existing_invoice["id"]
                invoice_status = existing_invoice["status"]
                if invoice_status not in ("paid", "void"):
                    connection.execute(
                        """
                        UPDATE invoices SET base_amount_cents=?, usage_amount_cents=?,
                            total_amount_cents=?, updated_at=? WHERE id=?
                        """,
                        (base_cents, usage_cents, base_cents + usage_cents, now, invoice_id),
                    )
                    invoice_status = "open"
        invoice = {
            "id": invoice_id,
            "status": invoice_status,
            "currency": subscription["currency"],
            "base_amount_cents": base_cents,
            "usage_amount_cents": usage_cents,
            "total_amount_cents": base_cents + usage_cents,
        }
        return {
            "subscription": subscription,
            "usage": {
                "bytes_in": bytes_in, "bytes_out": bytes_out,
                "total_bytes": total_bytes, "connections": connections,
                "included_bytes": int(subscription["included_bytes"]),
                "overage_bytes": overage_bytes,
                "measured_bytes": bool(total_bytes),
                "connection_source": "access_archive" if live_connections else "usage_records",
            },
            "invoice": invoice,
        }

    def list_billing_users(self) -> list[dict]:
        return [
            {"user": user, "billing": self.billing_summary(user["id"])}
            for user in self.list_users() if user["role"] == "user"
        ]

    def get_user(self, user_id: str) -> dict:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE id=?", (user_id,)
            ).fetchone()
        if row is None:
            raise ValueError("找不到用户")
        return safe_user(row)

    def list_users(self) -> list[dict]:
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT * FROM users ORDER BY role, created_at, username"
            ).fetchall()
        return [safe_user(row) for row in rows]

    def update_user(
        self, user_id: str, *, display_name: object | None = None,
        status: object | None = None, max_devices: object | None = None,
        expires_at: object | None = None,
    ) -> dict:
        current = self.get_user(user_id)
        values = {
            "display_name": current["display_name"],
            "status": current["status"],
            "max_devices": current["max_devices"],
            "expires_at": current["expires_at"],
        }
        if display_name is not None:
            values["display_name"] = self._clean_display_name(display_name)
        if status is not None:
            if status not in ("active", "disabled"):
                raise ValueError("无效用户状态")
            values["status"] = str(status)
        if max_devices is not None:
            value = int(max_devices)
            if not 0 <= value <= 100:
                raise ValueError("设备上限必须为 0–100")
            values["max_devices"] = value
        if expires_at is not None:
            values["expires_at"] = str(expires_at)
        with self._connection() as connection:
            connection.execute(
                """
                UPDATE users SET display_name=?, status=?, max_devices=?,
                    expires_at=?, updated_at=? WHERE id=?
                """,
                (
                    values["display_name"], values["status"], values["max_devices"],
                    values["expires_at"], utc_now(), user_id,
                ),
            )
            if values["status"] != "active":
                connection.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        return self.get_user(user_id)

    def reset_password(self, user_id: str, password: str) -> None:
        self.get_user(user_id)
        with self._connection() as connection:
            connection.execute(
                "UPDATE users SET password_hash=?, updated_at=? WHERE id=?",
                (hash_password(password), utc_now(), user_id),
            )
            connection.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def delete_user(self, user_id: str) -> dict:
        """Delete a regular account and cascade its sessions.

        Administrator deletion is intentionally rejected here as a second line
        of defence; the HTTP layer also restricts this endpoint to regular
        users. Audit rows are not foreign-keyed to users, so they remain
        available after deletion for accountability.
        """
        current = self.get_user(user_id)
        if current["role"] != "user":
            raise ValueError("管理员账号不能删除")
        with self._connection() as connection:
            connection.execute("DELETE FROM users WHERE id=?", (user_id,))
        return current

    def authenticate(self, username: str, password: str) -> dict | None:
        normalized = str(username or "").strip().lower()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM users WHERE username=?", (normalized,)
            ).fetchone()
            encoded = row["password_hash"] if row else DUMMY_PASSWORD_HASH
            valid = verify_password(password, encoded)
            if row is None or not valid or row["status"] != "active":
                return None
            if row["expires_at"] and row["expires_at"] <= utc_now():
                return None
            now = utc_now()
            connection.execute(
                "UPDATE users SET last_login_at=?, updated_at=? WHERE id=?",
                (now, now, row["id"]),
            )
        return self.get_user(row["id"])

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def create_session(self, user_id: str, source_ip: str, user_agent: str) -> tuple[str, str]:
        self.get_user(user_id)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = utc_now()
        with self._connection() as connection:
            connection.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            connection.execute(
                """
                INSERT INTO sessions(
                    token_hash, user_id, csrf_token, created_at, expires_at,
                    last_seen_at, source_ip, user_agent
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._token_hash(token), user_id, csrf, now,
                    _future(SESSION_HOURS), now, source_ip[:64], user_agent[:300],
                ),
            )
        return token, csrf

    def session_user(self, token: str) -> tuple[dict, str] | None:
        if not token:
            return None
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT s.csrf_token, s.expires_at AS session_expires_at,
                       u.id, u.username, u.display_name, u.role, u.status,
                       u.max_devices, u.expires_at, u.created_at, u.last_login_at
                FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.token_hash=?
                """,
                (self._token_hash(token),),
            ).fetchone()
            if row is None:
                return None
            now = utc_now()
            expired = row["session_expires_at"] <= now or (
                row["expires_at"] and row["expires_at"] <= now
            )
            if expired or row["status"] != "active":
                connection.execute(
                    "DELETE FROM sessions WHERE token_hash=?", (self._token_hash(token),)
                )
                return None
            connection.execute(
                "UPDATE sessions SET last_seen_at=? WHERE token_hash=?",
                (now, self._token_hash(token)),
            )
        return safe_user(row), row["csrf_token"]

    def delete_session(self, token: str) -> None:
        if not token:
            return
        with self._connection() as connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash=?", (self._token_hash(token),)
            )

    def audit(
        self, *, actor: dict | None, action: str, target_type: str = "system",
        target_id: str = "", outcome: str = "success", source_ip: str = "",
        user_agent: str = "", request_id: str = "", details: dict | None = None,
        actor_username: str = "",
    ) -> None:
        if outcome not in ("success", "failure"):
            raise ValueError("invalid audit outcome")
        safe_details = json.dumps(details or {}, ensure_ascii=False, sort_keys=True)
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO audit_events(
                    occurred_at, actor_user_id, actor_username, actor_role, action,
                    target_type, target_id, outcome, source_ip, user_agent,
                    request_id, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now(), actor.get("id") if actor else None,
                    actor.get("username", "") if actor else actor_username[:64],
                    actor.get("role", "anonymous") if actor else "anonymous",
                    action[:80], target_type[:40], target_id[:160], outcome,
                    source_ip[:64], user_agent[:300], request_id[:80], safe_details[:4000],
                ),
            )

    def list_audit(self, *, actor_user_id: str = "", limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 200))
        query = "SELECT * FROM audit_events"
        parameters: list[object] = []
        if actor_user_id:
            query += " WHERE actor_user_id=?"
            parameters.append(actor_user_id)
        query += " ORDER BY id DESC LIMIT ?"
        parameters.append(limit)
        with self._connection() as connection:
            rows = connection.execute(query, parameters).fetchall()
        events = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json") or "{}")
            events.append(item)
        return events
