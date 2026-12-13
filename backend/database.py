"""SQLite database management with transaction support for TrustMesh."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import secrets
from typing import Iterator


SCHEMA_VERSION = 1
ADMIN_SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL UNIQUE,
    device_name TEXT NOT NULL,
    device_type TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    auth_token_hash TEXT NOT NULL,
    encrypted_device_key TEXT NOT NULL,
    last_seq_num INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS sensor_readings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    device_type TEXT NOT NULL,
    seq_num INTEGER NOT NULL,
    metric_name TEXT NOT NULL,
    value REAL NOT NULL,
    unit TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'VERIFIED',
    anomaly_flag INTEGER NOT NULL DEFAULT 0,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    processing_time_ms REAL NOT NULL DEFAULT 0.0,
    device_timestamp TEXT NOT NULL,
    received_at TEXT NOT NULL,
    FOREIGN KEY (device_id) REFERENCES devices (device_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    device_id TEXT,
    seq_num INTEGER,
    reason TEXT NOT NULL,
    source_ip TEXT,
    processing_time_ms REAL NOT NULL DEFAULT 0.0,
    log_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_device_id ON devices (device_id);
CREATE INDEX IF NOT EXISTS idx_readings_device_time ON sensor_readings (device_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_readings_received_at ON sensor_readings (received_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_status_time ON security_logs (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_event_time ON security_logs (event_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_created_at ON security_logs (created_at DESC);
"""


class DatabaseManager:
    """Thread-safe SQLite helper using explicit connections and transactions."""

    def __init__(self, db_path: str, backup_dir: str | None = None) -> None:
        self.db_path = db_path
        db_file = Path(self.db_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        self.backup_dir = (
            Path(backup_dir) if backup_dir is not None else db_file.parent / "backups"
        )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a read-ready SQLite connection and close it afterwards."""
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection wrapped in an atomic IMMEDIATE transaction."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _get_existing_schema_state(self) -> tuple[bool, int]:
        """Inspect an existing database without mutating it.

        Returns:
            (has_existing_tables, current_schema_version)
        """
        db_file = Path(self.db_path)
        if not db_file.exists() or db_file.stat().st_size == 0:
            return False, 0

        with self.connection() as conn:
            table_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
            table_names = {str(r["name"]) for r in table_rows}
            if not table_names:
                return False, 0
            if "schema_migrations" not in table_names:
                return True, 0
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations;"
            ).fetchone()
            return True, int(row["version"])

    def _allocate_unique_backup_path(
        self, current_version: int, label: str = "pre_migration", target_version: int = SCHEMA_VERSION
    ) -> Path:
        """Return a non-existent backup file path so existing backups are never overwritten."""
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        db_stem = Path(self.db_path).stem
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
        base_name = f"{db_stem}_{label}_v{current_version}_to_v{target_version}_{stamp}"
        candidate = self.backup_dir / f"{base_name}.db"
        counter = 1
        while candidate.exists():
            candidate = self.backup_dir / f"{base_name}_{counter}.db"
            counter += 1
        return candidate

    def backup_database(
        self, current_version: int = 0, label: str = "pre_migration", target_version: int = SCHEMA_VERSION
    ) -> Path:
        """Create a consistent SQLite backup via Connection.backup() without overwriting."""
        backup_path = self._allocate_unique_backup_path(
            current_version, label=label, target_version=target_version
        )
        with self.connection() as source_conn:
            dest_conn = sqlite3.connect(str(backup_path), timeout=15.0)
            try:
                source_conn.backup(dest_conn)
                dest_conn.commit()
            finally:
                dest_conn.close()
        return backup_path

    def init_db(self) -> None:
        """Back up existing DB if migrations are pending, then initialize and migrate."""
        has_tables, current_version = self._get_existing_schema_state()
        if current_version > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {current_version} is newer than "
                f"supported version {SCHEMA_VERSION}."
            )
        if has_tables and current_version < SCHEMA_VERSION:
            self.backup_database(current_version=current_version)

        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)

        with self.transaction() as conn:
            self._apply_migrations(conn)

    def _get_existing_admin_schema_state(self) -> tuple[bool, int]:
        """Inspect whether admin portal tables exist without mutating the DB."""
        db_file = Path(self.db_path)
        if not db_file.exists() or db_file.stat().st_size == 0:
            return False, 0

        with self.connection() as conn:
            table_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
            table_names = {str(r["name"]) for r in table_rows}
            if not table_names:
                return False, 0
            if "admin_schema_migrations" not in table_names:
                return True, 0
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM admin_schema_migrations;"
            ).fetchone()
            return True, int(row["version"])

    def init_admin_schema(self) -> None:
        """Add Security Administrator Portal tables additively with pre-migration backup."""
        has_tables, current_admin_version = self._get_existing_admin_schema_state()
        if current_admin_version > ADMIN_SCHEMA_VERSION:
            raise RuntimeError(
                f"Admin schema version {current_admin_version} is newer than "
                f"supported version {ADMIN_SCHEMA_VERSION}."
            )
        if has_tables and current_admin_version < ADMIN_SCHEMA_VERSION:
            self.backup_database(
                current_version=current_admin_version,
                label="pre_admin_migration",
                target_version=ADMIN_SCHEMA_VERSION,
            )

        with self.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                """
            )
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM admin_schema_migrations;"
            ).fetchone()
            applied_version = int(row["version"])
            if applied_version >= 1:
                cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(user_security_state);").fetchall()
                }
                if cols and "suspicious_actions_count" not in cols:
                    conn.execute(
                        "ALTER TABLE user_security_state ADD COLUMN suspicious_actions_count INTEGER NOT NULL DEFAULT 0;"
                    )
                return

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL DEFAULT 'admin' CHECK(role = 'admin'),
                    salt_hex TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    credential_epoch TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    provisioned_by TEXT NOT NULL DEFAULT 'provision_key',
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_security_state (
                    username TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL DEFAULT 'user' CHECK(role = 'user'),
                    failed_attempts_total INTEGER NOT NULL DEFAULT 0,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    lockout_count INTEGER NOT NULL DEFAULT 0,
                    suspicious_actions_count INTEGER NOT NULL DEFAULT 0,
                    temp_locked_until REAL NOT NULL DEFAULT 0.0,
                    is_admin_blocked INTEGER NOT NULL DEFAULT 0,
                    admin_blocked_at TEXT,
                    admin_blocked_by TEXT,
                    admin_block_reason TEXT,
                    last_login_at TEXT,
                    last_failed_at TEXT,
                    last_ip TEXT,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    admin_username TEXT NOT NULL,
                    target_username TEXT,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    source_ip TEXT,
                    log_hmac TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_user_sec_blocked ON user_security_state (is_admin_blocked);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_logs (created_at DESC, id DESC);"
            )
            applied_at = (
                datetime.now(timezone.utc)
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z")
            )
            conn.execute(
                """
                INSERT INTO admin_schema_migrations (version, name, applied_at)
                VALUES (1, 'security-administrator-portal', ?);
                """,
                (applied_at,),
            )

    def _apply_migrations(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            """
        )
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations;"
        ).fetchone()
        current_version = int(row["version"])
        if current_version > SCHEMA_VERSION:
            raise RuntimeError(
                f"Database schema version {current_version} is newer than "
                f"supported version {SCHEMA_VERSION}."
            )
        if current_version < 1:
            self._migrate_to_v1(conn)

    def _migrate_to_v1(self, conn: sqlite3.Connection) -> None:
        """Add key epochs, durable nonce state, and one-use challenge storage."""
        columns = {
            str(row["name"])
            for row in conn.execute("PRAGMA table_info(devices);").fetchall()
        }
        if "key_epoch_id" not in columns:
            conn.execute("ALTER TABLE devices ADD COLUMN key_epoch_id BLOB;")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_nonce_state (
                device_id TEXT NOT NULL,
                key_epoch_id BLOB NOT NULL
                    CHECK(typeof(key_epoch_id) = 'blob' AND length(key_epoch_id) = 16),
                nonce_prefix BLOB NOT NULL
                    CHECK(typeof(nonce_prefix) = 'blob' AND length(nonce_prefix) = 8),
                next_counter INTEGER NOT NULL DEFAULT 0
                    CHECK(next_counter BETWEEN 0 AND 4294967296),
                PRIMARY KEY (device_id, key_epoch_id),
                FOREIGN KEY (device_id) REFERENCES devices (device_id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_challenges (
                challenge_id BLOB PRIMARY KEY
                    CHECK(typeof(challenge_id) = 'blob' AND length(challenge_id) = 16),
                device_id TEXT NOT NULL,
                key_epoch_id BLOB NOT NULL
                    CHECK(typeof(key_epoch_id) = 'blob' AND length(key_epoch_id) = 16),
                server_nonce BLOB NOT NULL
                    CHECK(typeof(server_nonce) = 'blob' AND length(server_nonce) = 32),
                encryption_nonce BLOB NOT NULL
                    CHECK(typeof(encryption_nonce) = 'blob' AND length(encryption_nonce) = 12),
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                last_seq_snapshot INTEGER NOT NULL CHECK(last_seq_snapshot >= 0),
                state TEXT NOT NULL DEFAULT 'ISSUED'
                    CHECK(state IN ('ISSUED', 'CONSUMED', 'EXPIRED')),
                created_at TEXT NOT NULL,
                consumed_at TEXT,
                FOREIGN KEY (device_id, key_epoch_id)
                    REFERENCES device_nonce_state (device_id, key_epoch_id)
                    ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_auth_challenges_device_state_expiry
            ON auth_challenges (device_id, state, expires_at);
            """
        )

        devices = conn.execute(
            "SELECT device_id, key_epoch_id FROM devices ORDER BY device_id;"
        ).fetchall()
        for device in devices:
            device_id = str(device["device_id"])
            epoch_id = device["key_epoch_id"]
            if epoch_id is None:
                epoch_id = secrets.token_bytes(16)
                conn.execute(
                    "UPDATE devices SET key_epoch_id = ? WHERE device_id = ?;",
                    (epoch_id, device_id),
                )
            elif not isinstance(epoch_id, bytes) or len(epoch_id) != 16:
                raise RuntimeError(
                    f"Invalid key epoch stored for device '{device_id}'."
                )

            nonce_state = conn.execute(
                """
                SELECT 1 FROM device_nonce_state
                WHERE device_id = ? AND key_epoch_id = ?;
                """,
                (device_id, epoch_id),
            ).fetchone()
            if nonce_state is None:
                self.create_nonce_state_in_transaction(
                    conn, device_id=device_id, key_epoch_id=epoch_id
                )

        applied_at = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        conn.execute(
            """
            INSERT INTO schema_migrations (version, name, applied_at)
            VALUES (1, 'device-key-epochs-and-challenge-state', ?);
            """,
            (applied_at,),
        )

    @staticmethod
    def create_nonce_state_in_transaction(
        conn: sqlite3.Connection,
        device_id: str,
        key_epoch_id: bytes,
        nonce_prefix: bytes | None = None,
    ) -> bytes:
        """Create initial nonce state inside the caller's transaction."""
        if len(key_epoch_id) != 16:
            raise ValueError("Key epoch ID must be exactly 16 bytes.")
        prefix = nonce_prefix if nonce_prefix is not None else secrets.token_bytes(8)
        if len(prefix) != 8:
            raise ValueError("Nonce prefix must be exactly 8 bytes.")
        conn.execute(
            """
            INSERT INTO device_nonce_state (
                device_id, key_epoch_id, nonce_prefix, next_counter
            ) VALUES (?, ?, ?, 0);
            """,
            (device_id, key_epoch_id, prefix),
        )
        return prefix

    @staticmethod
    def reserve_gcm_nonce_in_transaction(
        conn: sqlite3.Connection, device_id: str, key_epoch_id: bytes
    ) -> bytes:
        """Reserve one 96-bit nonce atomically within an open transaction."""
        row = conn.execute(
            """
            SELECT nonce_prefix, next_counter FROM device_nonce_state
            WHERE device_id = ? AND key_epoch_id = ?;
            """,
            (device_id, key_epoch_id),
        ).fetchone()
        if row is None:
            raise LookupError("No nonce state exists for this device key epoch.")

        prefix = bytes(row["nonce_prefix"])
        counter = int(row["next_counter"])
        if len(prefix) != 8 or not 0 <= counter <= 0xFFFFFFFF:
            raise OverflowError("Rotate the device key epoch before nonce counter exhaustion.")

        updated = conn.execute(
            """
            UPDATE device_nonce_state
            SET next_counter = next_counter + 1
            WHERE device_id = ? AND key_epoch_id = ? AND next_counter = ?;
            """,
            (device_id, key_epoch_id, counter),
        )
        if updated.rowcount != 1:
            raise RuntimeError("Atomic nonce reservation lost its database row.")
        return prefix + counter.to_bytes(4, "big")

    def reserve_gcm_nonce(self, device_id: str, key_epoch_id: bytes) -> bytes:
        """Reserve and commit a unique nonce for this device key epoch."""
        with self.transaction() as conn:
            return self.reserve_gcm_nonce_in_transaction(
                conn, device_id=device_id, key_epoch_id=key_epoch_id
            )

    def check_health(self) -> bool:
        """Verify database responsiveness with a lightweight query."""
        with self.connection() as conn:
            row = conn.execute("SELECT 1 AS ok;").fetchone()
            return bool(row and row["ok"] == 1)
