"""Security Administrator Portal core logic, RBAC state, and audit-log verification."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import math
import re
import secrets
import time
from typing import Any, Optional

from backend.database import DatabaseManager
from backend.security.integrity import verify_log_hmac
from backend.security.key_derivation import hkdf_expand, hkdf_extract

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
AUDIT_HMAC_SALT = b"TrustMesh/AdminAuditSalt/v1"
AUDIT_HMAC_INFO = b"TrustMesh/AdminAuditHMAC/v1"

SUSPICIOUS_EVENT_TYPES = (
    "OPERATOR_LOGIN_FAILED",
    "OPERATOR_LOGIN_LOCKOUT",
    "OPERATOR_LOGIN_BLOCKED",
    "BLOCKED_ACCOUNT_LOGIN_ATTEMPT",
    "ADMIN_LOGIN_FAILED",
    "ADMIN_LOGIN_LOCKOUT",
    "ADMIN_UNAUTHORIZED_ACCESS",
    "PRIVILEGE_ESCALATION_ATTEMPT",
)

ADMIN_SECURITY_EVENT_TYPES = (
    "OPERATOR_LOGIN_FAILED",
    "OPERATOR_LOGIN_LOCKOUT",
    "OPERATOR_LOGIN_BLOCKED",
    "OPERATOR_LOGIN_SUCCESS",
    "OPERATOR_ACCOUNT_CREATED",
    "OPERATOR_CREDENTIAL_ROTATED",
    "OPERATOR_LOGOUT",
    "BLOCKED_ACCOUNT_LOGIN_ATTEMPT",
    "ADMIN_PROVISIONED",
    "ADMIN_LOGIN_SUCCESS",
    "ADMIN_LOGIN_FAILED",
    "ADMIN_LOGIN_LOCKOUT",
    "ADMIN_LOGIN_BLOCKED",
    "ADMIN_LOGOUT",
    "ADMIN_UNAUTHORIZED_ACCESS",
    "ADMIN_BLOCKED_ACCOUNT",
    "ADMIN_UNBLOCKED_ACCOUNT",
    "ADMIN_QUARANTINED_DEVICE",
    "ADMIN_RESTORED_DEVICE",
    "PRIVILEGE_ESCALATION_ATTEMPT",
)


class AdminPortalError(Exception):
    """Base domain error for Security Administrator operations."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted consistently with DeviceManager."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def derive_audit_hmac_key(master_key: bytes) -> bytes:
    """Derive a dedicated 32-byte key for admin_audit_logs outside SQLite."""
    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise ValueError("Master key must be exactly 32 bytes.")
    prk = hkdf_extract(AUDIT_HMAC_SALT, master_key)
    return hkdf_expand(prk, AUDIT_HMAC_INFO, 32)


def _canonical_audit_bytes(
    admin_username: str,
    target_username: Optional[str],
    action: str,
    reason: str,
    source_ip: Optional[str],
    created_at: str,
) -> bytes:
    parts = [
        admin_username,
        target_username or "",
        action,
        reason,
        source_ip or "",
        created_at,
    ]
    buf = bytearray()
    for part in parts:
        encoded = str(part).encode("utf-8")
        buf.extend(len(encoded).to_bytes(4, "big"))
        buf.extend(encoded)
    return bytes(buf)


def compute_admin_audit_hmac(
    audit_key: bytes,
    admin_username: str,
    target_username: Optional[str],
    action: str,
    reason: str,
    source_ip: Optional[str],
    created_at: str,
) -> str:
    """Compute canonical HMAC-SHA256 tag for an administrative audit record."""
    payload = _canonical_audit_bytes(
        admin_username=admin_username,
        target_username=target_username,
        action=action,
        reason=reason,
        source_ip=source_ip,
        created_at=created_at,
    )
    return hmac.new(audit_key, payload, hashlib.sha256).hexdigest()


def verify_admin_audit_hmac(audit_key: bytes, record: dict[str, Any]) -> bool:
    """Verify an administrative audit log row in constant time."""
    expected = compute_admin_audit_hmac(
        audit_key=audit_key,
        admin_username=str(record.get("admin_username", "")),
        target_username=record.get("target_username"),
        action=str(record.get("action", "")),
        reason=str(record.get("reason", "")),
        source_ip=record.get("source_ip"),
        created_at=str(record.get("created_at", "")),
    )
    return hmac.compare_digest(expected, str(record.get("log_hmac", "")))


def hash_admin_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    """Hash an administrator password with PBKDF2-HMAC-SHA256 (200,000 iterations)."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex(), digest.hex()


def verify_admin_password(password: str, salt_hex: str, expected_hex: str) -> bool:
    """Verify an administrator password against a stored PBKDF2 hash in constant time."""
    try:
        if not salt_hex or not expected_hex or not password or len(password) > 128:
            return False
        _, actual_hex = hash_admin_password(password, salt_hex=salt_hex)
        return hmac.compare_digest(expected_hex, actual_hex)
    except Exception:
        return False


def account_id_for(username: str) -> str:
    """Generate a stable, non-secret account identifier for display and lookup."""
    digest = hashlib.sha256(username.encode("utf-8")).hexdigest()[:8].upper()
    return f"USR-{digest}"


class AdminManager:
    """Coordinates administrator accounts, RBAC, user restrictions, and audit verification."""

    def __init__(self, db: DatabaseManager, master_key: bytes, device_manager: Any) -> None:
        self.db = db
        self.master_key = master_key
        self._audit_hmac_key = derive_audit_hmac_key(master_key)
        self.device_manager = device_manager
        self.db.init_admin_schema()

    def _insert_audit_in_tx(
        self,
        conn: Any,
        admin_username: str,
        action: str,
        reason: str,
        target_username: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> str:
        created_at = utc_now_iso()
        tag = compute_admin_audit_hmac(
            audit_key=self._audit_hmac_key,
            admin_username=admin_username,
            target_username=target_username,
            action=action,
            reason=reason,
            source_ip=source_ip,
            created_at=created_at,
        )
        conn.execute(
            """
            INSERT INTO admin_audit_logs (
                admin_username, target_username, action, reason, source_ip, log_hmac, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (admin_username, target_username, action, reason, source_ip, tag, created_at),
        )
        return created_at

    def record_admin_audit(
        self,
        admin_username: str,
        action: str,
        reason: str,
        target_username: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> None:
        """Persist a signed administrative audit record outside transaction callers."""
        with self.db.transaction() as conn:
            self._insert_audit_in_tx(
                conn,
                admin_username=admin_username,
                action=action,
                reason=reason,
                target_username=target_username,
                source_ip=source_ip,
            )

    # ------------------------------------------------------------------
    # Administrator Account Provisioning & Authentication
    # ------------------------------------------------------------------
    def has_any_admin(self) -> bool:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM admin_accounts WHERE is_active = 1;"
            ).fetchone()
            return bool(row and int(row["cnt"]) > 0)

    def admin_exists(self, username: str) -> bool:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM admin_accounts WHERE username = ?;",
                (username,),
            ).fetchone()
            return row is not None

    def get_admin_epoch(self, username: Optional[str]) -> str:
        if not username:
            return ""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT credential_epoch, is_active FROM admin_accounts WHERE username = ?;",
                (username,),
            ).fetchone()
            if not row or int(row["is_active"]) != 1:
                return ""
            return str(row["credential_epoch"])

    def provision_admin(
        self,
        username: str,
        password: str,
        provisioned_by: str = "provision_key",
        existing_operator_usernames: Optional[set[str]] = None,
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Securely provision an administrator account (never open to public signup)."""
        clean_user = str(username or "").strip()
        if not USERNAME_RE.match(clean_user):
            raise AdminPortalError(
                "INVALID_USERNAME",
                "Admin username must be 3–32 characters (letters, numbers, '.', '_', '-').",
                400,
            )
        if not isinstance(password, str) or len(password.strip()) < 8 or len(password) > 128:
            raise AdminPortalError(
                "WEAK_PASSWORD",
                "Administrator password must be 8–128 characters (at least 8 non-space characters).",
                400,
            )
        if existing_operator_usernames and clean_user in existing_operator_usernames:
            raise AdminPortalError(
                "ROLE_CONFLICT",
                f"Username '{clean_user}' already belongs to a normal user account.",
                409,
            )

        salt_hex, pw_hash = hash_admin_password(password)
        epoch = secrets.token_hex(8)
        created_at = utc_now_iso()

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT 1 FROM admin_accounts WHERE username = ?;",
                (clean_user,),
            ).fetchone()
            if existing is not None:
                raise AdminPortalError(
                    "ADMIN_EXISTS",
                    f"Administrator account '{clean_user}' already exists.",
                    409,
                )

            conn.execute(
                """
                INSERT INTO admin_accounts (
                    username, role, salt_hex, password_hash, credential_epoch,
                    is_active, provisioned_by, created_at
                ) VALUES (?, 'admin', ?, ?, ?, 1, ?, ?);
                """,
                (clean_user, salt_hex, pw_hash, epoch, provisioned_by, created_at),
            )
            self._insert_audit_in_tx(
                conn,
                admin_username=provisioned_by,
                target_username=clean_user,
                action="ADMIN_PROVISIONED",
                reason=f"Provisioned Security Administrator account '{clean_user}'.",
                source_ip=source_ip,
            )

        self.device_manager.log_security_event(
            event_type="ADMIN_PROVISIONED",
            status="INFO",
            reason=f"Security Administrator account '{clean_user}' provisioned via {provisioned_by}.",
            device_id=f"ADMIN:{clean_user}",
            source_ip=source_ip,
            severity="MEDIUM",
        )
        return {
            "username": clean_user,
            "role": "admin",
            "is_active": True,
            "created_at": created_at,
        }

    def authenticate_admin(self, username: str, password: str) -> Optional[dict[str, Any]]:
        """Authenticate an active administrator account and update last_login_at."""
        clean_user = str(username or "").strip()
        if not clean_user or not password:
            return None
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT id, username, role, salt_hex, password_hash, credential_epoch, is_active
                FROM admin_accounts WHERE username = ?;
                """,
                (clean_user,),
            ).fetchone()
            if not row or int(row["is_active"]) != 1:
                return None
            if not verify_admin_password(password, str(row["salt_hex"]), str(row["password_hash"])):
                return None

            login_at = utc_now_iso()
            conn.execute(
                "UPDATE admin_accounts SET last_login_at = ? WHERE username = ?;",
                (login_at, clean_user),
            )
            return {
                "id": int(row["id"]),
                "username": str(row["username"]),
                "role": "admin",
                "credential_epoch": str(row["credential_epoch"]),
                "last_login_at": login_at,
            }

    def list_admins(self) -> list[dict[str, Any]]:
        """Return safe public metadata for administrator accounts (never hashes/salts)."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, username, role, is_active, provisioned_by, created_at, last_login_at
                FROM admin_accounts ORDER BY id ASC;
                """
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "username": str(r["username"]),
                "role": str(r["role"]),
                "is_active": bool(r["is_active"]),
                "provisioned_by": str(r["provisioned_by"]),
                "created_at": r["created_at"],
                "last_login_at": r["last_login_at"],
            }
            for r in rows
        ]

    def deactivate_admin(
        self,
        acting_admin: str,
        target_admin: str,
        reason: str,
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Deactivate a secondary administrator while blocking self-lockout and last-admin removal."""
        clean_target = str(target_admin or "").strip()
        clean_reason = str(reason or "").strip()
        if len(clean_reason) < 3:
            raise AdminPortalError("REASON_REQUIRED", "A clear reason (at least 3 characters) is required.", 400)
        if clean_target == acting_admin:
            raise AdminPortalError("SELF_ACTION_BLOCKED", "Administrators cannot disable their own active account.", 400)

        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT username, is_active FROM admin_accounts WHERE username = ?;",
                (clean_target,),
            ).fetchone()
            if not row:
                raise AdminPortalError("NOT_FOUND", f"Administrator '{clean_target}' not found.", 404)
            active_cnt = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM admin_accounts WHERE is_active = 1;").fetchone()["cnt"]
            )
            if int(row["is_active"]) == 1 and active_cnt <= 1:
                raise AdminPortalError(
                    "LAST_ADMIN_PROTECTED",
                    "Cannot deactivate the last active Security Administrator.",
                    409,
                )
            conn.execute(
                "UPDATE admin_accounts SET is_active = 0, credential_epoch = ? WHERE username = ?;",
                (secrets.token_hex(8), clean_target),
            )
            self._insert_audit_in_tx(
                conn,
                admin_username=acting_admin,
                target_username=clean_target,
                action="ADMIN_DEACTIVATED",
                reason=clean_reason,
                source_ip=source_ip,
            )
        return {"username": clean_target, "is_active": False}

    # ------------------------------------------------------------------
    # Per-User Security State Tracking & Independent Admin Blocking
    # ------------------------------------------------------------------
    def _ensure_user_row_in_tx(self, conn: Any, username: str) -> None:
        now_iso = utc_now_iso()
        conn.execute(
            """
            INSERT OR IGNORE INTO user_security_state (
                username, account_id, role, updated_at
            ) VALUES (?, ?, 'user', ?);
            """,
            (username, account_id_for(username), now_iso),
        )

    def sync_registered_users(self, accounts_map: dict[str, dict[str, Any]]) -> None:
        """Ensure every user in operator_accounts.json has an overlay row in SQLite."""
        if not accounts_map:
            return
        with self.db.transaction() as conn:
            for uname in accounts_map.keys():
                self._ensure_user_row_in_tx(conn, uname)

    def get_user_restriction(self, username: str) -> dict[str, Any]:
        """Return whether a normal user is administratively blocked or temporarily locked."""
        if not username:
            return {"is_admin_blocked": False, "temp_locked": False, "temp_retry_after": 0}
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT is_admin_blocked, admin_block_reason, admin_blocked_by,
                       admin_blocked_at, temp_locked_until
                FROM user_security_state WHERE username = ?;
                """,
                (username,),
            ).fetchone()
        if not row:
            return {"is_admin_blocked": False, "temp_locked": False, "temp_retry_after": 0}
        now_epoch = time.time()
        locked_until = float(row["temp_locked_until"] or 0.0)
        temp_locked = locked_until > now_epoch
        retry_after = max(0, int(math.ceil(locked_until - now_epoch))) if temp_locked else 0
        return {
            "is_admin_blocked": bool(row["is_admin_blocked"]),
            "admin_block_reason": row["admin_block_reason"],
            "admin_blocked_by": row["admin_blocked_by"],
            "admin_blocked_at": row["admin_blocked_at"],
            "temp_locked": temp_locked,
            "temp_retry_after": retry_after,
        }

    def record_user_login_failure(
        self,
        username: str,
        max_attempts: int = 3,
        lockout_seconds: int = 60,
        source_ip: Optional[str] = None,
    ) -> None:
        """Record per-account failed attempt and temporary lockout telemetry in SQLite."""
        if not username:
            return
        now_epoch = time.time()
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            self._ensure_user_row_in_tx(conn, username)
            row = conn.execute(
                """
                SELECT failed_attempts_total, consecutive_failures, lockout_count, temp_locked_until
                FROM user_security_state WHERE username = ?;
                """,
                (username,),
            ).fetchone()
            prev_until = float(row["temp_locked_until"] or 0.0)
            # If a previous 60s window already elapsed, start counting fresh consecutive failures
            consec = int(row["consecutive_failures"] or 0)
            if prev_until > 0.0 and now_epoch >= prev_until:
                consec = 0

            consec += 1
            total_fails = int(row["failed_attempts_total"] or 0) + 1
            lockout_count = int(row["lockout_count"] or 0)
            new_until = prev_until if prev_until > now_epoch else 0.0

            if consec >= max(1, int(max_attempts)) and new_until <= now_epoch:
                new_until = now_epoch + max(5, int(lockout_seconds))
                lockout_count += 1

            conn.execute(
                """
                UPDATE user_security_state
                SET failed_attempts_total = ?,
                    consecutive_failures = ?,
                    lockout_count = ?,
                    temp_locked_until = ?,
                    last_failed_at = ?,
                    last_ip = ?,
                    updated_at = ?
                WHERE username = ?;
                """,
                (total_fails, consec, lockout_count, new_until, now_iso, source_ip, now_iso, username),
            )

    def record_user_login_success(self, username: str, source_ip: Optional[str] = None) -> None:
        """Clear consecutive failure counter on valid login while preserving lifetime metrics."""
        if not username or username == "env_operator":
            return
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            self._ensure_user_row_in_tx(conn, username)
            conn.execute(
                """
                UPDATE user_security_state
                SET consecutive_failures = 0,
                    temp_locked_until = 0.0,
                    last_login_at = ?,
                    last_ip = ?,
                    updated_at = ?
                WHERE username = ?;
                """,
                (now_iso, source_ip, now_iso, username),
            )

    def record_user_suspicious_activity(
        self,
        username: str,
        event_type: str,
        reason: str,
        source_ip: Optional[str] = None,
        severity: str = "MEDIUM",
    ) -> None:
        """Attribute suspicious in-session activity (faulty/attack packets, unauthorized requests) to a user."""
        clean_user = str(username or "").strip()
        if not clean_user or clean_user == "env_operator":
            return
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            self._ensure_user_row_in_tx(conn, clean_user)
            conn.execute(
                """
                UPDATE user_security_state
                SET suspicious_actions_count = suspicious_actions_count + 1,
                    last_ip = COALESCE(?, last_ip),
                    updated_at = ?
                WHERE username = ?;
                """,
                (source_ip, now_iso, clean_user),
            )
        self.device_manager.log_security_event(
            event_type=event_type,
            status="REJECTED",
            reason=reason,
            device_id=f"USER:{clean_user}",
            source_ip=source_ip,
            severity=severity,
        )

    def block_user(
        self,
        acting_admin: str,
        username: str,
        reason: str,
        accounts_map: dict[str, dict[str, Any]],
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Manually block a user account independently of temporary 60-second lockouts."""
        clean_user = str(username or "").strip()
        clean_reason = str(reason or "").strip()
        if not clean_user:
            raise AdminPortalError("BAD_REQUEST", "Target username is required.", 400)
        if len(clean_reason) < 3 or len(clean_reason) > 300:
            raise AdminPortalError(
                "REASON_REQUIRED",
                "A clear blocking reason (3–300 characters) is required.",
                400,
            )
        if clean_user == acting_admin or self.admin_exists(clean_user):
            raise AdminPortalError(
                "SELF_ACTION_BLOCKED",
                "Administrator accounts cannot be blocked via user blocking controls.",
                400,
            )

        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            exists_in_state = conn.execute(
                "SELECT 1 FROM user_security_state WHERE username = ?;", (clean_user,)
            ).fetchone()
            if clean_user not in accounts_map and exists_in_state is None:
                raise AdminPortalError("NOT_FOUND", f"User account '{clean_user}' not found.", 404)

            self._ensure_user_row_in_tx(conn, clean_user)
            conn.execute(
                """
                UPDATE user_security_state
                SET is_admin_blocked = 1,
                    admin_blocked_at = ?,
                    admin_blocked_by = ?,
                    admin_block_reason = ?,
                    updated_at = ?
                WHERE username = ?;
                """,
                (now_iso, acting_admin, clean_reason, now_iso, clean_user),
            )
            self._insert_audit_in_tx(
                conn,
                admin_username=acting_admin,
                target_username=clean_user,
                action="BLOCK_ACCOUNT",
                reason=clean_reason,
                source_ip=source_ip,
            )

        self.device_manager.log_security_event(
            event_type="ADMIN_BLOCKED_ACCOUNT",
            status="REJECTED",
            reason=f"Administrator '{acting_admin}' blocked user '{clean_user}': {clean_reason}",
            device_id=f"USER:{clean_user}",
            source_ip=source_ip,
            severity="HIGH",
        )
        return {
            "username": clean_user,
            "account_id": account_id_for(clean_user),
            "is_admin_blocked": True,
            "admin_blocked_at": now_iso,
            "admin_blocked_by": acting_admin,
            "admin_block_reason": clean_reason,
        }

    def unblock_user(
        self,
        acting_admin: str,
        username: str,
        reason: str,
        accounts_map: dict[str, dict[str, Any]],
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Unblock an administratively blocked user account and clear active temporary lockout."""
        clean_user = str(username or "").strip()
        clean_reason = str(reason or "").strip()
        if not clean_user:
            raise AdminPortalError("BAD_REQUEST", "Target username is required.", 400)
        if len(clean_reason) < 3 or len(clean_reason) > 300:
            raise AdminPortalError(
                "REASON_REQUIRED",
                "A clear unblocking reason (3–300 characters) is required.",
                400,
            )

        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            exists_in_state = conn.execute(
                "SELECT 1 FROM user_security_state WHERE username = ?;", (clean_user,)
            ).fetchone()
            if clean_user not in accounts_map and exists_in_state is None:
                raise AdminPortalError("NOT_FOUND", f"User account '{clean_user}' not found.", 404)

            self._ensure_user_row_in_tx(conn, clean_user)
            conn.execute(
                """
                UPDATE user_security_state
                SET is_admin_blocked = 0,
                    admin_blocked_at = NULL,
                    admin_blocked_by = NULL,
                    admin_block_reason = NULL,
                    consecutive_failures = 0,
                    temp_locked_until = 0.0,
                    updated_at = ?
                WHERE username = ?;
                """,
                (now_iso, clean_user),
            )
            self._insert_audit_in_tx(
                conn,
                admin_username=acting_admin,
                target_username=clean_user,
                action="UNBLOCK_ACCOUNT",
                reason=clean_reason,
                source_ip=source_ip,
            )

        self.device_manager.log_security_event(
            event_type="ADMIN_UNBLOCKED_ACCOUNT",
            status="INFO",
            reason=f"Administrator '{acting_admin}' unblocked user '{clean_user}': {clean_reason}",
            device_id=f"USER:{clean_user}",
            source_ip=source_ip,
            severity="MEDIUM",
        )
        return {
            "username": clean_user,
            "account_id": account_id_for(clean_user),
            "is_admin_blocked": False,
            "unblocked_at": now_iso,
            "reason": clean_reason,
        }

    # ------------------------------------------------------------------
    # IoT Device Quarantine (Data-Plane Sensor Revocation & Restoration)
    # ------------------------------------------------------------------
    def list_devices_with_risk(self) -> list[dict[str, Any]]:
        """List registered IoT devices with rejected threat counts and quarantine status."""
        with self.db.connection() as conn:
            dev_rows = conn.execute(
                """
                SELECT d.device_id, d.device_name, d.device_type, d.location,
                       d.last_seq_num, d.is_active, d.created_at, d.last_seen_at,
                       COUNT(r.id) AS reading_count
                FROM devices d
                LEFT JOIN sensor_readings r ON r.device_id = d.device_id
                GROUP BY d.id
                ORDER BY d.device_id ASC;
                """
            ).fetchall()
            rej_rows = conn.execute(
                """
                SELECT device_id, COUNT(*) AS cnt, MAX(created_at) AS last_rejected_at
                FROM security_logs
                WHERE status = 'REJECTED' AND device_id IS NOT NULL
                GROUP BY device_id;
                """
            ).fetchall()

        rej_map = {
            str(r["device_id"]): {
                "count": int(r["cnt"]),
                "last_rejected_at": r["last_rejected_at"],
            }
            for r in rej_rows
        }
        result: list[dict[str, Any]] = []
        for row in dev_rows:
            dev_id = str(row["device_id"])
            rej_info = rej_map.get(dev_id, {"count": 0, "last_rejected_at": None})
            is_active = bool(row["is_active"])
            result.append(
                {
                    "device_id": dev_id,
                    "device_name": str(row["device_name"]),
                    "device_type": str(row["device_type"]),
                    "location": str(row["location"]),
                    "last_seq_num": int(row["last_seq_num"]),
                    "reading_count": int(row["reading_count"]),
                    "is_active": is_active,
                    "status": "ACTIVE" if is_active else "QUARANTINED",
                    "rejected_events": rej_info["count"],
                    "last_rejected_at": rej_info["last_rejected_at"],
                    "created_at": row["created_at"],
                    "last_seen_at": row["last_seen_at"],
                }
            )
        return result

    def set_device_quarantine(
        self,
        acting_admin: str,
        device_id: str,
        active: bool,
        reason: str,
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Quarantine (is_active=0) or restore (is_active=1) an IoT device on the gateway."""
        clean_dev = str(device_id or "").strip()
        clean_reason = str(reason or "").strip()
        if not clean_dev:
            raise AdminPortalError("BAD_REQUEST", "Target device_id is required.", 400)
        if len(clean_reason) < 3 or len(clean_reason) > 300:
            raise AdminPortalError(
                "REASON_REQUIRED",
                "A clear reason (3–300 characters) is required.",
                400,
            )

        action_name = "RESTORE_DEVICE" if active else "QUARANTINE_DEVICE"
        event_name = "ADMIN_RESTORED_DEVICE" if active else "ADMIN_QUARANTINED_DEVICE"

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT device_id, is_active FROM devices WHERE device_id = ?;",
                (clean_dev,),
            ).fetchone()
            if not existing:
                raise AdminPortalError("NOT_FOUND", f"IoT device '{clean_dev}' not found.", 404)

            conn.execute(
                "UPDATE devices SET is_active = ? WHERE device_id = ?;",
                (1 if active else 0, clean_dev),
            )
            self._insert_audit_in_tx(
                conn,
                admin_username=acting_admin,
                target_username=f"DEVICE:{clean_dev}",
                action=action_name,
                reason=clean_reason,
                source_ip=source_ip,
            )

        self.device_manager.log_security_event(
            event_type=event_name,
            status="INFO" if active else "REJECTED",
            reason=f"Administrator '{acting_admin}' {'restored' if active else 'quarantined'} IoT device '{clean_dev}': {clean_reason}",
            device_id=clean_dev,
            source_ip=source_ip,
            severity="MEDIUM" if active else "HIGH",
        )
        return {
            "device_id": clean_dev,
            "is_active": active,
            "status": "ACTIVE" if active else "QUARANTINED",
            "reason": clean_reason,
        }

    # ------------------------------------------------------------------
    # Dashboard Queries: Overview, Users, Suspicious, Activity & Audit Logs
    # ------------------------------------------------------------------
    def _build_user_record(
        self,
        username: str,
        acct_meta: dict[str, Any],
        state_row: Optional[Any],
        blocked_attempts_map: dict[str, int],
        now_epoch: float,
    ) -> dict[str, Any]:
        failed_total = int(state_row["failed_attempts_total"]) if state_row else 0
        consec_fails = int(state_row["consecutive_failures"]) if state_row else 0
        lockout_count = int(state_row["lockout_count"]) if state_row else 0
        suspicious_actions = int(state_row["suspicious_actions_count"]) if state_row and "suspicious_actions_count" in state_row.keys() else 0
        locked_until = float(state_row["temp_locked_until"] or 0.0) if state_row else 0.0
        temp_locked = locked_until > now_epoch
        temp_retry = max(0, int(math.ceil(locked_until - now_epoch))) if temp_locked else 0
        is_admin_blocked = bool(state_row["is_admin_blocked"]) if state_row else False

        if is_admin_blocked:
            status = "ADMIN_BLOCKED"
        elif temp_locked:
            status = "TEMP_LOCKED"
        else:
            status = "ACTIVE"

        blocked_login_attempts = blocked_attempts_map.get(username, 0)
        suspicious_reasons: list[str] = []
        if lockout_count >= 1:
            suspicious_reasons.append(f"{lockout_count} temporary lockout(s)")
        if failed_total >= 3:
            suspicious_reasons.append(f"{failed_total} total failed logins")
        elif failed_total >= 1:
            suspicious_reasons.append(f"{failed_total} failed login(s)")
        if suspicious_actions >= 1:
            suspicious_reasons.append(f"{suspicious_actions} unauthorized privilege/access violation(s)")
        if blocked_login_attempts >= 1:
            suspicious_reasons.append(f"{blocked_login_attempts} login attempt(s) while blocked")
        if is_admin_blocked:
            suspicious_reasons.append("Administratively blocked")

        suspicious = bool(
            lockout_count >= 1
            or failed_total >= 3
            or suspicious_actions >= 1
            or blocked_login_attempts >= 1
            or is_admin_blocked
        )

        return {
            "account_id": str(state_row["account_id"]) if state_row else account_id_for(username),
            "username": username,
            "role": "user",
            "status": status,
            "is_admin_blocked": is_admin_blocked,
            "admin_blocked_at": state_row["admin_blocked_at"] if state_row else None,
            "admin_blocked_by": state_row["admin_blocked_by"] if state_row else None,
            "admin_block_reason": state_row["admin_block_reason"] if state_row else None,
            "temp_locked": temp_locked,
            "temp_lock_retry_seconds": temp_retry,
            "failed_attempts_total": failed_total,
            "consecutive_failures": consec_fails if (consec_fails > 0 and (temp_locked or locked_until == 0.0)) else 0,
            "lockout_count": lockout_count,
            "suspicious_actions_count": suspicious_actions,
            "blocked_login_attempts": blocked_login_attempts,
            "suspicious": suspicious,
            "suspicious_reasons": suspicious_reasons,
            "created_at": acct_meta.get("created_at"),
            "rotated_at": acct_meta.get("rotated_at"),
            "last_login_at": state_row["last_login_at"] if state_row else None,
            "last_failed_at": state_row["last_failed_at"] if state_row else None,
            "last_ip": state_row["last_ip"] if state_row else None,
        }

    def list_users(
        self,
        accounts_map: dict[str, dict[str, Any]],
        query: str = "",
        status_filter: str = "ALL",
        suspicious_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List registered user accounts merged with security state (never secrets)."""
        self.sync_registered_users(accounts_map)
        now_epoch = time.time()

        with self.db.connection() as conn:
            state_rows = conn.execute("SELECT * FROM user_security_state;").fetchall()
            blocked_rows = conn.execute(
                """
                SELECT device_id, COUNT(*) AS cnt
                FROM security_logs
                WHERE event_type = 'BLOCKED_ACCOUNT_LOGIN_ATTEMPT'
                GROUP BY device_id;
                """
            ).fetchall()

        state_by_user = {str(r["username"]): r for r in state_rows}
        blocked_map: dict[str, int] = {}
        for r in blocked_rows:
            dev_id = str(r["device_id"] or "")
            if dev_id.startswith("USER:"):
                blocked_map[dev_id[5:]] = int(r["cnt"])

        all_usernames = sorted(set(accounts_map.keys()) | set(state_by_user.keys()))
        records = [
            self._build_user_record(
                uname,
                accounts_map.get(uname, {}),
                state_by_user.get(uname),
                blocked_map,
                now_epoch,
            )
            for uname in all_usernames
        ]

        q_clean = str(query or "").strip().lower()
        st_clean = str(status_filter or "ALL").strip().upper()

        filtered = []
        for rec in records:
            if st_clean != "ALL" and rec["status"] != st_clean:
                continue
            if suspicious_only and not rec["suspicious"]:
                continue
            if q_clean:
                hay = f"{rec['username']} {rec['account_id']} {rec['status']} {rec['admin_block_reason'] or ''}".lower()
                if q_clean not in hay:
                    continue
            filtered.append(rec)
        return filtered

    def get_user_detail(self, username: str, accounts_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """Inspect one user account with its recent security and administrative events."""
        users = self.list_users(accounts_map)
        match = next((u for u in users if u["username"] == username), None)
        if not match:
            raise AdminPortalError("NOT_FOUND", f"User account '{username}' not found.", 404)

        with self.db.connection() as conn:
            sec_rows = conn.execute(
                """
                SELECT id, event_type, severity, status, device_id, reason, source_ip, log_hmac, created_at
                FROM security_logs
                WHERE device_id = ? OR device_id = ? OR reason LIKE ?
                ORDER BY id DESC LIMIT 30;
                """,
                (f"USER:{username}", f"ADMIN_GATE:{username}", f"%'{username}'%"),
            ).fetchall()
            audit_rows = conn.execute(
                """
                SELECT id, admin_username, target_username, action, reason, source_ip, log_hmac, created_at
                FROM admin_audit_logs
                WHERE target_username = ?
                ORDER BY id DESC LIMIT 30;
                """,
                (username,),
            ).fetchall()

        return {
            "account": match,
            "security_events": [self._format_security_log(dict(r)) for r in sec_rows],
            "audit_events": [self._format_audit_log(dict(r)) for r in audit_rows],
        }

    def get_overview(self, accounts_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """Compute Section A real security overview metrics from SQLite + account store."""
        users = self.list_users(accounts_map)
        total_users = len(users)
        active_accounts = sum(1 for u in users if u["status"] == "ACTIVE")
        temp_locked_accounts = sum(1 for u in users if u["status"] == "TEMP_LOCKED")
        admin_blocked_accounts = sum(1 for u in users if u["status"] == "ADMIN_BLOCKED")
        suspicious_accounts = sum(1 for u in users if u["suspicious"])

        placeholders = ", ".join("?" for _ in SUSPICIOUS_EVENT_TYPES)
        with self.db.connection() as conn:
            suspicious_events_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM security_logs WHERE event_type IN ({placeholders});",
                SUSPICIOUS_EVENT_TYPES,
            ).fetchone()
            recent_suspicious_rows = conn.execute(
                f"""
                SELECT id, event_type, severity, status, device_id, reason, source_ip, log_hmac, created_at
                FROM security_logs
                WHERE event_type IN ({placeholders})
                ORDER BY id DESC LIMIT 8;
                """,
                SUSPICIOUS_EVENT_TYPES,
            ).fetchall()
            admin_count = int(
                conn.execute("SELECT COUNT(*) AS cnt FROM admin_accounts WHERE is_active = 1;").fetchone()["cnt"]
            )
            dev_counts = conn.execute(
                """
                SELECT COUNT(*) AS total_devices,
                       SUM(CASE WHEN is_active = 0 THEN 1 ELSE 0 END) AS quarantined_devices
                FROM devices;
                """
            ).fetchone()

        return {
            "total_registered_users": total_users,
            "active_accounts": active_accounts,
            "temp_locked_accounts": temp_locked_accounts,
            "admin_blocked_accounts": admin_blocked_accounts,
            "suspicious_accounts": suspicious_accounts,
            "suspicious_events_total": int(suspicious_events_row["cnt"]) if suspicious_events_row else 0,
            "active_administrators": admin_count,
            "total_devices": int(dev_counts["total_devices"] or 0) if dev_counts else 0,
            "quarantined_devices": int(dev_counts["quarantined_devices"] or 0) if dev_counts else 0,
            "recent_suspicious_activities": [self._format_security_log(dict(r)) for r in recent_suspicious_rows],
        }

    def _format_security_log(self, row: dict[str, Any]) -> dict[str, Any]:
        verified = verify_log_hmac(self.master_key, {
            "event_type": row.get("event_type"),
            "severity": row.get("severity"),
            "status": row.get("status"),
            "device_id": row.get("device_id"),
            "seq_num": row.get("seq_num"),
            "reason": row.get("reason"),
            "created_at": row.get("created_at"),
            "log_hmac": row.get("log_hmac"),
        })
        return {
            "id": int(row["id"]),
            "event_type": row["event_type"],
            "severity": row["severity"],
            "status": row["status"],
            "target": row.get("device_id"),
            "reason": row["reason"],
            "source_ip": row.get("source_ip"),
            "created_at": row["created_at"],
            "integrity_verified": bool(verified),
        }

    def _format_audit_log(self, row: dict[str, Any]) -> dict[str, Any]:
        verified = verify_admin_audit_hmac(self._audit_hmac_key, row)
        return {
            "id": int(row["id"]),
            "admin_username": row["admin_username"],
            "target_username": row.get("target_username"),
            "action": row["action"],
            "reason": row["reason"],
            "source_ip": row.get("source_ip"),
            "created_at": row["created_at"],
            "integrity_verified": bool(verified),
        }

    def list_security_activity_logs(
        self,
        limit: int = 100,
        event_type: str = "",
        query: str = "",
        include_telemetry: bool = False,
    ) -> dict[str, Any]:
        """Return security activity logs (Section E) with cryptographic integrity verification."""
        clauses: list[str] = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip().upper())
        elif not include_telemetry:
            placeholders = ", ".join("?" for _ in ADMIN_SECURITY_EVENT_TYPES)
            clauses.append(f"event_type IN ({placeholders})")
            params.extend(ADMIN_SECURITY_EVENT_TYPES)

        if query:
            q_like = f"%{query.strip()}%"
            clauses.append("(reason LIKE ? OR device_id LIKE ? OR event_type LIKE ? OR COALESCE(source_ip, '') LIKE ?)")
            params.extend([q_like, q_like, q_like, q_like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, event_type, severity, status, device_id, seq_num, reason, source_ip, log_hmac, created_at
            FROM security_logs
            {where_sql}
            ORDER BY id DESC LIMIT ?;
        """
        params.append(limit)
        with self.db.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        formatted = [self._format_security_log(dict(r)) for r in rows]
        tampered = sum(1 for item in formatted if not item["integrity_verified"])
        return {
            "logs": formatted,
            "count": len(formatted),
            "tampered_count": tampered,
            "all_verified": tampered == 0,
        }

    def list_admin_audit_logs(self, limit: int = 100, query: str = "") -> dict[str, Any]:
        """Return administrative audit logs (Section F) with independent HMAC verification."""
        params: list[Any] = []
        where_sql = ""
        if query:
            q_like = f"%{query.strip()}%"
            where_sql = "WHERE admin_username LIKE ? OR COALESCE(target_username, '') LIKE ? OR action LIKE ? OR reason LIKE ?"
            params.extend([q_like, q_like, q_like, q_like])
        params.append(limit)

        with self.db.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT id, admin_username, target_username, action, reason, source_ip, log_hmac, created_at
                FROM admin_audit_logs
                {where_sql}
                ORDER BY id DESC LIMIT ?;
                """,
                tuple(params),
            ).fetchall()

        formatted = [self._format_audit_log(dict(r)) for r in rows]
        tampered = sum(1 for item in formatted if not item["integrity_verified"])
        return {
            "logs": formatted,
            "count": len(formatted),
            "tampered_count": tampered,
            "all_verified": tampered == 0,
        }
