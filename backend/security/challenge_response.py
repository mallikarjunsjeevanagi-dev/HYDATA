"""Fresh one-use challenge-response device authentication for TrustMesh."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
import sqlite3
from typing import Any, Optional

from backend.database import DatabaseManager
from backend.security.integrity import MalformedDataError, parse_iso_timestamp

CHALLENGE_DOMAIN = b"TrustMesh/ChallengeProof/v1"
DEFAULT_CHALLENGE_TTL_SECONDS = 60
DEFAULT_MAX_OUTSTANDING_CHALLENGES = 5
DEFAULT_CHALLENGE_RATE_LIMIT_COUNT = 15
DEFAULT_CHALLENGE_RATE_LIMIT_WINDOW_SECONDS = 60
DEFAULT_CHALLENGE_RETENTION_SECONDS = 3600


class ChallengeError(Exception):
    """Raised when challenge issuance, validation, or consumption fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ChallengeRecord:
    """Stored server-side authentication challenge bound to a device epoch and nonce."""

    challenge_id: bytes
    device_id: str
    key_epoch_id: bytes
    server_nonce: bytes
    encryption_nonce: bytes
    issued_at: str
    expires_at: str
    last_seq_snapshot: int
    state: str
    consumed_at: Optional[str] = None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "ChallengeRecord":
        return cls(
            challenge_id=bytes(row["challenge_id"]),
            device_id=str(row["device_id"]),
            key_epoch_id=bytes(row["key_epoch_id"]),
            server_nonce=bytes(row["server_nonce"]),
            encryption_nonce=bytes(row["encryption_nonce"]),
            issued_at=str(row["issued_at"]),
            expires_at=str(row["expires_at"]),
            last_seq_snapshot=int(row["last_seq_snapshot"]),
            state=str(row["state"]),
            consumed_at=row["consumed_at"],
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize challenge parameters for the requesting device (no secret keys)."""
        import base64

        return {
            "challenge_id": self.challenge_id.hex(),
            "device_id": self.device_id,
            "key_epoch_id": self.key_epoch_id.hex(),
            "server_nonce": base64.b64encode(self.server_nonce).decode("ascii"),
            "encryption_nonce": base64.b64encode(self.encryption_nonce).decode("ascii"),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "last_seq_snapshot": self.last_seq_snapshot,
        }


def _lp(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def parse_challenge_id(challenge_id_hex: Any) -> bytes:
    """Parse a 16-byte hex challenge identifier."""
    if not isinstance(challenge_id_hex, str) or len(challenge_id_hex.strip()) != 32:
        raise ChallengeError("INVALID_CHALLENGE_ID", "challenge_id must be a 32-char hex string.")
    try:
        raw = bytes.fromhex(challenge_id_hex.strip())
    except ValueError as exc:
        raise ChallengeError("INVALID_CHALLENGE_ID", "challenge_id must be valid hexadecimal.") from exc
    if len(raw) != 16:
        raise ChallengeError("INVALID_CHALLENGE_ID", "challenge_id must decode to 16 bytes.")
    return raw


def compute_challenge_proof(
    k_auth: bytes,
    device_id: str,
    challenge_id: bytes,
    server_nonce: bytes,
    key_epoch_id: bytes,
    seq_num: int,
) -> str:
    """Compute canonical HMAC-SHA256 challenge proof binding device identity and sequence."""
    if len(k_auth) != 32:
        raise ValueError("k_auth must be 32 bytes.")
    if len(challenge_id) != 16:
        raise ValueError("challenge_id must be 16 bytes.")
    if len(server_nonce) != 32:
        raise ValueError("server_nonce must be 32 bytes.")
    if len(key_epoch_id) != 16:
        raise ValueError("key_epoch_id must be 16 bytes.")
    if isinstance(seq_num, bool) or not isinstance(seq_num, int) or seq_num < 1:
        raise ValueError("seq_num must be a positive integer >= 1.")

    message = b"".join(
        [
            CHALLENGE_DOMAIN,
            _lp(device_id.encode("utf-8")),
            challenge_id,
            server_nonce,
            key_epoch_id,
            seq_num.to_bytes(8, "big"),
        ]
    )
    return hmac.new(k_auth, message, hashlib.sha256).hexdigest()


def verify_challenge_proof(
    k_auth: bytes,
    provided_proof: Any,
    device_id: str,
    challenge: ChallengeRecord,
    seq_num: int,
) -> bool:
    """Verify a device's challenge proof in constant time."""
    if not isinstance(provided_proof, str) or not provided_proof:
        return False
    expected = compute_challenge_proof(
        k_auth=k_auth,
        device_id=device_id,
        challenge_id=challenge.challenge_id,
        server_nonce=challenge.server_nonce,
        key_epoch_id=challenge.key_epoch_id,
        seq_num=seq_num,
    )
    return hmac.compare_digest(expected, provided_proof.strip().lower())


def _expire_and_cleanup_in_transaction(
    conn: sqlite3.Connection,
    device_id: Optional[str],
    now_dt: datetime,
    retention_seconds: int,
    rate_limit_window_seconds: int,
) -> tuple[int, int]:
    """Expire stale ISSUED challenges and purge old terminal challenges safely.

    Cleanup never alters `device_nonce_state`, preserving durable nonce monotonicity.
    """
    now_iso = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    effective_retention = max(int(retention_seconds), int(rate_limit_window_seconds))
    cutoff_iso = (
        (now_dt - timedelta(seconds=effective_retention))
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )

    if device_id is not None:
        exp_cur = conn.execute(
            """
            UPDATE auth_challenges
            SET state = 'EXPIRED'
            WHERE device_id = ? AND state = 'ISSUED' AND expires_at <= ?;
            """,
            (device_id, now_iso),
        )
        del_cur = conn.execute(
            """
            DELETE FROM auth_challenges
            WHERE device_id = ?
              AND state IN ('EXPIRED', 'CONSUMED')
              AND issued_at < ?;
            """,
            (device_id, cutoff_iso),
        )
    else:
        exp_cur = conn.execute(
            """
            UPDATE auth_challenges
            SET state = 'EXPIRED'
            WHERE state = 'ISSUED' AND expires_at <= ?;
            """,
            (now_iso,),
        )
        del_cur = conn.execute(
            """
            DELETE FROM auth_challenges
            WHERE state IN ('EXPIRED', 'CONSUMED')
              AND issued_at < ?;
            """,
            (cutoff_iso,),
        )
    return exp_cur.rowcount, del_cur.rowcount


def cleanup_expired_challenges(
    db: DatabaseManager,
    retention_seconds: int = DEFAULT_CHALLENGE_RETENTION_SECONDS,
    rate_limit_window_seconds: int = DEFAULT_CHALLENGE_RATE_LIMIT_WINDOW_SECONDS,
    now_utc: Optional[datetime] = None,
) -> tuple[int, int]:
    """Expire stale challenges and prune old terminal records across all devices."""
    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    with db.transaction() as conn:
        return _expire_and_cleanup_in_transaction(
            conn=conn,
            device_id=None,
            now_dt=now_dt,
            retention_seconds=retention_seconds,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )


def issue_challenge(
    db: DatabaseManager,
    device_id: str,
    ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
    now_utc: Optional[datetime] = None,
    max_outstanding: int = DEFAULT_MAX_OUTSTANDING_CHALLENGES,
    rate_limit_count: int = DEFAULT_CHALLENGE_RATE_LIMIT_COUNT,
    rate_limit_window_seconds: int = DEFAULT_CHALLENGE_RATE_LIMIT_WINDOW_SECONDS,
    retention_seconds: int = DEFAULT_CHALLENGE_RETENTION_SECONDS,
) -> ChallengeRecord:
    """Issue and persist a fresh one-use challenge and reserved GCM encryption nonce."""
    if ttl_seconds < 1 or ttl_seconds > 3600:
        raise ValueError("ttl_seconds must be between 1 and 3600.")

    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_dt = now_dt + timedelta(seconds=ttl_seconds)
    issued_at = now_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    expires_at = expires_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    window_start_iso = (
        (now_dt - timedelta(seconds=rate_limit_window_seconds))
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )

    challenge_id = secrets.token_bytes(16)
    server_nonce = secrets.token_bytes(32)

    with db.transaction() as conn:
        dev_row = conn.execute(
            """
            SELECT device_id, key_epoch_id, last_seq_num, is_active
            FROM devices
            WHERE device_id = ?;
            """,
            (device_id,),
        ).fetchone()
        if dev_row is None:
            raise ChallengeError(
                "UNREGISTERED_DEVICE",
                f"Cannot issue challenge for unregistered device '{device_id}'.",
            )
        if not bool(dev_row["is_active"]):
            raise ChallengeError(
                "DEACTIVATED_DEVICE",
                f"Cannot issue challenge for deactivated device '{device_id}'.",
            )

        _expire_and_cleanup_in_transaction(
            conn=conn,
            device_id=device_id,
            now_dt=now_dt,
            retention_seconds=retention_seconds,
            rate_limit_window_seconds=rate_limit_window_seconds,
        )

        outstanding_count = int(
            conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM auth_challenges
                WHERE device_id = ? AND state = 'ISSUED';
                """,
                (device_id,),
            ).fetchone()["cnt"]
        )
        if outstanding_count >= max_outstanding:
            raise ChallengeError(
                "CHALLENGE_LIMIT_EXCEEDED",
                f"Too many outstanding unconsumed challenges for '{device_id}' (limit={max_outstanding}).",
            )

        recent_count = int(
            conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM auth_challenges
                WHERE device_id = ? AND issued_at >= ?;
                """,
                (device_id, window_start_iso),
            ).fetchone()["cnt"]
        )
        if recent_count >= rate_limit_count:
            raise ChallengeError(
                "RATE_LIMIT_EXCEEDED",
                f"Challenge issuance rate limit exceeded for '{device_id}' ({rate_limit_count}/{rate_limit_window_seconds}s).",
            )

        key_epoch_id = bytes(dev_row["key_epoch_id"])
        last_seq_snapshot = int(dev_row["last_seq_num"])
        encryption_nonce = db.reserve_gcm_nonce_in_transaction(
            conn, device_id=device_id, key_epoch_id=key_epoch_id
        )

        conn.execute(
            """
            INSERT INTO auth_challenges (
                challenge_id, device_id, key_epoch_id, server_nonce, encryption_nonce,
                issued_at, expires_at, last_seq_snapshot, state, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ISSUED', ?);
            """,
            (
                challenge_id,
                device_id,
                key_epoch_id,
                server_nonce,
                encryption_nonce,
                issued_at,
                expires_at,
                last_seq_snapshot,
                issued_at,
            ),
        )

    return ChallengeRecord(
        challenge_id=challenge_id,
        device_id=device_id,
        key_epoch_id=key_epoch_id,
        server_nonce=server_nonce,
        encryption_nonce=encryption_nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        last_seq_snapshot=last_seq_snapshot,
        state="ISSUED",
    )


def load_and_validate_challenge(
    db: DatabaseManager,
    challenge_id_hex: Any,
    device_id: str,
    device_epoch_id: bytes,
    seq_num: int,
    k_auth: bytes,
    provided_proof: Any,
    now_utc: Optional[datetime] = None,
) -> ChallengeRecord:
    """Validate challenge ownership, state, expiry, sequence binding, and auth proof."""
    challenge_id = parse_challenge_id(challenge_id_hex)

    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM auth_challenges WHERE challenge_id = ?;",
            (challenge_id,),
        ).fetchone()

    if row is None:
        raise ChallengeError("CHALLENGE_NOT_FOUND", "Unknown authentication challenge ID.")

    challenge = ChallengeRecord.from_row(row)
    if challenge.device_id != device_id:
        raise ChallengeError(
            "CHALLENGE_DEVICE_MISMATCH",
            f"Challenge is bound to another device, not '{device_id}'.",
        )
    if challenge.key_epoch_id != device_epoch_id:
        raise ChallengeError(
            "CHALLENGE_EPOCH_MISMATCH",
            "Challenge belongs to a retired device key epoch.",
        )
    if challenge.state == "CONSUMED":
        raise ChallengeError(
            "CHALLENGE_REUSED",
            "Authentication challenge has already been consumed.",
        )
    if challenge.state == "EXPIRED":
        raise ChallengeError("CHALLENGE_EXPIRED", "Authentication challenge has expired.")

    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        expires_dt = parse_iso_timestamp(challenge.expires_at)
    except MalformedDataError as exc:
        raise ChallengeError("CHALLENGE_INVALID", str(exc)) from exc

    if now_dt > expires_dt:
        with db.transaction() as conn:
            conn.execute(
                """
                UPDATE auth_challenges
                SET state = 'EXPIRED'
                WHERE challenge_id = ? AND state = 'ISSUED';
                """,
                (challenge_id,),
            )
        raise ChallengeError("CHALLENGE_EXPIRED", "Authentication challenge has expired.")

    if not verify_challenge_proof(
        k_auth=k_auth,
        provided_proof=provided_proof,
        device_id=device_id,
        challenge=challenge,
        seq_num=seq_num,
    ):
        raise ChallengeError(
            "INVALID_AUTH_PROOF",
            "Device challenge-response proof verification failed.",
        )

    if seq_num <= challenge.last_seq_snapshot:
        raise ChallengeError(
            "REPLAY_ATTACK",
            (
                f"Sequence number {seq_num} does not advance past challenge snapshot "
                f"{challenge.last_seq_snapshot}."
            ),
        )

    return challenge


def consume_challenge_in_transaction(
    conn: sqlite3.Connection,
    challenge_id: bytes,
    device_id: str,
    consumed_at: str,
) -> None:
    """Atomically transition an ISSUED challenge to CONSUMED inside an open transaction."""
    cursor = conn.execute(
        """
        UPDATE auth_challenges
        SET state = 'CONSUMED', consumed_at = ?
        WHERE challenge_id = ? AND device_id = ? AND state = 'ISSUED';
        """,
        (consumed_at, challenge_id, device_id),
    )
    if cursor.rowcount != 1:
        raise ChallengeError(
            "CHALLENGE_REUSED",
            "Challenge could not be consumed atomically (already consumed or expired).",
        )
