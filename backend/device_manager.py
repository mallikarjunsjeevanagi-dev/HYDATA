"""Device lifecycle management and secure telemetry gateway logic for TrustMesh."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import secrets
import sqlite3
import time
from typing import Any, Optional

from backend.database import DatabaseManager
from backend.models import DeviceRecord, SecurityLogRecord, SensorReadingRecord
from backend.security.authentication import (
    generate_auth_token,
    hash_auth_token,
    verify_auth_token,
)
from backend.security.bound_integrity import (
    BoundIntegrityError,
    verify_bound_integrity_from_encoded,
)
from backend.security.challenge_response import (
    ChallengeError,
    consume_challenge_in_transaction,
    issue_challenge,
    load_and_validate_challenge,
)
from backend.security.encryption import (
    DecryptionError,
    build_aad,
    build_v2_aad,
    decrypt_payload,
    encode_key_b64,
    generate_device_key,
    unwrap_device_key,
    wrap_device_key,
)
from backend.security.integrity import (
    MalformedDataError,
    compute_log_hmac,
    parse_iso_timestamp,
    validate_device_registration,
    validate_envelope,
    validate_sensor_payload,
    validate_v2_envelope,
)
from backend.security.key_derivation import derive_device_keys
from backend.security.replay_detection import check_replay
from backend.security.threat_detection import (
    classify_event_severity,
    evaluate_reading_anomaly,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def verification_result(
    device_id: Optional[str] = None,
    sensor_type: Optional[str] = None,
    decision: str = "REJECTED",
    authentication: str = "NOT_REACHED",
    encryption: str = "NOT_REACHED",
    integrity: str = "NOT_REACHED",
    replay: str = "NOT_REACHED",
    data_validation: str = "NOT_REACHED",
    rejection_reason: Optional[str] = None,
    failure_layer: Optional[str] = None,
    stored_in_trusted_db: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    """Build a consistent, frontend-safe security verification response."""
    inferred_layer = failure_layer
    if inferred_layer is None and decision != "ACCEPTED":
        for name, state in (
            ("authentication", authentication),
            ("replay_protection", replay),
            ("integrity", integrity),
            ("encryption", encryption),
            ("data_validation", data_validation),
        ):
            if state == "FAIL":
                inferred_layer = name
                break

    result = {
        "device_id": device_id,
        "sensor_type": sensor_type,
        "gateway_decision": decision,
        "authentication": authentication,
        "encryption": encryption,
        "integrity": integrity,
        "replay_protection": replay,
        "data_validation": data_validation,
        "failure_layer": inferred_layer,
        "stored_in_trusted_db": stored_in_trusted_db,
        "rejection_reason": rejection_reason,
    }
    result.update(extra)
    return result


class DeviceAlreadyExistsError(Exception):
    """Raised when registering a device_id that already exists."""


class DeviceManager:
    """Coordinates device registry, cryptographic verification, and security logging."""

    def __init__(
        self,
        db: DatabaseManager,
        master_key: bytes,
        sensor_specs: dict[str, dict[str, Any]],
        enable_anomaly_detection: bool = True,
        max_outstanding_challenges: int = 5,
        challenge_rate_limit_count: int = 15,
        challenge_rate_limit_window_seconds: int = 60,
        challenge_retention_seconds: int = 3600,
    ) -> None:
        self.db = db
        self.master_key = master_key
        self.sensor_specs = sensor_specs
        self.enable_anomaly_detection = enable_anomaly_detection
        self.max_outstanding_challenges = max_outstanding_challenges
        self.challenge_rate_limit_count = challenge_rate_limit_count
        self.challenge_rate_limit_window_seconds = challenge_rate_limit_window_seconds
        self.challenge_retention_seconds = challenge_retention_seconds

    def _insert_security_log(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        status: str,
        reason: str,
        device_id: Optional[str] = None,
        seq_num: Optional[int] = None,
        source_ip: Optional[str] = None,
        processing_time_ms: float = 0.0,
        severity: Optional[str] = None,
    ) -> dict[str, Any]:
        """Insert a tamper-evident security log entry inside an open connection."""
        created_at = utc_now_iso()
        sev = severity or classify_event_severity(event_type)
        log_hmac = compute_log_hmac(
            master_key=self.master_key,
            event_type=event_type,
            severity=sev,
            status=status,
            device_id=device_id,
            seq_num=seq_num,
            reason=reason,
            created_at=created_at,
        )
        cursor = conn.execute(
            """
            INSERT INTO security_logs (
                event_type, severity, status, device_id, seq_num,
                reason, source_ip, processing_time_ms, log_hmac, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                event_type,
                sev,
                status,
                device_id,
                seq_num,
                reason,
                source_ip,
                round(processing_time_ms, 3),
                log_hmac,
                created_at,
            ),
        )
        return {
            "id": cursor.lastrowid,
            "event_type": event_type,
            "severity": sev,
            "status": status,
            "device_id": device_id,
            "seq_num": seq_num,
            "reason": reason,
            "created_at": created_at,
        }

    def log_security_event(
        self,
        event_type: str,
        status: str,
        reason: str,
        device_id: Optional[str] = None,
        seq_num: Optional[int] = None,
        source_ip: Optional[str] = None,
        processing_time_ms: float = 0.0,
        severity: Optional[str] = None,
    ) -> dict[str, Any]:
        """Write a security log event in its own transaction."""
        with self.db.transaction() as conn:
            return self._insert_security_log(
                conn=conn,
                event_type=event_type,
                status=status,
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=processing_time_ms,
                severity=severity,
            )

    def register_device(
        self,
        payload: Any,
        source_ip: Optional[str] = None,
        allow_reprovision: bool = False,
    ) -> dict[str, Any]:
        """Register an IoT device and return one-time provisioned credentials."""
        clean = validate_device_registration(payload)
        device_id = clean["device_id"]
        device_key = generate_device_key()
        auth_token = generate_auth_token()

        auth_token_hash = hash_auth_token(auth_token, self.master_key)
        encrypted_device_key = wrap_device_key(device_key, self.master_key, device_id)
        key_epoch_id = secrets.token_bytes(16)
        now = utc_now_iso()

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id FROM devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()

            if existing and not allow_reprovision:
                raise DeviceAlreadyExistsError(
                    f"Device '{device_id}' is already registered."
                )

            if existing and allow_reprovision:
                conn.execute(
                    "DELETE FROM auth_challenges WHERE device_id = ?;",
                    (device_id,),
                )
                conn.execute(
                    "DELETE FROM device_nonce_state WHERE device_id = ?;",
                    (device_id,),
                )
                conn.execute(
                    """
                    UPDATE devices
                    SET device_name = ?, device_type = ?, location = ?,
                        auth_token_hash = ?, encrypted_device_key = ?,
                        key_epoch_id = ?, last_seq_num = 0, is_active = 1
                    WHERE device_id = ?;
                    """,
                    (
                        clean["device_name"],
                        clean["device_type"],
                        clean["location"],
                        auth_token_hash,
                        encrypted_device_key,
                        key_epoch_id,
                        device_id,
                    ),
                )
                self.db.create_nonce_state_in_transaction(
                    conn, device_id=device_id, key_epoch_id=key_epoch_id
                )
                reason = f"Device '{device_id}' credentials reprovisioned."
            else:
                conn.execute(
                    """
                    INSERT INTO devices (
                        device_id, device_name, device_type, location,
                        auth_token_hash, encrypted_device_key,
                        key_epoch_id, last_seq_num, is_active, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, ?);
                    """,
                    (
                        device_id,
                        clean["device_name"],
                        clean["device_type"],
                        clean["location"],
                        auth_token_hash,
                        encrypted_device_key,
                        key_epoch_id,
                        now,
                    ),
                )
                self.db.create_nonce_state_in_transaction(
                    conn, device_id=device_id, key_epoch_id=key_epoch_id
                )
                reason = f"Registered new {clean['device_type']} device '{device_id}'."

            self._insert_security_log(
                conn=conn,
                event_type="DEVICE_REGISTERED",
                status="INFO",
                reason=reason,
                device_id=device_id,
                source_ip=source_ip,
            )

        return {
            "device": {
                "device_id": device_id,
                "device_name": clean["device_name"],
                "device_type": clean["device_type"],
                "location": clean["location"],
                "last_seq_num": 0,
                "is_active": True,
                "created_at": now,
            },
            "credentials": {
                "device_key_b64": encode_key_b64(device_key),
                "auth_token": auth_token,
                "key_epoch_id": key_epoch_id.hex(),
                "note": "Store these credentials on the device. They are never shown again.",
            },
        }

    def get_device_internal(self, device_id: str) -> Optional[DeviceRecord]:
        """Fetch full internal device record (never serialize directly to API)."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?;",
                (device_id,),
            ).fetchone()
            if not row:
                return None
            return DeviceRecord.from_row(row)

    def list_devices(self) -> list[dict[str, Any]]:
        """List all registered devices without exposing secrets."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT d.*, COUNT(r.id) AS reading_count
                FROM devices d
                LEFT JOIN sensor_readings r ON r.device_id = d.device_id
                GROUP BY d.id
                ORDER BY d.created_at ASC, d.device_id ASC;
                """
            ).fetchall()
        return [
            DeviceRecord.from_row(row, reading_count=int(row["reading_count"])).to_public_dict()
            for row in rows
        ]

    def issue_auth_challenge(
        self,
        device_id: str,
        ttl_seconds: int = 60,
        source_ip: Optional[str] = None,
        auth_token: Optional[str] = None,
        require_device_auth: bool = False,
    ) -> dict[str, Any]:
        """Issue a fresh one-use challenge and reserved nonce for a registered device."""
        if require_device_auth:
            device = self.get_device_internal(device_id)
            if not device:
                self.log_security_event(
                    event_type="UNREGISTERED_DEVICE",
                    status="REJECTED",
                    reason=f"Challenge request rejected for unregistered device '{device_id}'.",
                    device_id=device_id,
                    source_ip=source_ip,
                )
                raise ChallengeError(
                    "UNREGISTERED_DEVICE",
                    f"Cannot issue challenge for unregistered device '{device_id}'.",
                )
            if not device.is_active:
                raise ChallengeError(
                    "DEACTIVATED_DEVICE",
                    f"Cannot issue challenge for deactivated device '{device_id}'.",
                )
            if not auth_token or not verify_auth_token(
                auth_token, device.auth_token_hash, self.master_key
            ):
                self.log_security_event(
                    event_type="INVALID_AUTHENTICATION",
                    status="REJECTED",
                    reason=f"Challenge request authentication failed for '{device_id}'.",
                    device_id=device_id,
                    source_ip=source_ip,
                )
                raise ChallengeError(
                    "INVALID_AUTHENTICATION",
                    f"Device authentication required before issuing challenge for '{device_id}'.",
                )

        challenge = issue_challenge(
            self.db,
            device_id=device_id,
            ttl_seconds=ttl_seconds,
            max_outstanding=self.max_outstanding_challenges,
            rate_limit_count=self.challenge_rate_limit_count,
            rate_limit_window_seconds=self.challenge_rate_limit_window_seconds,
            retention_seconds=self.challenge_retention_seconds,
        )
        self.log_security_event(
            event_type="CHALLENGE_ISSUED",
            status="INFO",
            reason=(
                f"Issued one-use auth challenge {challenge.challenge_id.hex()[:12]}... "
                f"for '{device_id}'."
            ),
            device_id=device_id,
            source_ip=source_ip,
        )
        return challenge.to_public_dict()

    def rotate_device_key(
        self,
        device_id: str,
        source_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Rotate a device's master key, epoch ID, nonce state, and auth token."""
        existing = self.get_device_internal(device_id)
        if not existing:
            raise LookupError(f"Device '{device_id}' is not registered.")

        new_device_key = generate_device_key()
        new_auth_token = generate_auth_token()
        new_epoch_id = secrets.token_bytes(16)
        auth_token_hash = hash_auth_token(new_auth_token, self.master_key)
        encrypted_device_key = wrap_device_key(new_device_key, self.master_key, device_id)

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE auth_challenges
                SET state = 'EXPIRED'
                WHERE device_id = ? AND state = 'ISSUED';
                """,
                (device_id,),
            )
            conn.execute(
                """
                UPDATE devices
                SET auth_token_hash = ?, encrypted_device_key = ?, key_epoch_id = ?
                WHERE device_id = ?;
                """,
                (auth_token_hash, encrypted_device_key, new_epoch_id, device_id),
            )
            self.db.create_nonce_state_in_transaction(
                conn, device_id=device_id, key_epoch_id=new_epoch_id
            )
            self._insert_security_log(
                conn=conn,
                event_type="KEY_ROTATED",
                status="INFO",
                reason=f"Rotated key epoch ({new_epoch_id.hex()[:12]}...) for '{device_id}'.",
                device_id=device_id,
                source_ip=source_ip,
            )

        return {
            "device_id": device_id,
            "key_epoch_id": new_epoch_id.hex(),
            "credentials": {
                "device_key_b64": encode_key_b64(new_device_key),
                "auth_token": new_auth_token,
                "key_epoch_id": new_epoch_id.hex(),
                "note": "Store these rotated credentials on the device. They are never shown again.",
            },
        }

    def _consume_challenge_best_effort(
        self, challenge_id: bytes, device_id: str
    ) -> None:
        """Retire a verified one-use challenge after a downstream packet failure."""
        try:
            with self.db.transaction() as conn:
                consume_challenge_in_transaction(
                    conn=conn,
                    challenge_id=challenge_id,
                    device_id=device_id,
                    consumed_at=utc_now_iso(),
                )
        except ChallengeError:
            pass

    def process_sensor_message(
        self,
        raw_payload: Any,
        header_auth_token: Optional[str] = None,
        source_ip: Optional[str] = None,
        raw_byte_length: Optional[int] = None,
    ) -> tuple[int, dict[str, Any]]:
        """Dispatch v2 (challenge-response + bound-integrity + AES-GCM) or legacy v1 packets."""
        if isinstance(raw_payload, dict) and (
            raw_payload.get("protocol_version") == "v2"
            or any(k in raw_payload for k in ("challenge_id", "auth_proof", "integrity_mac"))
        ):
            return self._process_v2_sensor_message(
                raw_payload=raw_payload,
                source_ip=source_ip,
                raw_byte_length=raw_byte_length,
            )
        return self._process_v1_sensor_message(
            raw_payload=raw_payload,
            header_auth_token=header_auth_token,
            source_ip=source_ip,
            raw_byte_length=raw_byte_length,
        )

    def _process_v2_sensor_message(
        self,
        raw_payload: Any,
        source_ip: Optional[str] = None,
        raw_byte_length: Optional[int] = None,
    ) -> tuple[int, dict[str, Any]]:
        """Verify v2 telemetry across Authentication, Replay, Bound Integrity, Encryption, and Schema."""
        import base64

        started = time.perf_counter()
        payload_bytes = raw_byte_length
        if payload_bytes is None:
            try:
                payload_bytes = len(json.dumps(raw_payload).encode("utf-8"))
            except Exception:
                payload_bytes = 0

        def elapsed_ms() -> float:
            return (time.perf_counter() - started) * 1000.0

        # 1. v2 Envelope structural validation
        try:
            envelope = validate_v2_envelope(raw_payload)
        except MalformedDataError as exc:
            ms = elapsed_ms()
            dev_id = raw_payload.get("device_id") if isinstance(raw_payload, dict) else None
            seq = raw_payload.get("seq_num") if isinstance(raw_payload, dict) and isinstance(raw_payload.get("seq_num"), int) else None
            self.log_security_event(
                event_type="MALFORMED_DATA",
                status="REJECTED",
                reason=str(exc),
                device_id=dev_id if isinstance(dev_id, str) else None,
                seq_num=seq,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "MALFORMED_DATA",
                "message": str(exc),
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=dev_id if isinstance(dev_id, str) else None,
                    authentication="NOT_REACHED",
                    encryption="NOT_REACHED",
                    integrity="NOT_REACHED",
                    replay="NOT_REACHED",
                    data_validation="FAIL",
                    failure_layer="envelope_validation",
                    stored_in_trusted_db=False,
                    rejection_reason=str(exc),
                ),
            }

        device_id = envelope["device_id"]
        sensor_type = envelope["sensor_type"]
        seq_num = envelope["seq_num"]
        timestamp = envelope["timestamp"]

        # 2. Device registration lookup
        device = self.get_device_internal(device_id)
        if not device or not device.is_active:
            ms = elapsed_ms()
            reason = (
                f"Rejected v2 telemetry from unregistered device '{device_id}'."
                if not device
                else f"Rejected v2 telemetry from deactivated device '{device_id}'."
            )
            self.log_security_event(
                event_type="UNREGISTERED_DEVICE",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 403, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "UNREGISTERED_DEVICE",
                "message": reason,
                "device_id": device_id,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="FAIL",
                    failure_layer="authentication",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        # Derive HKDF subkeys in memory only
        device_key = unwrap_device_key(device.encrypted_device_key, self.master_key, device_id)
        keys = derive_device_keys(device_key, device_id, device.key_epoch_id)

        # 3. Layer 1 — Challenge-response authentication
        try:
            challenge = load_and_validate_challenge(
                db=self.db,
                challenge_id_hex=envelope["challenge_id"],
                device_id=device_id,
                device_epoch_id=device.key_epoch_id,
                seq_num=seq_num,
                k_auth=keys.k_auth,
                provided_proof=envelope["auth_proof"],
            )
        except ChallengeError as exc:
            ms = elapsed_ms()
            if exc.code == "REPLAY_ATTACK":
                self.log_security_event(
                    event_type="REPLAY_ATTACK",
                    status="REJECTED",
                    reason=str(exc),
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )
                return 409, {
                    "accepted": False,
                    "protocol_version": "v2",
                    "error_code": "REPLAY_ATTACK",
                    "message": str(exc),
                    "device_id": device_id,
                    "seq_num": seq_num,
                    "processing_time_ms": round(ms, 3),
                    **verification_result(
                        device_id=device_id,
                        sensor_type=sensor_type,
                        authentication="PASS",
                        replay="FAIL",
                        failure_layer="replay_protection",
                        stored_in_trusted_db=False,
                        rejection_reason=str(exc),
                    ),
                }

            event_type = (
                exc.code
                if exc.code in ("CHALLENGE_EXPIRED", "CHALLENGE_REUSED", "INVALID_AUTH_PROOF")
                else "INVALID_AUTHENTICATION"
            )
            self.log_security_event(
                event_type=event_type,
                status="REJECTED",
                reason=str(exc),
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            http_status = 409 if exc.code == "CHALLENGE_REUSED" else 401
            return http_status, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": exc.code,
                "message": str(exc),
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="FAIL",
                    failure_layer="authentication",
                    stored_in_trusted_db=False,
                    rejection_reason=str(exc),
                ),
            }

        # 4. Timestamp freshness & monotonic replay protection
        try:
            packet_time = parse_iso_timestamp(timestamp)
            age_seconds = abs((datetime.now(timezone.utc) - packet_time).total_seconds())
            if age_seconds > 300:
                ms = elapsed_ms()
                self._consume_challenge_best_effort(challenge.challenge_id, device_id)
                reason = f"Message freshness failed for '{device_id}': timestamp age is {int(age_seconds)} seconds."
                self.log_security_event(
                    event_type="STALE_MESSAGE",
                    status="REJECTED",
                    reason=reason,
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )
                return 409, {
                    "accepted": False,
                    "protocol_version": "v2",
                    "error_code": "STALE_MESSAGE",
                    "message": reason,
                    "device_id": device_id,
                    "seq_num": seq_num,
                    "processing_time_ms": round(ms, 3),
                    **verification_result(
                        device_id=device_id,
                        sensor_type=sensor_type,
                        authentication="PASS",
                        replay="FAIL",
                        failure_layer="replay_protection",
                        stored_in_trusted_db=False,
                        rejection_reason=reason,
                    ),
                }
        except MalformedDataError:
            pass

        replay = check_replay(seq_num, device.last_seq_num)
        if not replay.accepted:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            self.log_security_event(
                event_type="REPLAY_ATTACK",
                status="REJECTED",
                reason=replay.reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 409, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "REPLAY_ATTACK",
                "message": replay.reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "last_seq_num": device.last_seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="FAIL",
                    failure_layer="replay_protection",
                    stored_in_trusted_db=False,
                    rejection_reason=replay.reason,
                ),
            }

        # 5. Layer 3 — Canonical bound-message HMAC-SHA256 integrity (Encrypt-then-MAC)
        try:
            verify_bound_integrity_from_encoded(
                k_int=keys.k_int,
                provided_mac=envelope["integrity_mac"],
                device_id=device_id,
                sensor_type=sensor_type,
                seq_num=seq_num,
                timestamp=timestamp,
                challenge_id_bytes=challenge.challenge_id,
                nonce_b64=envelope["nonce"],
                ciphertext_b64=envelope["ciphertext"],
            )
        except BoundIntegrityError as exc:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            reason = f"Bound-message integrity check failed for '{device_id}' (seq={seq_num}): {exc}"
            self.log_security_event(
                event_type="INTEGRITY_FAILURE",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "INTEGRITY_FAILURE",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="PASS",
                    integrity="FAIL",
                    failure_layer="integrity",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        # 6. Layer 2 — AES-256-GCM decryption bound to reserved challenge nonce & v2 AAD
        expected_nonce_b64 = base64.b64encode(challenge.encryption_nonce).decode("ascii")
        if envelope["nonce"] != expected_nonce_b64:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            reason = f"Encryption nonce mismatch against issued challenge for '{device_id}'."
            self.log_security_event(
                event_type="DECRYPTION_FAILED",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "DECRYPTION_FAILED",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="PASS",
                    integrity="PASS",
                    encryption="FAIL",
                    failure_layer="encryption",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        try:
            aad = build_v2_aad(
                device_id=device_id,
                sensor_type=sensor_type,
                seq_num=seq_num,
                timestamp=timestamp,
                challenge_id_hex=challenge.challenge_id.hex(),
            )
            plaintext_bytes = decrypt_payload(
                envelope["nonce"],
                envelope["ciphertext"],
                keys.k_aes_gcm,
                associated_data=aad,
            )
        except DecryptionError as exc:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            reason = f"Authenticated decryption failed for '{device_id}' (seq={seq_num}): {exc}"
            self.log_security_event(
                event_type="DECRYPTION_FAILED",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "DECRYPTION_FAILED",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="PASS",
                    integrity="PASS",
                    encryption="FAIL",
                    failure_layer="encryption",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        # 7. Sensor payload schema and physical range validation
        if sensor_type != device.device_type:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            reason = (
                f"Envelope sensor_type '{sensor_type}' does not match registered device type "
                f"'{device.device_type}'."
            )
            self.log_security_event(
                event_type="MALFORMED_DATA",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "MALFORMED_DATA",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="PASS",
                    integrity="PASS",
                    encryption="PASS",
                    data_validation="FAIL",
                    failure_layer="data_validation",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        try:
            sensor_data = validate_sensor_payload(
                plaintext_bytes, device.device_type, self.sensor_specs
            )
        except MalformedDataError as exc:
            ms = elapsed_ms()
            self._consume_challenge_best_effort(challenge.challenge_id, device_id)
            reason = f"Malformed sensor payload from '{device_id}' (seq={seq_num}): {exc}"
            self.log_security_event(
                event_type="MALFORMED_DATA",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": "MALFORMED_DATA",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS",
                    replay="PASS",
                    integrity="PASS",
                    encryption="PASS",
                    data_validation="FAIL",
                    failure_layer="data_validation",
                    stored_in_trusted_db=False,
                    rejection_reason=reason,
                ),
            }

        anomaly = evaluate_reading_anomaly(
            device_type=device.device_type,
            value=sensor_data["value"],
            sensor_specs=self.sensor_specs,
            enabled=self.enable_anomaly_detection,
        )

        # 8. Atomic commit: consume challenge + update last_seq_num + store reading & logs
        received_at = utc_now_iso()
        ms = elapsed_ms()
        try:
            with self.db.transaction() as conn:
                consume_challenge_in_transaction(
                    conn=conn,
                    challenge_id=challenge.challenge_id,
                    device_id=device_id,
                    consumed_at=received_at,
                )
                update_cursor = conn.execute(
                    """
                    UPDATE devices
                    SET last_seq_num = ?, last_seen_at = ?
                    WHERE device_id = ? AND last_seq_num < ?;
                    """,
                    (seq_num, received_at, device_id, seq_num),
                )
                if update_cursor.rowcount == 0:
                    raise ChallengeError(
                        "REPLAY_ATTACK",
                        f"Concurrent replay detected for '{device_id}' seq_num={seq_num}.",
                    )

                reading_cursor = conn.execute(
                    """
                    INSERT INTO sensor_readings (
                        device_id, device_type, seq_num, metric_name, value, unit,
                        status, anomaly_flag, payload_bytes, processing_time_ms,
                        device_timestamp, received_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?, ?, ?, ?);
                    """,
                    (
                        device_id,
                        device.device_type,
                        seq_num,
                        sensor_data["metric_name"],
                        sensor_data["value"],
                        sensor_data["unit"],
                        1 if anomaly.is_anomalous else 0,
                        payload_bytes,
                        round(ms, 3),
                        timestamp,
                        received_at,
                    ),
                )

                self._insert_security_log(
                    conn=conn,
                    event_type="VERIFIED_MESSAGE",
                    status="VERIFIED",
                    reason=(
                        f"Verified v2 telemetry (challenge-response + bound integrity + authenticated encryption) "
                        f"from '{device_id}' (seq={seq_num}, {sensor_data['value']} {sensor_data['unit']})."
                    ),
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )

                if anomaly.is_anomalous:
                    self._insert_security_log(
                        conn=conn,
                        event_type="ANOMALY_WARNING",
                        status="ALERT",
                        reason=f"{anomaly.reason} (Note: packet passed crypto auth; verify sensor health.)",
                        device_id=device_id,
                        seq_num=seq_num,
                        source_ip=source_ip,
                        processing_time_ms=ms,
                    )
        except ChallengeError as exc:
            self.log_security_event(
                event_type=exc.code if exc.code == "REPLAY_ATTACK" else "CHALLENGE_REUSED",
                status="REJECTED",
                reason=str(exc),
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            is_replay = exc.code == "REPLAY_ATTACK"
            return 409, {
                "accepted": False,
                "protocol_version": "v2",
                "error_code": exc.code,
                "message": str(exc),
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    sensor_type=sensor_type,
                    authentication="PASS" if is_replay else "FAIL",
                    replay="FAIL" if is_replay else "NOT_REACHED",
                    failure_layer="replay_protection" if is_replay else "authentication",
                    stored_in_trusted_db=False,
                    rejection_reason=str(exc),
                ),
            }

        return 201, {
            "accepted": True,
            "protocol_version": "v2",
            "status": "VERIFIED",
            "sensor_type": device.device_type,
            **verification_result(
                device_id=device_id,
                sensor_type=device.device_type,
                decision="ACCEPTED",
                authentication="PASS",
                encryption="PASS",
                integrity="PASS",
                replay="PASS",
                data_validation="PASS",
                failure_layer=None,
                stored_in_trusted_db=True,
                rejection_reason=None,
            ),
            "reading": {
                "id": reading_cursor.lastrowid,
                "device_id": device_id,
                "device_type": device.device_type,
                "seq_num": seq_num,
                "metric_name": sensor_data["metric_name"],
                "value": sensor_data["value"],
                "unit": sensor_data["unit"],
                "anomaly_flag": anomaly.is_anomalous,
                "anomaly_note": anomaly.reason if anomaly.is_anomalous else None,
                "device_timestamp": timestamp,
                "received_at": received_at,
            },
            "processing_time_ms": round(ms, 3),
            "payload_bytes": payload_bytes,
        }

    def _process_v1_sensor_message(
        self,
        raw_payload: Any,
        header_auth_token: Optional[str] = None,
        source_ip: Optional[str] = None,
        raw_byte_length: Optional[int] = None,
    ) -> tuple[int, dict[str, Any]]:
        """Run the full security verification pipeline on an incoming sensor message.

        Verification order is chosen for security and resource efficiency:
        1. Envelope structural validation
        2. Registered & active device check
        3. Constant-time HMAC-SHA256 auth token verification
        4. Monotonic sequence-number replay detection (fast reject before decryption)
        5. AES-256-GCM decryption and AAD tag verification
        6. Inner JSON schema and physical bounds validation
        7. Optional post-decryption anomaly evaluation
        8. Atomic DB commit updating last_seq_num and storing reading + audit log
        """
        started = time.perf_counter()
        payload_bytes = raw_byte_length
        if payload_bytes is None:
            try:
                payload_bytes = len(json.dumps(raw_payload).encode("utf-8"))
            except Exception:
                payload_bytes = 0

        def elapsed_ms() -> float:
            return (time.perf_counter() - started) * 1000.0

        # 1. Envelope validation
        try:
            envelope = validate_envelope(raw_payload)
        except MalformedDataError as exc:
            ms = elapsed_ms()
            dev_id = raw_payload.get("device_id") if isinstance(raw_payload, dict) else None
            seq = raw_payload.get("seq_num") if isinstance(raw_payload, dict) and isinstance(raw_payload.get("seq_num"), int) else None
            self.log_security_event(
                event_type="MALFORMED_DATA",
                status="REJECTED",
                reason=str(exc),
                device_id=dev_id if isinstance(dev_id, str) else None,
                seq_num=seq,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "error_code": "MALFORMED_DATA",
                "message": str(exc),
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=dev_id if isinstance(dev_id, str) else None,
                    authentication="NOT_REACHED",
                    encryption="FAIL",
                    integrity="NOT_REACHED",
                    replay="NOT_REACHED",
                    data_validation="NOT_REACHED",
                    rejection_reason=str(exc),
                    processing_time_ms=round(ms, 3),
                ),
            }

        device_id = envelope["device_id"]
        seq_num = envelope["seq_num"]
        timestamp = envelope["timestamp"]
        provided_token = header_auth_token or envelope.get("auth_token")

        # 2. Device registration lookup
        device = self.get_device_internal(device_id)
        if not device or not device.is_active:
            ms = elapsed_ms()
            reason = (
                f"Rejected telemetry from unregistered device '{device_id}'."
                if not device
                else f"Rejected telemetry from deactivated device '{device_id}'."
            )
            self.log_security_event(
                event_type="UNREGISTERED_DEVICE",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 403, {
                "accepted": False,
                "error_code": "UNREGISTERED_DEVICE",
                "message": reason,
                "device_id": device_id,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    authentication="FAIL",
                    encryption="NOT_REACHED",
                    integrity="NOT_REACHED",
                    replay="NOT_REACHED",
                    data_validation="NOT_REACHED",
                    rejection_reason=reason,
                ),
            }

        # 3. Device authentication
        if not provided_token or not verify_auth_token(
            provided_token, device.auth_token_hash, self.master_key
        ):
            ms = elapsed_ms()
            reason = f"Authentication failed for device '{device_id}': invalid or missing auth token."
            self.log_security_event(
                event_type="INVALID_AUTHENTICATION",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 401, {
                "accepted": False,
                "error_code": "INVALID_AUTHENTICATION",
                "message": reason,
                "device_id": device_id,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    authentication="FAIL",
                    encryption="NOT_REACHED",
                    integrity="NOT_REACHED",
                    replay="NOT_REACHED",
                    data_validation="NOT_REACHED",
                    rejection_reason=reason,
                ),
            }

        # 3.5 Message freshness (bounded timestamp window)
        try:
            packet_time = parse_iso_timestamp(timestamp)
            age_seconds = abs((datetime.now(timezone.utc) - packet_time).total_seconds())
            if age_seconds > 300:
                ms = elapsed_ms()
                reason = f"Message freshness failed for '{device_id}': timestamp age is {int(age_seconds)} seconds."
                self.log_security_event(
                    event_type="STALE_MESSAGE",
                    status="REJECTED",
                    reason=reason,
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )
                return 409, {
                    "accepted": False,
                    "error_code": "STALE_MESSAGE",
                    "message": reason,
                    "device_id": device_id,
                    "seq_num": seq_num,
                    "processing_time_ms": round(ms, 3),
                    **verification_result(
                        device_id=device_id,
                        authentication="PASS",
                        encryption="NOT_REACHED",
                        integrity="NOT_REACHED",
                        replay="FAIL",
                        data_validation="NOT_REACHED",
                        rejection_reason=reason,
                    ),
                }
        except MalformedDataError:
            # Envelope timestamp validation already ran; this branch is defensive.
            pass

        # 4. Replay detection (fast pre-decryption check)
        replay = check_replay(seq_num, device.last_seq_num)
        if not replay.accepted:
            ms = elapsed_ms()
            self.log_security_event(
                event_type="REPLAY_ATTACK",
                status="REJECTED",
                reason=replay.reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 409, {
                "accepted": False,
                "error_code": "REPLAY_ATTACK",
                "message": replay.reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "last_seq_num": device.last_seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    authentication="PASS",
                    encryption="NOT_REACHED",
                    integrity="NOT_REACHED",
                    replay="FAIL",
                    data_validation="NOT_REACHED",
                    rejection_reason=replay.reason,
                ),
            }

        # 5. Unwrap key and verify AES-256-GCM ciphertext + AAD
        try:
            device_key = unwrap_device_key(
                device.encrypted_device_key, self.master_key, device_id
            )
            aad = build_aad(device_id, seq_num, timestamp)
            plaintext_bytes = decrypt_payload(
                envelope["nonce"],
                envelope["ciphertext"],
                device_key,
                associated_data=aad,
            )
        except DecryptionError as exc:
            ms = elapsed_ms()
            reason = f"Encrypted-message verification failed for '{device_id}' (seq={seq_num}): {exc}"
            self.log_security_event(
                event_type="TAMPERED_MESSAGE",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "error_code": "TAMPERED_MESSAGE",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    authentication="PASS",
                    encryption="FAIL",
                    integrity="FAIL" if exc.integrity_failed else "NOT_REACHED",
                    replay="PASS",
                    data_validation="NOT_REACHED",
                    rejection_reason=reason,
                ),
            }

        # 6. Validate decrypted sensor JSON payload
        try:
            sensor_data = validate_sensor_payload(
                plaintext_bytes, device.device_type, self.sensor_specs
            )
        except MalformedDataError as exc:
            ms = elapsed_ms()
            reason = f"Malformed sensor payload from '{device_id}' (seq={seq_num}): {exc}"
            self.log_security_event(
                event_type="MALFORMED_DATA",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )
            return 400, {
                "accepted": False,
                "error_code": "MALFORMED_DATA",
                "message": reason,
                "device_id": device_id,
                "seq_num": seq_num,
                "processing_time_ms": round(ms, 3),
                **verification_result(
                    device_id=device_id,
                    authentication="PASS",
                    encryption="PASS",
                    integrity="PASS",
                    replay="PASS",
                    data_validation="FAIL",
                    rejection_reason=reason,
                ),
            }

        # 7. Optional heuristic anomaly detection (separate from cryptographic trust)
        anomaly = evaluate_reading_anomaly(
            device_type=device.device_type,
            value=sensor_data["value"],
            sensor_specs=self.sensor_specs,
            enabled=self.enable_anomaly_detection,
        )

        # 8. Atomic DB transaction: sequence update + reading + audit logs
        received_at = utc_now_iso()
        ms = elapsed_ms()
        with self.db.transaction() as conn:
            update_cursor = conn.execute(
                """
                UPDATE devices
                SET last_seq_num = ?, last_seen_at = ?
                WHERE device_id = ? AND last_seq_num < ?;
                """,
                (seq_num, received_at, device_id, seq_num),
            )
            if update_cursor.rowcount == 0:
                # Concurrent race condition caught atomically
                self._insert_security_log(
                    conn=conn,
                    event_type="REPLAY_ATTACK",
                    status="REJECTED",
                    reason=f"Concurrent replay detected for '{device_id}' seq_num={seq_num}.",
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )
                return 409, {
                    "accepted": False,
                    "error_code": "REPLAY_ATTACK",
                    "message": "Concurrent replay detected.",
                    "device_id": device_id,
                    "seq_num": seq_num,
                    "processing_time_ms": round(ms, 3),
                }

            reading_cursor = conn.execute(
                """
                INSERT INTO sensor_readings (
                    device_id, device_type, seq_num, metric_name, value, unit,
                    status, anomaly_flag, payload_bytes, processing_time_ms,
                    device_timestamp, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'VERIFIED', ?, ?, ?, ?, ?);
                """,
                (
                    device_id,
                    device.device_type,
                    seq_num,
                    sensor_data["metric_name"],
                    sensor_data["value"],
                    sensor_data["unit"],
                    1 if anomaly.is_anomalous else 0,
                    payload_bytes,
                    round(ms, 3),
                    timestamp,
                    received_at,
                ),
            )

            self._insert_security_log(
                conn=conn,
                event_type="VERIFIED_MESSAGE",
                status="VERIFIED",
                reason=(
                    f"Verified encrypted telemetry from '{device_id}' "
                    f"(seq={seq_num}, {sensor_data['value']} {sensor_data['unit']})."
                ),
                device_id=device_id,
                seq_num=seq_num,
                source_ip=source_ip,
                processing_time_ms=ms,
            )

            if anomaly.is_anomalous:
                self._insert_security_log(
                    conn=conn,
                    event_type="ANOMALY_WARNING",
                    status="ALERT",
                    reason=f"{anomaly.reason} (Note: packet passed crypto auth; verify sensor health.)",
                    device_id=device_id,
                    seq_num=seq_num,
                    source_ip=source_ip,
                    processing_time_ms=ms,
                )

        return 201, {
            "accepted": True,
            "protocol_version": "v1",
            "status": "VERIFIED",
            "sensor_type": device.device_type,
            **verification_result(
                device_id=device_id,
                sensor_type=device.device_type,
                decision="ACCEPTED",
                authentication="PASS",
                encryption="PASS",
                integrity="PASS",
                replay="PASS",
                data_validation="PASS",
                stored_in_trusted_db=True,
                rejection_reason=None,
            ),
            "reading": {
                "id": reading_cursor.lastrowid,
                "device_id": device_id,
                "device_type": device.device_type,
                "seq_num": seq_num,
                "metric_name": sensor_data["metric_name"],
                "value": sensor_data["value"],
                "unit": sensor_data["unit"],
                "anomaly_flag": anomaly.is_anomalous,
                "anomaly_note": anomaly.reason if anomaly.is_anomalous else None,
                "device_timestamp": timestamp,
                "received_at": received_at,
            },
            "processing_time_ms": round(ms, 3),
            "payload_bytes": payload_bytes,
        }

    def get_readings(
        self, device_id: Optional[str] = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Fetch recent verified sensor readings."""
        safe_limit = max(1, min(int(limit), 200))
        with self.db.connection() as conn:
            if device_id:
                rows = conn.execute(
                    """
                    SELECT * FROM sensor_readings
                    WHERE device_id = ?
                    ORDER BY id DESC
                    LIMIT ?;
                    """,
                    (device_id, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM sensor_readings
                    ORDER BY id DESC
                    LIMIT ?;
                    """,
                    (safe_limit,),
                ).fetchall()
        return [SensorReadingRecord.from_row(row).to_dict() for row in rows]

    def get_security_logs(
        self,
        status: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Query security audit logs with optional filtering."""
        safe_limit = max(1, min(int(limit), 200))
        clauses: list[str] = []
        params: list[Any] = []

        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM security_logs {where_sql} ORDER BY id DESC LIMIT ?;"
        params.append(safe_limit)

        with self.db.connection() as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
        return [SecurityLogRecord.from_row(row).to_dict() for row in rows]

    def get_statistics(self) -> dict[str, Any]:
        """Compute real-time system, security, and performance statistics from SQLite."""
        with self.db.connection() as conn:
            dev_stats = conn.execute(
                """
                SELECT COUNT(*) AS total_devices,
                       SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) AS active_devices
                FROM devices;
                """
            ).fetchone()

            reading_stats = conn.execute(
                """
                SELECT COUNT(*) AS total_readings,
                       SUM(CASE WHEN anomaly_flag = 1 THEN 1 ELSE 0 END) AS anomaly_count,
                       AVG(processing_time_ms) AS avg_reading_ms,
                       MAX(processing_time_ms) AS max_reading_ms,
                       MIN(processing_time_ms) AS min_reading_ms,
                       AVG(payload_bytes) AS avg_payload_bytes
                FROM sensor_readings;
                """
            ).fetchone()

            log_counts = conn.execute(
                """
                SELECT status, COUNT(*) AS cnt
                FROM security_logs
                GROUP BY status;
                """
            ).fetchall()

            event_breakdown = conn.execute(
                """
                SELECT event_type, COUNT(*) AS cnt
                FROM security_logs
                GROUP BY event_type
                ORDER BY cnt DESC;
                """
            ).fetchall()

            perf_logs = conn.execute(
                """
                SELECT AVG(processing_time_ms) AS avg_log_ms,
                       MAX(processing_time_ms) AS max_log_ms
                FROM security_logs
                WHERE status IN ('VERIFIED', 'REJECTED');
                """
            ).fetchone()

            recent_latency = conn.execute(
                """
                SELECT id, status, event_type, processing_time_ms, created_at
                FROM security_logs
                WHERE status IN ('VERIFIED', 'REJECTED')
                ORDER BY id DESC
                LIMIT 20;
                """
            ).fetchall()

        status_map = {str(r["status"]): int(r["cnt"]) for r in log_counts}
        verified_count = status_map.get("VERIFIED", 0)
        rejected_count = status_map.get("REJECTED", 0)
        alert_count = status_map.get("ALERT", 0) + rejected_count
        total_messages = verified_count + rejected_count
        verification_rate = (
            round((verified_count / total_messages) * 100.0, 2)
            if total_messages > 0
            else 100.0
        )

        return {
            "overview": {
                "total_devices": int(dev_stats["total_devices"] or 0),
                "active_devices": int(dev_stats["active_devices"] or 0),
                "total_readings": int(reading_stats["total_readings"] or 0),
                "verified_messages": verified_count,
                "rejected_messages": rejected_count,
                "security_alerts": alert_count,
                "anomaly_warnings": int(reading_stats["anomaly_count"] or 0),
                "verification_rate_pct": verification_rate,
            },
            "event_breakdown": {
                str(r["event_type"]): int(r["cnt"]) for r in event_breakdown
            },
            "performance": {
                "avg_processing_ms": round(float(perf_logs["avg_log_ms"] or 0.0), 3),
                "max_processing_ms": round(float(perf_logs["max_log_ms"] or 0.0), 3),
                "avg_verified_ms": round(float(reading_stats["avg_reading_ms"] or 0.0), 3),
                "min_verified_ms": round(float(reading_stats["min_reading_ms"] or 0.0), 3),
                "max_verified_ms": round(float(reading_stats["max_reading_ms"] or 0.0), 3),
                "avg_payload_bytes": round(float(reading_stats["avg_payload_bytes"] or 0.0), 1),
                "recent_latencies": [
                    {
                        "id": int(r["id"]),
                        "status": str(r["status"]),
                        "event_type": str(r["event_type"]),
                        "processing_time_ms": round(float(r["processing_time_ms"]), 3),
                        "created_at": str(r["created_at"]),
                    }
                    for r in reversed(recent_latency)
                ],
            },
        }
