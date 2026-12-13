"""Canonical bound-message HMAC-SHA256 integrity protocol for TrustMesh."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from typing import Any

BOUND_INTEGRITY_DOMAIN = b"TrustMesh/BoundMessage/v2"


class BoundIntegrityError(Exception):
    """Raised when bound-message integrity verification or encoding fails."""


def _lp(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def canonical_bound_message(
    device_id: str,
    sensor_type: str,
    seq_num: int,
    timestamp: str,
    challenge_id: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """Build injective length-prefixed canonical bytes over all bound packet fields."""
    if not isinstance(device_id, str) or not device_id:
        raise BoundIntegrityError("device_id must be a non-empty string.")
    if not isinstance(sensor_type, str) or not sensor_type:
        raise BoundIntegrityError("sensor_type must be a non-empty string.")
    if isinstance(seq_num, bool) or not isinstance(seq_num, int) or seq_num < 1:
        raise BoundIntegrityError("seq_num must be a positive integer >= 1.")
    if not isinstance(timestamp, str) or not timestamp:
        raise BoundIntegrityError("timestamp must be a non-empty string.")
    if len(challenge_id) != 16:
        raise BoundIntegrityError("challenge_id must be exactly 16 bytes.")
    if len(nonce) != 12:
        raise BoundIntegrityError("nonce must be exactly 12 bytes.")
    if len(ciphertext) < 16:
        raise BoundIntegrityError("ciphertext must be at least 16 bytes.")

    return b"".join(
        [
            BOUND_INTEGRITY_DOMAIN,
            _lp(device_id.encode("utf-8")),
            _lp(sensor_type.encode("utf-8")),
            seq_num.to_bytes(8, "big"),
            _lp(timestamp.encode("utf-8")),
            challenge_id,
            nonce,
            _lp(ciphertext),
        ]
    )


def compute_bound_integrity_mac(
    k_int: bytes,
    device_id: str,
    sensor_type: str,
    seq_num: int,
    timestamp: str,
    challenge_id: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> str:
    """Compute HMAC-SHA256 over the canonical bound message using derived key k_int."""
    if len(k_int) != 32:
        raise ValueError("k_int must be exactly 32 bytes.")
    payload = canonical_bound_message(
        device_id=device_id,
        sensor_type=sensor_type,
        seq_num=seq_num,
        timestamp=timestamp,
        challenge_id=challenge_id,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return hmac.new(k_int, payload, hashlib.sha256).hexdigest()


def verify_bound_integrity_mac(
    k_int: bytes,
    provided_mac: Any,
    device_id: str,
    sensor_type: str,
    seq_num: int,
    timestamp: str,
    challenge_id: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> bool:
    """Verify the bound-message HMAC-SHA256 tag in constant time."""
    if not isinstance(provided_mac, str) or not provided_mac:
        return False
    expected = compute_bound_integrity_mac(
        k_int=k_int,
        device_id=device_id,
        sensor_type=sensor_type,
        seq_num=seq_num,
        timestamp=timestamp,
        challenge_id=challenge_id,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    return hmac.compare_digest(expected, provided_mac.strip().lower())


def verify_bound_integrity_from_encoded(
    k_int: bytes,
    provided_mac: Any,
    device_id: str,
    sensor_type: str,
    seq_num: int,
    timestamp: str,
    challenge_id_bytes: bytes,
    nonce_b64: Any,
    ciphertext_b64: Any,
) -> None:
    """Decode base64 nonce/ciphertext and verify bound-message integrity, raising on failure."""
    if not isinstance(nonce_b64, str) or not isinstance(ciphertext_b64, str):
        raise BoundIntegrityError("nonce and ciphertext must be base64 strings.")
    try:
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise BoundIntegrityError("Malformed base64 encoding in bound message.") from exc

    # Ensure canonical validation runs before constant-time comparison
    ok = verify_bound_integrity_mac(
        k_int=k_int,
        provided_mac=provided_mac,
        device_id=device_id,
        sensor_type=sensor_type,
        seq_num=seq_num,
        timestamp=timestamp,
        challenge_id=challenge_id_bytes,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    if not ok:
        raise BoundIntegrityError(
            "Bound-message integrity verification failed."
        )
