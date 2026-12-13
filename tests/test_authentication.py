"""Unit tests for device authentication and HMAC-SHA256 log integrity."""

import pytest

from backend.security.authentication import (
    AuthenticationError,
    generate_auth_token,
    hash_auth_token,
    verify_auth_token,
)
from backend.security.integrity import compute_log_hmac, verify_log_hmac

MASTER_KEY = b"\x22" * 32


def test_generate_and_verify_auth_token():
    token = generate_auth_token()
    assert isinstance(token, str)
    assert len(token) >= 32

    stored_hash = hash_auth_token(token, MASTER_KEY)
    assert stored_hash != token
    assert verify_auth_token(token, stored_hash, MASTER_KEY) is True


def test_invalid_auth_token_fails_verification():
    token = generate_auth_token()
    stored_hash = hash_auth_token(token, MASTER_KEY)

    assert verify_auth_token("wrong-token", stored_hash, MASTER_KEY) is False
    assert verify_auth_token("", stored_hash, MASTER_KEY) is False
    assert verify_auth_token(token, stored_hash, b"\x99" * 32) is False


def test_empty_token_raises_authentication_error():
    with pytest.raises(AuthenticationError):
        hash_auth_token("", MASTER_KEY)


def test_security_log_hmac_tamper_detection():
    created_at = "2026-12-11T10:00:00.000Z"
    tag = compute_log_hmac(
        master_key=MASTER_KEY,
        event_type="REPLAY_ATTACK",
        severity="HIGH",
        status="REJECTED",
        device_id="WATER_001",
        seq_num=4,
        reason="Duplicate sequence number",
        created_at=created_at,
    )
    record = {
        "event_type": "REPLAY_ATTACK",
        "severity": "HIGH",
        "status": "REJECTED",
        "device_id": "WATER_001",
        "seq_num": 4,
        "reason": "Duplicate sequence number",
        "created_at": created_at,
        "log_hmac": tag,
    }
    assert verify_log_hmac(MASTER_KEY, record) is True

    tampered = dict(record, reason="Altered log reason")
    assert verify_log_hmac(MASTER_KEY, tampered) is False
