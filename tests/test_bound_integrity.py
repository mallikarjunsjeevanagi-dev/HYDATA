"""Unit tests for canonical bound-message HMAC-SHA256 integrity."""

import base64
import pytest

from backend.security.bound_integrity import (
    BoundIntegrityError,
    canonical_bound_message,
    compute_bound_integrity_mac,
    verify_bound_integrity_from_encoded,
    verify_bound_integrity_mac,
)
from backend.security.key_derivation import derive_device_keys


def _sample_params():
    keys = derive_device_keys(bytes(range(32)), "WATER_001", bytes(range(16)))
    return {
        "k_int": keys.k_int,
        "device_id": "WATER_001",
        "sensor_type": "water_level",
        "seq_num": 3,
        "timestamp": "2026-12-12T10:15:00.000Z",
        "challenge_id": bytes.fromhex("00112233445566778899aabbccddeeff"),
        "nonce": bytes.fromhex("0102030405060708090a0b0c"),
        "ciphertext": b"encrypted-payload-plus-16-byte-tag",
    }


def test_bound_integrity_passes_with_matching_fields():
    p = _sample_params()
    mac = compute_bound_integrity_mac(**p)
    assert len(mac) == 64
    assert verify_bound_integrity_mac(provided_mac=mac, **p) is True


@pytest.mark.parametrize(
    "field,mutated_value",
    [
        ("device_id", "TEMP_001"),
        ("sensor_type", "temperature"),
        ("seq_num", 4),
        ("timestamp", "2026-12-12T10:15:01.000Z"),
        ("challenge_id", bytes.fromhex("ff112233445566778899aabbccddeeff")),
        ("nonce", bytes.fromhex("ff02030405060708090a0b0c")),
        ("ciphertext", b"tampered!-payload-plus-16-byte-tag"),
    ],
)
def test_tampering_any_bound_field_invalidates_mac(field, mutated_value):
    p = _sample_params()
    mac = compute_bound_integrity_mac(**p)
    tampered = dict(p)
    tampered[field] = mutated_value
    assert verify_bound_integrity_mac(provided_mac=mac, **tampered) is False


def test_canonical_encoding_prevents_boundary_ambiguity():
    p1 = _sample_params()
    p1["device_id"] = "AB"
    p1["sensor_type"] = "CD"

    p2 = _sample_params()
    p2["device_id"] = "A"
    p2["sensor_type"] = "BCD"

    c1 = canonical_bound_message(
        p1["device_id"], p1["sensor_type"], p1["seq_num"], p1["timestamp"],
        p1["challenge_id"], p1["nonce"], p1["ciphertext"],
    )
    c2 = canonical_bound_message(
        p2["device_id"], p2["sensor_type"], p2["seq_num"], p2["timestamp"],
        p2["challenge_id"], p2["nonce"], p2["ciphertext"],
    )
    assert c1 != c2


def test_verify_bound_integrity_from_encoded_raises_on_tampering():
    p = _sample_params()
    mac = compute_bound_integrity_mac(**p)
    nonce_b64 = base64.b64encode(p["nonce"]).decode("ascii")
    ct_b64 = base64.b64encode(p["ciphertext"]).decode("ascii")

    verify_bound_integrity_from_encoded(
        k_int=p["k_int"],
        provided_mac=mac,
        device_id=p["device_id"],
        sensor_type=p["sensor_type"],
        seq_num=p["seq_num"],
        timestamp=p["timestamp"],
        challenge_id_bytes=p["challenge_id"],
        nonce_b64=nonce_b64,
        ciphertext_b64=ct_b64,
    )

    with pytest.raises(BoundIntegrityError):
        verify_bound_integrity_from_encoded(
            k_int=p["k_int"],
            provided_mac="0" * 64,
            device_id=p["device_id"],
            sensor_type=p["sensor_type"],
            seq_num=p["seq_num"],
            timestamp=p["timestamp"],
            challenge_id_bytes=p["challenge_id"],
            nonce_b64=nonce_b64,
            ciphertext_b64=ct_b64,
        )
