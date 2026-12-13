"""Unit tests for AES-256-GCM encryption, AAD binding, and key wrapping."""

import base64
import json
import pytest

from backend.security.encryption import (
    DecryptionError,
    build_aad,
    decrypt_payload,
    encrypt_payload,
    generate_device_key,
    unwrap_device_key,
    wrap_device_key,
)


def test_aes_gcm_roundtrip_with_aad():
    key = generate_device_key()
    aad = build_aad("WATER_001", 1, "2026-12-11T10:00:00Z")
    payload = {"sensor_type": "water_level", "value": 142.5, "unit": "cm"}

    nonce_b64, ct_b64 = encrypt_payload(payload, key, associated_data=aad)
    decrypted = decrypt_payload(nonce_b64, ct_b64, key, associated_data=aad)

    assert json.loads(decrypted.decode("utf-8")) == payload


def test_fresh_unique_nonce_per_encryption():
    key = generate_device_key()
    aad = build_aad("TEMP_001", 1, "2026-12-11T10:00:00Z")
    nonces = set()
    for _ in range(50):
        nonce_b64, _ = encrypt_payload({"value": 25.0}, key, associated_data=aad)
        nonces.add(nonce_b64)
    assert len(nonces) == 50


def test_tampered_ciphertext_or_aad_raises_decryption_error():
    key = generate_device_key()
    aad = build_aad("POWER_001", 7, "2026-12-11T10:00:00Z")
    nonce_b64, ct_b64 = encrypt_payload({"value": 88.2}, key, associated_data=aad)

    # Flip bit in ciphertext
    raw_ct = bytearray(base64.b64decode(ct_b64))
    raw_ct[0] ^= 0x01
    tampered_ct = base64.b64encode(bytes(raw_ct)).decode("ascii")

    with pytest.raises(DecryptionError):
        decrypt_payload(nonce_b64, tampered_ct, key, associated_data=aad)

    # Tampered AAD (e.g. modified seq_num in transit)
    wrong_aad = build_aad("POWER_001", 8, "2026-12-11T10:00:00Z")
    with pytest.raises(DecryptionError):
        decrypt_payload(nonce_b64, ct_b64, key, associated_data=wrong_aad)


def test_device_key_wrapping_and_unwrapping():
    master_key = b"\x33" * 32
    device_key = generate_device_key()

    wrapped = wrap_device_key(device_key, master_key, "WATER_001")
    assert base64.b64encode(device_key).decode("ascii") not in wrapped

    unwrapped = unwrap_device_key(wrapped, master_key, "WATER_001")
    assert unwrapped == device_key

    with pytest.raises(DecryptionError):
        unwrap_device_key(wrapped, master_key, "OTHER_DEVICE")
