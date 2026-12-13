"""Tests for domain-separated TrustMesh HKDF-SHA256 device keys."""

import pytest

from backend.security.key_derivation import derive_device_keys, hkdf_expand


def test_device_key_derivation_matches_reference_vectors():
    keys = derive_device_keys(
        device_key=bytes(range(32)),
        device_id="WATER_001",
        key_epoch_id=bytes(range(16)),
    )

    assert keys.k_auth.hex() == (
        "0be0c0ed9ea2fe7e67d30db94e0e580e"
        "6182e75f07555412154d868447daf148"
    )
    assert keys.k_feistel.hex() == (
        "653574f9dbefa7dcfcc21dcafc2ed336"
        "c568b8595ecf742ad8a270d057ca64b6"
    )
    assert keys.k_int.hex() == (
        "84ad6a8fda3011173facc7f9c453119d"
        "bb8a81fa53415e59645409690455594d"
    )
    assert len({keys.k_auth, keys.k_aes_gcm, keys.k_int, keys.k_feistel}) == 4


def test_derivation_rejects_invalid_key_material():
    with pytest.raises(ValueError):
        derive_device_keys(b"short", "WATER_001", bytes(range(16)))
    with pytest.raises(ValueError):
        derive_device_keys(bytes(32), "WATER_001", b"short")
    with pytest.raises(ValueError):
        derive_device_keys(bytes(32), "", bytes(16))
    with pytest.raises(ValueError):
        hkdf_expand(bytes(32), b"info", 255 * 32 + 1)


def test_device_and_epoch_are_bound_into_derived_keys():
    key = bytes(range(32))
    epoch = bytes(range(16))
    original = derive_device_keys(key, "WATER_001", epoch)
    other_device = derive_device_keys(key, "TEMP_001", epoch)
    other_epoch = derive_device_keys(key, "WATER_001", bytes(reversed(range(16))))

    assert original.k_auth != other_device.k_auth
    assert original.k_int != other_epoch.k_int
