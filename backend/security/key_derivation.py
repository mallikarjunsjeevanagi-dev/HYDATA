"""Domain-separated HKDF-SHA256 device subkeys for TrustMesh v2."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac

HKDF_SALT = b"TrustMesh/HKDF-SHA256/v1"
HKDF_HASH_SIZE = hashlib.sha256().digest_size
HKDF_MAX_OUTPUT = 255 * HKDF_HASH_SIZE

AUTH_LABEL = b"TrustMesh/Auth/Challenge/v1"
AES_GCM_LABEL = b"TrustMesh/AES-GCM/v2"
INTEGRITY_LABEL = b"TrustMesh/IMV1"
FEISTEL_LABEL = b"TrustMesh/RF1/ENC"


@dataclass(frozen=True, repr=False)
class DeviceKeySet:
    """Derived keys; representations intentionally omit secret bytes."""

    k_auth: bytes = field(repr=False)
    k_aes_gcm: bytes = field(repr=False)
    k_int: bytes = field(repr=False)
    k_feistel: bytes = field(repr=False)


def _lp(value: bytes) -> bytes:
    if len(value) > 0xFFFFFFFF:
        raise ValueError("HKDF info field is too long.")
    return len(value).to_bytes(4, "big") + value


def hkdf_extract(salt: bytes, input_key_material: bytes) -> bytes:
    """HKDF-Extract using HMAC-SHA256."""
    return hmac.new(salt, input_key_material, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand using the RFC 5869 HMAC-SHA256 construction."""
    if not 0 <= length <= HKDF_MAX_OUTPUT:
        raise ValueError("HKDF output length is outside the permitted range.")

    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(
            prk, previous + info + bytes((counter,)), hashlib.sha256
        ).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def derive_device_keys(
    device_key: bytes, device_id: str, key_epoch_id: bytes
) -> DeviceKeySet:
    """Derive independent 32-byte keys without persisting derived material."""
    if len(device_key) != 32:
        raise ValueError("Device key must be exactly 32 bytes.")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("Device ID must be a non-empty string.")
    if len(key_epoch_id) != 16:
        raise ValueError("Key epoch ID must be exactly 16 bytes.")

    device_id_bytes = device_id.encode("utf-8")
    if len(device_id_bytes) > 0xFFFFFFFF:
        raise ValueError("Device ID is too long.")
    prk = hkdf_extract(HKDF_SALT, device_key)

    def derive(label: bytes) -> bytes:
        info = label + _lp(device_id_bytes) + key_epoch_id
        return hkdf_expand(prk, info, 32)

    return DeviceKeySet(
        k_auth=derive(AUTH_LABEL),
        k_aes_gcm=derive(AES_GCM_LABEL),
        k_int=derive(INTEGRITY_LABEL),
        k_feistel=derive(FEISTEL_LABEL),
    )
