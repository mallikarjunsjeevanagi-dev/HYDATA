"""AES-256-GCM authenticated encryption and key-wrapping primitives for TrustMesh."""

from __future__ import annotations

import base64
import binascii
import json
import os
from typing import Any, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 32  # 256-bit AES key
GCM_NONCE_SIZE = 12  # 96-bit standard GCM nonce


class DecryptionError(Exception):
    """Raised when AES-GCM decryption or authentication tag verification fails."""

    def __init__(self, message: str, integrity_failed: bool = False) -> None:
        super().__init__(message)
        self.integrity_failed = integrity_failed


def generate_device_key() -> bytes:
    """Generate a cryptographically secure 256-bit symmetric key for an IoT device."""
    return os.urandom(AES_KEY_SIZE)


def encode_key_b64(key: bytes) -> str:
    """Encode a 32-byte key as URL-safe base64 for initial device provisioning."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"Key must be {AES_KEY_SIZE} bytes.")
    return base64.b64encode(key).decode("ascii")


def decode_key_b64(key_b64: str) -> bytes:
    """Decode a base64-encoded 32-byte AES key."""
    try:
        key = base64.b64decode(key_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("Invalid base64 device key.") from exc
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"Decoded key must be {AES_KEY_SIZE} bytes.")
    return key


def build_aad(device_id: str, seq_num: int, timestamp: str) -> bytes:
    """Construct canonical Associated Authenticated Data (AAD) for a v1 sensor packet.

    Binding device_id, seq_num, and timestamp as AAD ensures AES-GCM detects
    tampering with envelope headers even though those headers remain readable for routing.
    """
    return f"{device_id}|{seq_num}|{timestamp}".encode("utf-8")


def build_v2_aad(
    device_id: str,
    sensor_type: str,
    seq_num: int,
    timestamp: str,
    challenge_id_hex: str,
) -> bytes:
    """Construct canonical AAD for a v2 sensor packet bound to an auth challenge."""
    return f"v2|{device_id}|{sensor_type}|{seq_num}|{timestamp}|{challenge_id_hex}".encode("utf-8")


def encrypt_payload_with_nonce(
    plaintext: Union[bytes, dict[str, Any]],
    key: bytes,
    nonce: bytes,
    associated_data: bytes = b"",
) -> tuple[str, str]:
    """Encrypt bytes or a JSON-serializable dict using AES-256-GCM with an explicit 96-bit nonce."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError(f"AES-GCM key must be {AES_KEY_SIZE} bytes.")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError(f"AES-GCM nonce must be {GCM_NONCE_SIZE} bytes.")

    if isinstance(plaintext, dict):
        data = json.dumps(plaintext, separators=(",", ":"), sort_keys=True).encode("utf-8")
    else:
        data = plaintext

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, associated_data)
    return (
        base64.b64encode(nonce).decode("ascii"),
        base64.b64encode(ciphertext).decode("ascii"),
    )


def encrypt_payload(
    plaintext: Union[bytes, dict[str, Any]],
    key: bytes,
    associated_data: bytes = b"",
) -> tuple[str, str]:
    """Encrypt bytes or a JSON-serializable dict using AES-256-GCM with a fresh 96-bit nonce.

    Returns:
        (nonce_b64, ciphertext_b64) where ciphertext includes the 16-byte GCM auth tag.
    """
    nonce = os.urandom(GCM_NONCE_SIZE)
    return encrypt_payload_with_nonce(
        plaintext=plaintext,
        key=key,
        nonce=nonce,
        associated_data=associated_data,
    )


def decrypt_payload(
    nonce_b64: str,
    ciphertext_b64: str,
    key: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """Verify AES-256-GCM authentication tag and decrypt ciphertext."""
    if len(key) != AES_KEY_SIZE:
        raise DecryptionError("Invalid server key length.")

    if not isinstance(nonce_b64, str) or not isinstance(ciphertext_b64, str):
        raise DecryptionError("Nonce and ciphertext must be base64 strings.")

    try:
        nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
        ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise DecryptionError("Malformed base64 encoding in encrypted payload.") from exc

    if len(nonce) != GCM_NONCE_SIZE:
        raise DecryptionError(f"Invalid encryption nonce length: expected {GCM_NONCE_SIZE} bytes.")
    if len(ciphertext) < 16:
        raise DecryptionError("Encrypted payload too short to contain authentication tag.")

    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise DecryptionError(
            "Authenticated decryption tag verification failed (tampered payload or wrong key).",
            integrity_failed=True,
        ) from exc


def wrap_device_key(device_key: bytes, master_key: bytes, device_id: str) -> str:
    """Encrypt a device key with the server master key for safe database storage."""
    if len(master_key) != AES_KEY_SIZE:
        raise ValueError(f"Master key must be {AES_KEY_SIZE} bytes.")
    aad = f"wrap:{device_id}".encode("utf-8")
    nonce_b64, ct_b64 = encrypt_payload(device_key, master_key, associated_data=aad)
    return f"{nonce_b64}.{ct_b64}"


def unwrap_device_key(wrapped_blob: str, master_key: bytes, device_id: str) -> bytes:
    """Decrypt a wrapped device key retrieved from the database."""
    if "." not in wrapped_blob:
        raise DecryptionError("Malformed wrapped device key format.")
    nonce_b64, ct_b64 = wrapped_blob.split(".", 1)
    aad = f"wrap:{device_id}".encode("utf-8")
    return decrypt_payload(nonce_b64, ct_b64, master_key, associated_data=aad)
