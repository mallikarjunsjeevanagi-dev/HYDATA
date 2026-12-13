"""Experimental 16-round balanced Feistel network for research demonstration ONLY.

WARNING:
This module is strictly an isolated educational/research demonstration.
It must NEVER be used for production sensor-data encryption, key wrapping,
or gateway telemetry ingestion (which exclusively use AES-256-GCM).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any

FEISTEL_ROUNDS = 16
BLOCK_SIZE = 16
HALF_SIZE = 8
KEY_SIZE = 32


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def derive_round_keys(key: bytes, rounds: int = FEISTEL_ROUNDS) -> list[bytes]:
    """Expand a 32-byte key into 16 deterministic 64-bit round subkeys via HMAC-SHA256."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"Feistel research key must be {KEY_SIZE} bytes.")
    return [
        hmac.new(
            key,
            b"TrustMesh/ResearchFeistelRound/" + r.to_bytes(2, "big"),
            hashlib.sha256,
        ).digest()[:HALF_SIZE]
        for r in range(rounds)
    ]


def feistel_round_function(right_half: bytes, round_key: bytes) -> bytes:
    """Pseudo-random Feistel F-function producing 8 bytes using HMAC-SHA256."""
    return hmac.new(round_key, right_half, hashlib.sha256).digest()[:HALF_SIZE]


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Encrypt one 16-byte block with a 16-round balanced Feistel network."""
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"Feistel block must be {BLOCK_SIZE} bytes.")
    round_keys = derive_round_keys(key, FEISTEL_ROUNDS)
    left, right = block[:HALF_SIZE], block[HALF_SIZE:]
    for r in range(FEISTEL_ROUNDS):
        f_out = feistel_round_function(right, round_keys[r])
        left, right = right, _xor_bytes(left, f_out)
    return right + left


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Decrypt one 16-byte block from the 16-round balanced Feistel network."""
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"Feistel block must be {BLOCK_SIZE} bytes.")
    round_keys = derive_round_keys(key, FEISTEL_ROUNDS)
    left, right = block[:HALF_SIZE], block[HALF_SIZE:]
    for r in range(FEISTEL_ROUNDS - 1, -1, -1):
        f_out = feistel_round_function(right, round_keys[r])
        left, right = right, _xor_bytes(left, f_out)
    return right + left


def pad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Apply PKCS#7 padding to align plaintext to a multiple of block_size."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def unpad_pkcs7(padded: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Remove and validate PKCS#7 padding."""
    if not padded or len(padded) % block_size != 0:
        raise ValueError("Invalid padded ciphertext length.")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding byte.")
    if padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Corrupted PKCS#7 padding.")
    return padded[:-pad_len]


def encrypt_research_demo(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt arbitrary bytes with CBC-chained 16-round Feistel (research demo only)."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"Feistel research key must be {KEY_SIZE} bytes.")
    iv = secrets.token_bytes(BLOCK_SIZE)
    padded = pad_pkcs7(plaintext, BLOCK_SIZE)
    out = bytearray(iv)
    prev = iv
    for offset in range(0, len(padded), BLOCK_SIZE):
        xored = _xor_bytes(padded[offset : offset + BLOCK_SIZE], prev)
        ct_block = encrypt_block(xored, key)
        out.extend(ct_block)
        prev = ct_block
    return bytes(out)


def decrypt_research_demo(ciphertext_with_iv: bytes, key: bytes) -> bytes:
    """Decrypt bytes produced by encrypt_research_demo (research demo only)."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"Feistel research key must be {KEY_SIZE} bytes.")
    if len(ciphertext_with_iv) < BLOCK_SIZE * 2 or len(ciphertext_with_iv) % BLOCK_SIZE != 0:
        raise ValueError("Invalid research Feistel ciphertext length.")
    iv = ciphertext_with_iv[:BLOCK_SIZE]
    prev = iv
    recovered = bytearray()
    for offset in range(BLOCK_SIZE, len(ciphertext_with_iv), BLOCK_SIZE):
        ct_block = ciphertext_with_iv[offset : offset + BLOCK_SIZE]
        plain_xored = decrypt_block(ct_block, key)
        recovered.extend(_xor_bytes(plain_xored, prev))
        prev = ct_block
    return unpad_pkcs7(bytes(recovered), BLOCK_SIZE)


def run_feistel_demonstration(sample_text: str) -> dict[str, Any]:
    """Run an isolated self-contained demonstration using an ephemeral key."""
    if not isinstance(sample_text, str) or not sample_text:
        raise ValueError("sample_text must be a non-empty string.")
    if len(sample_text.encode("utf-8")) > 4096:
        raise ValueError("sample_text must be <= 4096 bytes for interactive demo.")

    ephemeral_key = secrets.token_bytes(KEY_SIZE)
    pt_bytes = sample_text.encode("utf-8")
    ct_bytes = encrypt_research_demo(pt_bytes, ephemeral_key)
    rt_bytes = decrypt_research_demo(ct_bytes, ephemeral_key)

    return {
        "research_only": True,
        "production_safe": False,
        "production_cipher": "AES-256-GCM",
        "rounds": FEISTEL_ROUNDS,
        "block_size_bytes": BLOCK_SIZE,
        "plaintext": sample_text,
        "ciphertext_b64": base64.b64encode(ct_bytes).decode("ascii"),
        "decrypted_text": rt_bytes.decode("utf-8"),
        "roundtrip_verified": rt_bytes == pt_bytes,
        "notice": (
            "Experimental 16-round Feistel demonstration only. Never connected to "
            "production telemetry ingestion (/api/sensor/data uses standardized authenticated encryption)."
        ),
    }
