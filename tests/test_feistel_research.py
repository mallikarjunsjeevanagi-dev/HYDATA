"""Tests for the isolated 16-round research-only Feistel demonstration."""

from pathlib import Path
import pytest

from backend.research.feistel import (
    BLOCK_SIZE,
    FEISTEL_ROUNDS,
    decrypt_block,
    decrypt_research_demo,
    encrypt_block,
    encrypt_research_demo,
    run_feistel_demonstration,
)


def test_feistel_is_16_rounds_and_invertible_for_blocks():
    assert FEISTEL_ROUNDS == 16
    assert BLOCK_SIZE == 16
    key = bytes(range(32))
    block = b"0123456789ABCDEF"

    ct = encrypt_block(block, key)
    assert ct != block
    assert len(ct) == 16
    assert decrypt_block(ct, key) == block


def test_feistel_diffusion_and_wrong_key_behavior():
    key = bytes(range(32))
    b1 = b"\x00" * 16
    b2 = b"\x01" + b"\x00" * 15
    c1 = encrypt_block(b1, key)
    c2 = encrypt_block(b2, key)

    diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(c1, c2))
    assert diff_bits >= 32  # strong avalanche across 128 bits

    wrong_pt = decrypt_block(c1, bytes(reversed(range(32))))
    assert wrong_pt != b1


def test_feistel_message_roundtrip_and_invalid_inputs():
    key = b"\x42" * 32
    msg = b"TrustMesh research-only cipher demonstration message!"
    ct = encrypt_research_demo(msg, key)
    assert decrypt_research_demo(ct, key) == msg

    with pytest.raises(ValueError):
        encrypt_block(b"short", key)
    with pytest.raises(ValueError):
        encrypt_block(b"0" * 16, b"short-key")
    with pytest.raises(ValueError):
        decrypt_research_demo(ct, b"\x99" * 32)

    demo = run_feistel_demonstration("WATER_001:145.2cm")
    assert demo["research_only"] is True
    assert demo["production_safe"] is False
    assert demo["rounds"] == 16
    assert demo["roundtrip_verified"] is True


def test_production_modules_do_not_import_research_feistel():
    root = Path(__file__).resolve().parent.parent
    for rel in (
        "backend/device_manager.py",
        "backend/security/encryption.py",
        "simulator/device.py",
        "simulator/simulator.py",
    ):
        text = (root / rel).read_text(encoding="utf-8")
        assert "feistel" not in text.lower(), f"{rel} must not reference research Feistel cipher"
