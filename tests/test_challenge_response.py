"""Unit and concurrency tests for challenge-response authentication."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from backend.database import DatabaseManager
from backend.device_manager import DeviceManager
from backend.security.challenge_response import (
    ChallengeError,
    compute_challenge_proof,
    consume_challenge_in_transaction,
    issue_challenge,
    load_and_validate_challenge,
)
from backend.security.encryption import decode_key_b64
from backend.security.key_derivation import derive_device_keys


def _setup_device(tmp_path, device_id="WATER_001"):
    db = DatabaseManager(str(tmp_path / "challenge.db"))
    db.init_db()
    manager = DeviceManager(
        db=db,
        master_key=b"\x11" * 32,
        sensor_specs={},
        enable_anomaly_detection=False,
    )
    reg = manager.register_device(
        {
            "device_id": device_id,
            "device_name": "Water Node",
            "device_type": "water_level",
            "location": "Canal",
        }
    )
    device_key = decode_key_b64(reg["credentials"]["device_key_b64"])
    epoch_id = bytes.fromhex(reg["credentials"]["key_epoch_id"])
    keys = derive_device_keys(device_key, device_id, epoch_id)
    return db, device_key, epoch_id, keys


def test_challenge_issuance_proof_verification_and_single_use(tmp_path):
    db, _dk, epoch_id, keys = _setup_device(tmp_path)
    challenge = issue_challenge(db, "WATER_001", ttl_seconds=60)

    proof = compute_challenge_proof(
        k_auth=keys.k_auth,
        device_id="WATER_001",
        challenge_id=challenge.challenge_id,
        server_nonce=challenge.server_nonce,
        key_epoch_id=epoch_id,
        seq_num=1,
    )
    validated = load_and_validate_challenge(
        db=db,
        challenge_id_hex=challenge.challenge_id.hex(),
        device_id="WATER_001",
        device_epoch_id=epoch_id,
        seq_num=1,
        k_auth=keys.k_auth,
        provided_proof=proof,
    )
    assert validated.challenge_id == challenge.challenge_id

    with db.transaction() as conn:
        consume_challenge_in_transaction(
            conn, challenge.challenge_id, "WATER_001", "2026-12-12T10:00:00.000Z"
        )

    with pytest.raises(ChallengeError) as exc:
        load_and_validate_challenge(
            db=db,
            challenge_id_hex=challenge.challenge_id.hex(),
            device_id="WATER_001",
            device_epoch_id=epoch_id,
            seq_num=2,
            k_auth=keys.k_auth,
            provided_proof=proof,
        )
    assert exc.value.code == "CHALLENGE_REUSED"


def test_challenge_rejects_wrong_proof_sequence_mismatch_and_expiry(tmp_path):
    db, _dk, epoch_id, keys = _setup_device(tmp_path)
    base_time = datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)
    challenge = issue_challenge(db, "WATER_001", ttl_seconds=30, now_utc=base_time)

    # Sequence binding mismatch (proof signed for seq=1, submitted with seq=2)
    proof_seq1 = compute_challenge_proof(
        keys.k_auth, "WATER_001", challenge.challenge_id, challenge.server_nonce, epoch_id, 1
    )
    with pytest.raises(ChallengeError) as seq_exc:
        load_and_validate_challenge(
            db, challenge.challenge_id.hex(), "WATER_001", epoch_id, 2, keys.k_auth, proof_seq1, now_utc=base_time
        )
    assert seq_exc.value.code == "INVALID_AUTH_PROOF"

    # Wrong key proof
    bad_proof = compute_challenge_proof(
        b"\x99" * 32, "WATER_001", challenge.challenge_id, challenge.server_nonce, epoch_id, 1
    )
    with pytest.raises(ChallengeError) as key_exc:
        load_and_validate_challenge(
            db, challenge.challenge_id.hex(), "WATER_001", epoch_id, 1, keys.k_auth, bad_proof, now_utc=base_time
        )
    assert key_exc.value.code == "INVALID_AUTH_PROOF"

    # Expired challenge
    expired_time = base_time + timedelta(seconds=31)
    with pytest.raises(ChallengeError) as exp_exc:
        load_and_validate_challenge(
            db, challenge.challenge_id.hex(), "WATER_001", epoch_id, 1, keys.k_auth, proof_seq1, now_utc=expired_time
        )
    assert exp_exc.value.code == "CHALLENGE_EXPIRED"


def test_concurrent_challenge_consumption_allows_exactly_one_winner(tmp_path):
    db, _dk, epoch_id, _keys = _setup_device(tmp_path)
    challenge = issue_challenge(db, "WATER_001", ttl_seconds=60)

    def attempt_consume(_idx):
        try:
            with db.transaction() as conn:
                consume_challenge_in_transaction(
                    conn, challenge.challenge_id, "WATER_001", "2026-12-12T10:00:00.000Z"
                )
            return "CONSUMED"
        except ChallengeError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(attempt_consume, range(6)))

    assert outcomes.count("CONSUMED") == 1
    assert outcomes.count("CHALLENGE_REUSED") == 5
