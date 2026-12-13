"""Tests for additive database migration and durable GCM nonce reservations."""

from concurrent.futures import ThreadPoolExecutor
import sqlite3

import pytest

from backend.database import DatabaseManager, SCHEMA_SQL
from backend.device_manager import DeviceAlreadyExistsError, DeviceManager


def _create_legacy_database(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA_SQL)
    conn.execute(
        """
        INSERT INTO devices (
            device_id, device_name, device_type, location,
            auth_token_hash, encrypted_device_key, last_seq_num,
            is_active, created_at, last_seen_at
        ) VALUES ('WATER_001', 'Legacy Water', 'water_level', 'Canal',
                  'token-hash', 'wrapped-key', 7, 1, 'created', 'seen');
        """
    )
    conn.execute(
        """
        INSERT INTO sensor_readings (
            device_id, device_type, seq_num, metric_name, value, unit,
            device_timestamp, received_at
        ) VALUES ('WATER_001', 'water_level', 7, 'water_level', 123.5,
                  'cm', 'device-time', 'received-time');
        """
    )
    conn.execute(
        """
        INSERT INTO security_logs (
            event_type, severity, status, device_id, seq_num, reason,
            log_hmac, created_at
        ) VALUES ('LEGACY_EVENT', 'LOW', 'INFO', 'WATER_001', 7,
                  'preserve me', 'old-hmac', 'logged-at');
        """
    )
    conn.commit()
    conn.close()


def test_v1_migration_preserves_existing_rows_and_is_idempotent(tmp_path):
    db_path = str(tmp_path / "legacy.db")
    _create_legacy_database(db_path)
    db = DatabaseManager(db_path)

    db.init_db()
    with db.connection() as conn:
        device = conn.execute(
            "SELECT * FROM devices WHERE device_id = 'WATER_001';"
        ).fetchone()
        reading_count = conn.execute(
            "SELECT COUNT(*) FROM sensor_readings;"
        ).fetchone()[0]
        log = conn.execute("SELECT reason FROM security_logs;").fetchone()
        nonce_state = conn.execute(
            """
            SELECT key_epoch_id, nonce_prefix, next_counter
            FROM device_nonce_state WHERE device_id = 'WATER_001';
            """
        ).fetchone()
        migration_count = conn.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = 1;"
        ).fetchone()[0]

    assert len(device["key_epoch_id"]) == 16
    assert device["last_seq_num"] == 7
    assert reading_count == 1
    assert log["reason"] == "preserve me"
    assert nonce_state["key_epoch_id"] == device["key_epoch_id"]
    assert len(nonce_state["nonce_prefix"]) == 8
    assert nonce_state["next_counter"] == 0
    assert migration_count == 1

    db.init_db()
    with db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sensor_readings;").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM schema_migrations;").fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM device_nonce_state;"
        ).fetchone()[0] == 1


def test_nonce_reservations_are_unique_across_restart_and_concurrency(tmp_path):
    db_path = str(tmp_path / "nonces.db")
    db = DatabaseManager(db_path)
    db.init_db()

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO devices (
                device_id, device_name, device_type, auth_token_hash,
                encrypted_device_key, key_epoch_id, created_at
            ) VALUES ('WATER_001', 'Water', 'water_level', 'hash', 'wrapped',
                      ?, 'created');
            """,
            (bytes(range(16)),),
        )
        db.create_nonce_state_in_transaction(
            conn,
            device_id="WATER_001",
            key_epoch_id=bytes(range(16)),
            nonce_prefix=bytes.fromhex("0001020304050607"),
        )

    first_nonce = db.reserve_gcm_nonce("WATER_001", bytes(range(16)))
    restarted_db = DatabaseManager(db_path)
    second_nonce = restarted_db.reserve_gcm_nonce("WATER_001", bytes(range(16)))
    assert first_nonce != second_nonce
    assert int.from_bytes(first_nonce[-4:], "big") == 0
    assert int.from_bytes(second_nonce[-4:], "big") == 1

    with ThreadPoolExecutor(max_workers=4) as executor:
        concurrent_nonces = list(
            executor.map(
                lambda _index: restarted_db.reserve_gcm_nonce(
                    "WATER_001", bytes(range(16))
                ),
                range(12),
            )
        )
    assert len(set(concurrent_nonces + [first_nonce, second_nonce])) == 14


def test_nonce_counter_exhaustion_requires_epoch_rotation(tmp_path):
    db_path = str(tmp_path / "exhausted.db")
    db = DatabaseManager(db_path)
    db.init_db()
    epoch = bytes(range(16))
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO devices (
                device_id, device_name, device_type, auth_token_hash,
                encrypted_device_key, key_epoch_id, created_at
            ) VALUES ('WATER_001', 'Water', 'water_level', 'hash', 'wrapped',
                      ?, 'created');
            """,
            (epoch,),
        )
        db.create_nonce_state_in_transaction(
            conn, "WATER_001", epoch, bytes.fromhex("0001020304050607")
        )
        conn.execute(
            """
            UPDATE device_nonce_state SET next_counter = 4294967296
            WHERE device_id = 'WATER_001';
            """
        )

    with pytest.raises(OverflowError):
        db.reserve_gcm_nonce("WATER_001", epoch)


def test_registration_and_reprovision_rotate_epoch_and_nonce_state(tmp_path):
    db = DatabaseManager(str(tmp_path / "provisioning.db"))
    db.init_db()
    manager = DeviceManager(
        db=db,
        master_key=b"\x11" * 32,
        sensor_specs={},
        enable_anomaly_detection=False,
    )
    payload = {
        "device_id": "WATER_001",
        "device_name": "Water Sensor",
        "device_type": "water_level",
        "location": "Canal",
    }

    first = manager.register_device(payload)
    first_epoch = bytes.fromhex(first["credentials"]["key_epoch_id"])
    with db.connection() as conn:
        before = conn.execute(
            """
            SELECT nonce_prefix FROM device_nonce_state
            WHERE device_id = 'WATER_001' AND key_epoch_id = ?;
            """,
            (first_epoch,),
        ).fetchone()["nonce_prefix"]
    with pytest.raises(DeviceAlreadyExistsError):
        manager.register_device(payload)

    with db.transaction() as conn:
        conn.execute(
            "UPDATE devices SET last_seq_num = 9 WHERE device_id = 'WATER_001';"
        )
        nonce = db.reserve_gcm_nonce_in_transaction(
            conn, "WATER_001", first_epoch
        )
        assert nonce[-4:] == (0).to_bytes(4, "big")

    reprovisioned = manager.register_device(payload, allow_reprovision=True)
    second_epoch = bytes.fromhex(reprovisioned["credentials"]["key_epoch_id"])
    assert second_epoch != first_epoch
    with db.connection() as conn:
        device = conn.execute(
            "SELECT key_epoch_id, last_seq_num FROM devices WHERE device_id = 'WATER_001';"
        ).fetchone()
        after = conn.execute(
            """
            SELECT nonce_prefix, next_counter FROM device_nonce_state
            WHERE device_id = 'WATER_001' AND key_epoch_id = ?;
            """,
            (second_epoch,),
        ).fetchone()

    assert device["key_epoch_id"] == second_epoch
    assert device["last_seq_num"] == 0
    assert after["nonce_prefix"] != before
    assert after["next_counter"] == 0


def test_pre_migration_backup_created_and_never_overwritten(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    from pathlib import Path
    import backend.database as db_mod

    db_path = str(tmp_path / "legacy.db")
    backup_dir = tmp_path / "backups"
    _create_legacy_database(db_path)

    db = DatabaseManager(db_path, backup_dir=str(backup_dir))
    db.init_db()

    backups = sorted(backup_dir.glob("legacy_pre_migration_v0_to_v1_*.db"))
    assert len(backups) == 1

    # Verify backup contains the exact pre-migration schema and rows
    backup_conn = sqlite3.connect(str(backups[0]))
    backup_tables = {
        r[0]
        for r in backup_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table';"
        ).fetchall()
    }
    assert "schema_migrations" not in backup_tables
    assert backup_conn.execute("SELECT COUNT(*) FROM sensor_readings;").fetchone()[0] == 1
    assert backup_conn.execute("SELECT last_seq_num FROM devices;").fetchone()[0] == 7
    backup_conn.close()

    # Re-running init_db() when already migrated must be idempotent and create no extra backup
    db.init_db()
    assert len(list(backup_dir.glob("*.db"))) == 1

    # Even with identical timestamps, backup_database() must never overwrite an existing backup
    fixed_dt = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)

    class _FixedDatetime:
        @classmethod
        def now(cls, _tz=None):
            return fixed_dt

    monkeypatch.setattr(db_mod, "datetime", _FixedDatetime)
    b1 = db.backup_database(current_version=1)
    b2 = db.backup_database(current_version=1)
    assert b1 != b2
    assert Path(b1).exists() and Path(b2).exists()


def test_newer_schema_version_fails_safely_without_mutating(tmp_path):
    db_path = str(tmp_path / "future.db")
    db = DatabaseManager(db_path)
    db.init_db()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (99, 'future', 'now');"
        )

    with pytest.raises(RuntimeError, match="newer than supported version"):
        db.init_db()

