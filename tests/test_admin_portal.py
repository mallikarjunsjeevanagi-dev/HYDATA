"""Comprehensive security & RBAC tests for the TrustMesh Security Administrator Portal."""

from __future__ import annotations

import sqlite3
import time

import pytest

from app import create_app
from backend.admin_cli import main as admin_cli_main, provision_admin_cli
from backend.admin_manager import AdminPortalError
from backend.database import DatabaseManager
from config import TestConfig


def _csrf_from_html(html: str) -> str:
    marker = 'meta name="csrf-token" content="'
    start = html.index(marker) + len(marker)
    end = html.index('"', start)
    return html[start:end]


@pytest.fixture()
def portal_env(tmp_path):
    db_file = str(tmp_path / "portal.db")

    class PortalTestConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True
        OPERATOR_ACCOUNTS_PATH = str(tmp_path / "operator_accounts.json")
        SIMULATOR_CREDENTIALS_PATH = str(tmp_path / "sim_device_credentials.json")

    app = create_app(config_class=PortalTestConfig, db_path=db_file)
    return app, db_file, PortalTestConfig


def test_admin_migration_creates_backup_and_preserves_existing_data(tmp_path):
    db_file = str(tmp_path / "existing.db")
    backup_dir = tmp_path / "backups"
    db = DatabaseManager(db_file, backup_dir=str(backup_dir))
    db.init_db()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO devices (
                device_id, device_name, device_type, auth_token_hash,
                encrypted_device_key, last_seq_num, created_at
            ) VALUES ('WATER_001', 'Canal', 'water_level', 'h', 'k', 12, 'now');
            """
        )

    # Now add admin tables -> must back up first without losing existing row
    db.init_admin_schema()
    backups = sorted(backup_dir.glob("existing_pre_admin_migration_v0_to_v1_*.db"))
    assert len(backups) == 1

    with db.connection() as conn:
        assert conn.execute("SELECT last_seq_num FROM devices WHERE device_id = 'WATER_001';").fetchone()[0] == 12
        assert conn.execute("SELECT COUNT(*) FROM admin_schema_migrations;").fetchone()[0] == 1

    # Idempotent second call creates no extra backup
    db.init_admin_schema()
    assert len(list(backup_dir.glob("existing_pre_admin_migration_*.db"))) == 1


def test_admin_provisioning_requires_provision_key_and_blocks_escalation(portal_env):
    app, db_file, cfg = portal_env
    client = app.test_client()

    # 1. Missing or wrong X-Provision-Key fails closed
    assert (
        client.post(
            "/api/admin/provision",
            json={"username": "sec_admin", "password": "AdminPassword123!"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/admin/provision",
            headers={"X-Provision-Key": "wrong-key"},
            json={"username": "sec_admin", "password": "AdminPassword123!"},
        ).status_code
        == 401
    )

    # 2. CLI fails closed on wrong provision key
    with pytest.raises(AdminPortalError):
        provision_admin_cli(
            username="sec_admin",
            password="AdminPassword123!",
            provision_key="wrong-key",
            config_cls=cfg,
            db_path=db_file,
        )
    assert (
        admin_cli_main(
            [
                "--username",
                "sec_admin",
                "--password",
                "AdminPassword123!",
                "--provision-key",
                "wrong-key",
                "--db-path",
                db_file,
            ]
        )
        == 1
    )

    # 3. CLI succeeds with valid TRUSTMESH_PROVISION_KEY
    res = provision_admin_cli(
        username="sec_admin",
        password="AdminPassword123!",
        provision_key=cfg.PROVISION_KEY,
        config_cls=cfg,
        db_path=db_file,
    )
    assert res["username"] == "sec_admin"
    assert res["role"] == "admin"

    # 4. Normal signup cannot escalate to admin or steal admin username
    csrf = _csrf_from_html(client.get("/").get_data(as_text=True))
    esc = client.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf},
        json={"username": "wannabe_admin", "password": "UserPassword123!", "role": "admin"},
    )
    assert esc.status_code == 403
    assert esc.get_json()["error"] == "PRIVILEGE_ESCALATION_BLOCKED"

    reserved = client.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf},
        json={"username": "sec_admin", "password": "UserPassword123!"},
    )
    assert reserved.status_code == 409


def test_rbac_normal_user_cannot_access_admin_apis_and_lockout_preserved(portal_env):
    app, db_file, cfg = portal_env
    provision_admin_cli(
        username="sec_admin",
        password="AdminPassword123!",
        provision_key=cfg.PROVISION_KEY,
        config_cls=cfg,
        db_path=db_file,
    )

    # Also confirm local_demo on localhost does NOT grant admin access
    demo_client = app.test_client()
    assert demo_client.get("/api/admin/overview").status_code == 401

    user_client = app.test_client()
    csrf = _csrf_from_html(user_client.get("/").get_data(as_text=True))

    # Register and log in as a normal user
    reg = user_client.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf},
        json={"username": "alice_user", "password": "AlicePassword123!"},
    )
    assert reg.status_code == 201

    login_ok = user_client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "alice_user", "password": "AlicePassword123!"},
    )
    assert login_ok.status_code == 200

    # Normal user blocked from all admin endpoints with HTTP 403
    for path in (
        "/api/admin/overview",
        "/api/admin/users",
        "/api/admin/security-logs",
        "/api/admin/audit-logs",
        "/api/admin/admins",
    ):
        r = user_client.get(path)
        assert r.status_code == 403

    csrf_user = login_ok.get_json()["csrf_token"]
    blk_attempt = user_client.post(
        "/api/admin/users/alice_user/block",
        headers={"X-CSRF-Token": csrf_user},
        json={"reason": "bypass", "confirmed": True},
    )
    assert blk_attempt.status_code == 403

    # Normal user credentials cannot log into /api/admin/login (triggers independent 3-attempt/60s lockout)
    admin_csrf = _csrf_from_html(user_client.get("/admin").get_data(as_text=True))
    for i in range(2):
        bad = user_client.post(
            "/api/admin/login",
            headers={"X-CSRF-Token": admin_csrf},
            json={"username": "alice_user", "password": "AlicePassword123!"},
        )
        assert bad.status_code == 401
        assert bad.get_json()["attempts_remaining"] == 2 - i
    locked_admin = user_client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": admin_csrf},
        json={"username": "alice_user", "password": "AlicePassword123!"},
    )
    assert locked_admin.status_code == 429
    assert locked_admin.get_json()["locked"] is True


def test_admin_monitoring_block_unblock_self_protection_and_audit_tamper(portal_env):
    app, db_file, cfg = portal_env
    provision_admin_cli(
        username="sec_admin",
        password="AdminPassword123!",
        provision_key=cfg.PROVISION_KEY,
        config_cls=cfg,
        db_path=db_file,
    )
    provision_admin_cli(
        username="backup_admin",
        password="BackupAdminPass123!",
        provision_key=cfg.PROVISION_KEY,
        config_cls=cfg,
        db_path=db_file,
    )

    # 1. Create a user 'bob_sensor' and generate 3 failed logins (60s lockout)
    user_client = app.test_client()
    user_csrf = _csrf_from_html(user_client.get("/").get_data(as_text=True))
    assert (
        user_client.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": user_csrf},
            json={"username": "bob_sensor", "password": "BobPassword123!"},
        ).status_code
        == 201
    )

    for _ in range(2):
        assert (
            user_client.post(
                "/api/operator/login",
                headers={"X-CSRF-Token": user_csrf},
                json={"username": "bob_sensor", "password": "WrongPassword!"},
            ).status_code
            == 401
        )
    lock_resp = user_client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": user_csrf},
        json={"username": "bob_sensor", "password": "WrongPassword!"},
    )
    assert lock_resp.status_code == 429

    # Simulate 60s temporary lockout expiration and verify user can log in again before admin block
    guard = app.extensions["operator_login_guard"]
    for rec in guard._records.values():
        rec["locked_until"] = time.monotonic() - 1.0
    bob_login = user_client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": user_csrf},
        json={"username": "bob_sensor", "password": "BobPassword123!"},
    )
    assert bob_login.status_code == 200
    user_csrf = bob_login.get_json()["csrf_token"]
    assert user_client.get("/api/devices").status_code == 200

    # 2. Authenticate Administrator on a separate test client
    admin_client = app.test_client()
    admin_html = admin_client.get("/admin").get_data(as_text=True)
    # Ensure HTML template exposes zero secrets before auth
    assert "BobPassword" not in admin_html
    assert "password_hash" not in admin_html
    admin_csrf = _csrf_from_html(admin_html)

    adm_in = admin_client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": admin_csrf},
        json={"username": "sec_admin", "password": "AdminPassword123!"},
    )
    assert adm_in.status_code == 200
    adm_csrf = adm_in.get_json()["csrf_token"]

    # Overview & suspicious monitoring identify bob_sensor cleanly
    ov = admin_client.get("/api/admin/overview").get_json()
    assert ov["total_registered_users"] == 1
    assert ov["suspicious_accounts"] == 1
    sus = admin_client.get("/api/admin/users?suspicious_only=true").get_json()
    assert sus["count"] == 1
    assert sus["users"][0]["username"] == "bob_sensor"
    assert sus["users"][0]["failed_attempts_total"] == 3
    assert sus["users"][0]["lockout_count"] == 1

    # Missing confirmation or missing reason is rejected
    assert (
        admin_client.post(
            "/api/admin/users/bob_sensor/block",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "test", "confirmed": False},
        ).status_code
        == 400
    )
    assert (
        admin_client.post(
            "/api/admin/users/bob_sensor/block",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "", "confirmed": True},
        ).status_code
        == 400
    )

    # 3. Admin blocks bob_sensor -> active session invalidated AND future login fails (403)
    blk = admin_client.post(
        "/api/admin/users/bob_sensor/block",
        headers={"X-CSRF-Token": adm_csrf},
        json={"reason": "Repeated brute-force failures", "confirmed": True},
    )
    assert blk.status_code == 200
    assert blk.get_json()["is_admin_blocked"] is True

    # Bob's existing active session is immediately rejected
    assert user_client.get("/api/devices").status_code == 401
    # Bob's fresh login is rejected with HTTP 403 ACCOUNT_ADMIN_BLOCKED even with valid password
    blocked_try = user_client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": user_csrf},
        json={"username": "bob_sensor", "password": "BobPassword123!"},
    )
    assert blocked_try.status_code == 403
    assert blocked_try.get_json()["error"] == "ACCOUNT_ADMIN_BLOCKED"

    # Self-block & last-admin protection
    assert (
        admin_client.post(
            "/api/admin/users/sec_admin/block",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "self", "confirmed": True},
        ).status_code
        == 400
    )
    assert (
        admin_client.post(
            "/api/admin/admins/sec_admin/deactivate",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "self", "confirmed": True},
        ).status_code
        == 400
    )
    assert (
        admin_client.post(
            "/api/admin/admins/backup_admin/deactivate",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "Retire secondary admin", "confirmed": True},
        ).status_code
        == 200
    )

    # Only 'sec_admin' remains active -> cannot remove last active admin even from another session/caller
    app.extensions["admin_manager"].provision_admin(
        username="temp_admin",
        password="TempAdminPassword123!",
        provisioned_by="test",
    )
    adm2_in = admin_client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": adm_csrf},
        json={"username": "temp_admin", "password": "TempAdminPassword123!"},
    )
    adm2_csrf = adm2_in.get_json()["csrf_token"]
    assert (
        admin_client.post(
            "/api/admin/admins/sec_admin/deactivate",
            headers={"X-CSRF-Token": adm2_csrf},
            json={"reason": "disable peer", "confirmed": True},
        ).status_code
        == 200
    )
    # Now temp_admin is the last active admin -> trying to disable via AdminManager raises LAST_ADMIN_PROTECTED
    with pytest.raises(AdminPortalError) as exc_info:
        app.extensions["admin_manager"].deactivate_admin("sec_admin", "temp_admin", "last admin")
    assert exc_info.value.code == "LAST_ADMIN_PROTECTED"

    # Log back in as sec_admin? Switch temp_admin -> unblock bob_sensor
    unblk = admin_client.post(
        "/api/admin/users/bob_sensor/unblock",
        headers={"X-CSRF-Token": adm2_csrf},
        json={"reason": "Verified operator identity", "confirmed": True},
    )
    assert unblk.status_code == 200
    assert (
        user_client.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": user_csrf},
            json={"username": "bob_sensor", "password": "BobPassword123!"},
        ).status_code
        == 200
    )

    # 4. Security Activity Logs & Audit Logs + Tamper Detection
    sec_logs = admin_client.get("/api/admin/security-logs?limit=50").get_json()
    ev_types = {l["event_type"] for l in sec_logs["logs"]}
    assert "ADMIN_BLOCKED_ACCOUNT" in ev_types
    assert "ADMIN_UNBLOCKED_ACCOUNT" in ev_types
    assert "BLOCKED_ACCOUNT_LOGIN_ATTEMPT" in ev_types
    assert sec_logs["all_verified"] is True

    audit_before = admin_client.get("/api/admin/audit-logs?limit=50").get_json()
    assert audit_before["count"] >= 4
    assert audit_before["all_verified"] is True
    assert audit_before["tampered_count"] == 0

    # Directly mutate one audit row in SQLite without updating HMAC -> portal flags tampering!
    conn = sqlite3.connect(db_file)
    conn.execute("UPDATE admin_audit_logs SET reason = 'Forged reason' WHERE action = 'BLOCK_ACCOUNT';")
    conn.commit()
    conn.close()

    audit_after = admin_client.get("/api/admin/audit-logs?limit=50").get_json()
    assert audit_after["all_verified"] is False
    assert audit_after["tampered_count"] == 1
    tampered_rows = [row for row in audit_after["logs"] if not row["integrity_verified"]]
    assert len(tampered_rows) == 1
    assert tampered_rows[0]["reason"] == "Forged reason"


def test_auth_and_rbac_violations_flagged_while_lab_tests_are_not_and_device_quarantine_works(portal_env):
    app, db_file, cfg = portal_env
    provision_admin_cli(
        username="sec_admin",
        password="AdminPassword123!",
        provision_key=cfg.PROVISION_KEY,
        config_cls=cfg,
        db_path=db_file,
    )

    user_client = app.test_client()
    user_csrf = _csrf_from_html(user_client.get("/").get_data(as_text=True))
    assert (
        user_client.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": user_csrf},
            json={"username": "msj_demo", "password": "UserPass123!"},
        ).status_code
        == 201
    )

    # 1. Authorized operator signs in and runs Live Gateway + Attack Lab tests -> must NOT flag user as hostile
    login_ok = user_client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": user_csrf},
        json={"username": "msj_demo", "password": "UserPass123!"},
    )
    assert login_ok.status_code == 200
    csrf_tok = login_ok.get_json()["csrf_token"]

    assert (
        user_client.post(
            "/api/sensor/test-transmission",
            headers={"X-CSRF-Token": csrf_tok},
            json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "integrity", "value": 150.0},
        ).status_code
        == 400
    )
    assert (
        user_client.post(
            "/api/simulate/attack",
            headers={"X-CSRF-Token": csrf_tok},
            json={"scenario": "tampered", "device_id": "WATER_001"},
        ).status_code
        == 200
    )

    admin_client = app.test_client()
    admin_csrf = _csrf_from_html(admin_client.get("/admin").get_data(as_text=True))
    adm_in = admin_client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": admin_csrf},
        json={"username": "sec_admin", "password": "AdminPassword123!"},
    )
    assert adm_in.status_code == 200
    adm_csrf = adm_in.get_json()["csrf_token"]

    clean_detail = admin_client.get("/api/admin/users/msj_demo").get_json()["account"]
    assert clean_detail["suspicious"] is False
    assert clean_detail["suspicious_actions_count"] == 0

    # 2. Real auth/RBAC violations (failed login + unauthorized /api/admin access) DO flag msj_demo
    assert user_client.get("/api/admin/overview").status_code == 403
    assert (
        user_client.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": csrf_tok},
            json={"username": "msj_demo", "password": "WrongPassword!"},
        ).status_code
        == 401
    )

    flagged_detail = admin_client.get("/api/admin/users/msj_demo").get_json()
    acc = flagged_detail["account"]
    assert acc["suspicious"] is True
    assert acc["failed_attempts_total"] == 1
    assert acc["suspicious_actions_count"] == 1
    ev_types = {ev["event_type"] for ev in flagged_detail["security_events"]}
    assert "OPERATOR_LOGIN_FAILED" in ev_types
    assert "ADMIN_UNAUTHORIZED_ACCESS" in ev_types

    # 3. IoT Device Quarantine blocks telemetry from compromised sensor & logs to tamper-verified audit chain
    devs_before = admin_client.get("/api/admin/devices").get_json()["devices"]
    water = next(d for d in devs_before if d["device_id"] == "WATER_001")
    assert water["is_active"] is True
    assert water["rejected_events"] >= 1

    # Confirmation required
    assert (
        admin_client.post(
            "/api/admin/devices/WATER_001/quarantine",
            headers={"X-CSRF-Token": adm_csrf},
            json={"reason": "Compromised sensor", "confirmed": False},
        ).status_code
        == 400
    )

    quar = admin_client.post(
        "/api/admin/devices/WATER_001/quarantine",
        headers={"X-CSRF-Token": adm_csrf},
        json={"reason": "Repeated tamper alerts detected on WATER_001", "confirmed": True},
    )
    assert quar.status_code == 200
    assert quar.get_json()["status"] == "QUARANTINED"

    # Gateway now rejects WATER_001 telemetry at challenge/ingestion while quarantined
    tx_blocked = user_client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf_tok},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal", "value": 140.0},
    )
    assert tx_blocked.status_code in (400, 403)
    assert tx_blocked.get_json()["accepted"] is False

    # Restore WATER_001 -> telemetry works normally again
    restored = admin_client.post(
        "/api/admin/devices/WATER_001/restore",
        headers={"X-CSRF-Token": adm_csrf},
        json={"reason": "Sensor key inspected and cleared", "confirmed": True},
    )
    assert restored.status_code == 200
    assert restored.get_json()["status"] == "ACTIVE"

    tx_ok = user_client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf_tok},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal", "value": 140.0},
    )
    assert tx_ok.status_code == 201
    assert tx_ok.get_json()["accepted"] is True

    audit_data = admin_client.get("/api/admin/audit-logs?limit=20").get_json()
    actions = {a["action"] for a in audit_data["logs"]}
    assert "QUARANTINE_DEVICE" in actions
    assert "RESTORE_DEVICE" in actions
    assert audit_data["all_verified"] is True
