"""Phase B security tests: authorization, fail-closed provisioning, CSRF, rate limits, and prod guards."""

from datetime import datetime, timedelta, timezone
import re
import sqlite3

from app import create_app
from backend.security.challenge_response import cleanup_expired_challenges, issue_challenge
from config import ProductionConfig, TestConfig


def _extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(rb'<meta name="csrf-token" content="([^"]+)">', html_bytes)
    assert match, "csrf-token meta tag not found in dashboard HTML"
    return match.group(1).decode("utf-8")


def test_missing_or_wrong_provision_key_fails_closed(tmp_path):
    # 1. Missing PROVISION_KEY fails closed (503) on both register and rotate
    class UnconfiguredProv(TestConfig):
        PROVISION_KEY = ""

    app_unconf = create_app(UnconfiguredProv, db_path=str(tmp_path / "unconf.db"))
    c_unconf = app_unconf.test_client()

    reg_resp = c_unconf.post(
        "/api/device/register",
        json={"device_id": "WATER_001", "device_name": "Water 1", "device_type": "water_level"},
    )
    assert reg_resp.status_code == 503
    assert reg_resp.get_json()["error"] == "PROVISIONING_UNCONFIGURED"

    rot_resp = c_unconf.post("/api/device/rotate", json={"device_id": "WATER_001"})
    assert rot_resp.status_code == 503
    assert rot_resp.get_json()["error"] == "PROVISIONING_UNCONFIGURED"

    # 2. Configured PROVISION_KEY rejects missing or wrong X-Provision-Key (401)
    app = create_app(TestConfig, db_path=str(tmp_path / "conf.db"))
    c = app.test_client()

    assert (
        c.post(
            "/api/device/register",
            json={"device_id": "WATER_001", "device_name": "Water 1", "device_type": "water_level"},
        ).status_code
        == 401
    )
    assert (
        c.post(
            "/api/device/register",
            headers={"X-Provision-Key": "wrong-key"},
            json={"device_id": "WATER_001", "device_name": "Water 1", "device_type": "water_level"},
        ).status_code
        == 401
    )

    # Register legitimately first
    ok_reg = c.post(
        "/api/device/register",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={"device_id": "WATER_001", "device_name": "Water 1", "device_type": "water_level"},
    )
    assert ok_reg.status_code == 201

    # Unauthorized rotation attempts must fail
    assert c.post("/api/device/rotate", json={"device_id": "WATER_001"}).status_code == 401
    assert (
        c.post(
            "/api/device/rotate",
            headers={"X-Provision-Key": "wrong-key"},
            json={"device_id": "WATER_001"},
        ).status_code
        == 401
    )


def test_unauthorized_simulation_and_test_transmission_rejected(tmp_path):
    app = create_app(TestConfig, db_path=str(tmp_path / "sim_auth.db"))
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "creds.json")
    client = app.test_client()

    for path in ("/api/simulate/attack", "/api/sensor/test-transmission", "/api/research/feistel"):
        # No operator auth & no session
        r1 = client.post(path, json={"scenario": "normal"})
        assert r1.status_code == 401

        # Wrong operator key
        r2 = client.post(path, headers={"X-Operator-Key": "bad-op-key"}, json={"scenario": "normal"})
        assert r2.status_code == 401


def test_authorized_local_demo_and_csrf_protection(tmp_path):
    app = create_app(TestConfig, db_path=str(tmp_path / "csrf.db"))
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "creds.json")
    client = app.test_client()

    # Localhost GET / sets local-demo operator session & embeds CSRF token
    page = client.get("/")
    assert page.status_code == 200
    csrf_token = _extract_csrf_token(page.data)

    # Session POST without X-CSRF-Token must be blocked (403)
    no_csrf = client.post(
        "/api/sensor/test-transmission",
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal"},
    )
    assert no_csrf.status_code == 403
    assert no_csrf.get_json()["error"] == "CSRF_FAILED"

    # Cross-origin Origin header must be blocked (403)
    cross_origin = client.post(
        "/api/simulate/attack",
        headers={"X-CSRF-Token": csrf_token, "Origin": "https://evil.example"},
        json={"scenario": "normal"},
    )
    assert cross_origin.status_code == 403

    # Valid local-demo browser session + X-CSRF-Token succeeds
    ok_tx = client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf_token},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal", "value": 120.0},
    )
    assert ok_tx.status_code == 201
    assert ok_tx.get_json()["accepted"] is True

    ok_feistel = client.post(
        "/api/research/feistel",
        headers={"X-CSRF-Token": csrf_token},
        json={"sample_text": "WATER_001:120.0cm"},
    )
    assert ok_feistel.status_code == 200
    assert ok_feistel.get_json()["roundtrip_verified"] is True


def test_challenge_flooding_rate_limiting_expiry_and_cleanup(tmp_path):
    class TightLimitsConfig(TestConfig):
        MAX_OUTSTANDING_CHALLENGES_PER_DEVICE = 3
        CHALLENGE_RATE_LIMIT_COUNT = 4
        CHALLENGE_RATE_LIMIT_WINDOW_SECONDS = 60
        CHALLENGE_CLEANUP_RETENTION_SECONDS = 120

    db_path = str(tmp_path / "flood.db")
    app = create_app(TightLimitsConfig, db_path=db_path)
    client = app.test_client()

    reg = client.post(
        "/api/device/register",
        headers={"X-Provision-Key": TightLimitsConfig.PROVISION_KEY},
        json={"device_id": "WATER_001", "device_name": "Water 1", "device_type": "water_level"},
    ).get_json()
    auth_token = reg["credentials"]["auth_token"]

    # 1. Unauthenticated challenge flood must NOT increment nonce counter
    for _ in range(5):
        r = client.post("/api/auth/challenge", json={"device_id": "WATER_001"})
        assert r.status_code == 401

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT next_counter FROM device_nonce_state WHERE device_id='WATER_001'").fetchone()[0] == 0
    conn.close()

    # 2. Outstanding unconsumed challenge limit (3) blocks 4th request (429) without burning nonce
    for _ in range(3):
        r = client.post(
            "/api/auth/challenge",
            headers={"X-Device-Token": auth_token},
            json={"device_id": "WATER_001"},
        )
        assert r.status_code == 201

    blocked_outstanding = client.post(
        "/api/auth/challenge",
        headers={"X-Device-Token": auth_token},
        json={"device_id": "WATER_001"},
    )
    assert blocked_outstanding.status_code == 429
    assert blocked_outstanding.get_json()["error"] == "CHALLENGE_LIMIT_EXCEEDED"

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT next_counter FROM device_nonce_state WHERE device_id='WATER_001'").fetchone()[0] == 3
    conn.close()

    # 3. Expire those 3 challenges and run cleanup safely; next_counter must NOT reset
    db = app.extensions["db"]
    future = datetime.now(timezone.utc) + timedelta(seconds=300)
    expired_count, deleted_count = cleanup_expired_challenges(
        db, retention_seconds=120, rate_limit_window_seconds=60, now_utc=future
    )
    assert expired_count == 3
    assert deleted_count == 3

    # Rate limit via issue_challenge (4/window) still rejects 5th in same window
    t0 = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
    for i in range(4):
        ch = issue_challenge(
            db,
            "WATER_001",
            ttl_seconds=5,
            now_utc=t0 + timedelta(seconds=i),
            max_outstanding=10,
            rate_limit_count=4,
            rate_limit_window_seconds=60,
        )
        # Consume so outstanding stays 0 while testing rate limit
        with db.transaction() as c:
            c.execute("UPDATE auth_challenges SET state='CONSUMED' WHERE challenge_id=?;", (ch.challenge_id,))

    import pytest
    from backend.security.challenge_response import ChallengeError

    with pytest.raises(ChallengeError) as rate_exc:
        issue_challenge(
            db,
            "WATER_001",
            ttl_seconds=5,
            now_utc=t0 + timedelta(seconds=10),
            max_outstanding=10,
            rate_limit_count=4,
            rate_limit_window_seconds=60,
        )
    assert rate_exc.value.code == "RATE_LIMIT_EXCEEDED"

    # Durable nonce counter only advanced for successful issuances (3 + 4 = 7)
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT next_counter FROM device_nonce_state WHERE device_id='WATER_001'").fetchone()[0] == 7
    conn.close()


def test_production_mode_and_beyond_localhost_restrictions(tmp_path):
    class StrictProdTest(ProductionConfig):
        TESTING = True
        MASTER_KEY = b"\x11" * 32
        SECRET_KEY = "prod-test-session-secret-key"
        PROVISION_KEY = "prod-provision-key-32-chars-min!"
        OPERATOR_KEY = "prod-operator-key-32-chars-min!!"
        ALLOW_SIMULATION_ENDPOINTS = False

    app = create_app(StrictProdTest, db_path=str(tmp_path / "prod.db"))
    client = app.test_client()

    # Simulation endpoints disabled in production (403) even with operator key
    assert (
        client.post(
            "/api/simulate/attack",
            headers={"X-Operator-Key": StrictProdTest.OPERATOR_KEY},
            json={"scenario": "normal"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/sensor/test-transmission",
            headers={"X-Operator-Key": StrictProdTest.OPERATOR_KEY},
            json={"scenario": "normal"},
        ).status_code
        == 403
    )

    # GET / in production does NOT auto-grant local demo session
    page = client.get("/")
    csrf = _extract_csrf_token(page.data)
    assert client.get("/api/devices").status_code == 401
    assert client.get("/api/readings").status_code == 401
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/statistics").status_code == 401

    # Sensitive read APIs succeed with X-Operator-Key or operator login session
    assert (
        client.get("/api/devices", headers={"X-Operator-Key": StrictProdTest.OPERATOR_KEY}).status_code
        == 200
    )

    # Browser login flow with CSRF
    bad_login = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"operator_key": "wrong"},
    )
    assert bad_login.status_code == 401

    ok_login = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"operator_key": StrictProdTest.OPERATOR_KEY},
    )
    assert ok_login.status_code == 200
    assert client.get("/api/devices").status_code == 200

    # Exposed beyond localhost (non-loopback X-Forwarded-For) in dev also blocks unauth reads
    class ExposedDevConfig(TestConfig):
        EXPOSED_BEYOND_LOCALHOST = True

    app_exp = create_app(ExposedDevConfig, db_path=str(tmp_path / "exp.db"))
    c_exp = app_exp.test_client()
    assert c_exp.get("/api/devices").status_code == 401
    assert c_exp.get("/api/readings").status_code == 401
    assert c_exp.get("/api/devices", headers={"X-Operator-Key": TestConfig.OPERATOR_KEY}).status_code == 200


def test_operator_login_lockout_logout_and_no_credentials_block(tmp_path):
    class LoginGateConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True
        OPERATOR_MAX_FAILED_ATTEMPTS = 3
        OPERATOR_LOCKOUT_SECONDS = 60

    app = create_app(LoginGateConfig, db_path=str(tmp_path / "gate.db"))
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "gate_creds.json")
    client = app.test_client()

    page = client.get("/")
    assert page.status_code == 200
    csrf = _extract_csrf_token(page.data)

    # Unauthenticated calls without credentials must be blocked (401)
    assert client.get("/api/devices").status_code == 401
    assert client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal"},
    ).status_code == 401

    # 1st attempt: empty credentials -> 401 MISSING_CREDENTIALS (2 remaining)
    r1 = client.post("/api/operator/login", headers={"X-CSRF-Token": csrf}, json={"operator_key": ""})
    assert r1.status_code == 401
    assert r1.get_json()["error"] == "MISSING_CREDENTIALS"
    assert r1.get_json()["attempts_remaining"] == 2

    # 2nd attempt: wrong credentials -> 401 UNAUTHORIZED (1 remaining)
    r2 = client.post("/api/operator/login", headers={"X-CSRF-Token": csrf}, json={"operator_key": "wrong-1"})
    assert r2.status_code == 401
    assert r2.get_json()["attempts_remaining"] == 1

    # 3rd attempt: wrong credentials -> 429 OPERATOR_LOCKED
    r3 = client.post("/api/operator/login", headers={"X-CSRF-Token": csrf}, json={"operator_key": "wrong-2"})
    assert r3.status_code == 429
    assert r3.get_json()["error"] == "OPERATOR_LOCKED"
    assert r3.get_json()["locked"] is True

    # Even VALID key must be blocked while lockout is active
    r_during_lock = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"operator_key": LoginGateConfig.OPERATOR_KEY},
    )
    assert r_during_lock.status_code == 429
    assert r_during_lock.get_json()["error"] == "OPERATOR_LOCKED"

    # Separate fresh client / cleared guard succeeds and explicit logout locks session again
    app.extensions["operator_login_guard"].record_success("127.0.0.1")
    ok = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"operator_key": LoginGateConfig.OPERATOR_KEY},
    )
    assert ok.status_code == 200
    new_csrf = ok.get_json()["csrf_token"]
    assert client.get("/api/devices").status_code == 200

    out = client.post("/api/operator/logout", headers={"X-CSRF-Token": new_csrf})
    assert out.status_code == 200
    assert out.get_json()["authenticated"] is False
    assert client.get("/api/devices").status_code == 401


def test_dash_non_numeric_and_combined_fault_rejected_and_not_stored(tmp_path):
    app = create_app(TestConfig, db_path=str(tmp_path / "dash_input.db"))
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "dash_creds.json")
    client = app.test_client()

    page = client.get("/")
    csrf = _extract_csrf_token(page.data)

    # Lone '-' must be rejected at data_validation and never auto-generate/store
    r_dash = client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal", "value": "-"},
    )
    assert r_dash.status_code == 400
    dash_body = r_dash.get_json()
    assert dash_body["accepted"] is False
    assert dash_body["data_validation"] == "FAIL"
    assert dash_body["failure_layer"] == "data_validation"
    assert dash_body["stored_in_trusted_db"] is False

    # Combined multi-layer fault must be rejected and never stored
    r_combined = client.post(
        "/api/sensor/test-transmission",
        headers={"X-CSRF-Token": csrf},
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "combined"},
    )
    assert r_combined.status_code == 401
    comb_body = r_combined.get_json()
    assert comb_body["accepted"] is False
    assert comb_body["stored_in_trusted_db"] is False
    assert comb_body["failure_layer"] == "authentication"

    # Zero trusted readings stored
    readings = client.get("/api/readings").get_json()
    assert readings["count"] == 0


def test_operator_account_signup_and_pbkdf2_login_lockout(tmp_path):
    class AccountGateConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True
        OPERATOR_MAX_FAILED_ATTEMPTS = 3
        OPERATOR_LOCKOUT_SECONDS = 60

    app = create_app(AccountGateConfig, db_path=str(tmp_path / "acct.db"))
    accounts_file = tmp_path / "operator_accounts.json"
    app.config["OPERATOR_ACCOUNTS_PATH"] = str(accounts_file)
    client = app.test_client()

    page = client.get("/")
    csrf = _extract_csrf_token(page.data)

    # First-time localhost signup opens cleanly and hashes password (no plaintext stored)
    status_before = client.get("/api/operator/status").get_json()
    assert status_before["signup_open"] is True

    reg = client.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf},
        json={"username": "city_admin", "password": "MySecretPassword99!"},
    )
    assert reg.status_code == 201
    assert reg.get_json()["username"] == "city_admin"
    assert "MySecretPassword99!" not in accounts_file.read_text(encoding="utf-8")

    # Public signup automatically closes once an operator account exists
    reg2 = client.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf},
        json={"username": "attacker", "password": "Password123"},
    )
    assert reg2.status_code == 403
    assert reg2.get_json()["error"] == "SIGNUP_CLOSED"

    # Valid username + password unlocks session cleanly
    login_ok = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "city_admin", "password": "MySecretPassword99!"},
    )
    assert login_ok.status_code == 200
    assert login_ok.get_json()["username"] == "city_admin"
    assert client.get("/api/devices").status_code == 200

    # Logout and trigger 3x wrong password lockout
    new_csrf = login_ok.get_json()["csrf_token"]
    assert client.post("/api/operator/logout", headers={"X-CSRF-Token": new_csrf}).status_code == 200
    page2 = client.get("/")
    csrf2 = _extract_csrf_token(page2.data)

    for _ in range(2):
        r = client.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": csrf2},
            json={"username": "city_admin", "password": "wrong"},
        )
        assert r.status_code == 401
    r_lock = client.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf2},
        json={"username": "city_admin", "password": "wrong"},
    )
    assert r_lock.status_code == 429
    assert r_lock.get_json()["error"] == "OPERATOR_LOCKED"


def test_operator_signup_atomic_concurrency_rate_limit_and_prod_guard(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import json

    class RaceConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True
        OPERATOR_REGISTER_RATE_LIMIT = 6

    # 1. Production mode rejects self-registration even with 0 accounts
    class ProdSignupTest(ProductionConfig):
        TESTING = True
        MASTER_KEY = b"\x11" * 32
        SECRET_KEY = "prod-test-session-secret-key"
        PROVISION_KEY = "prod-provision-key-32-chars-min!"
        OPERATOR_KEY = "prod-operator-key-32-chars-min!!"

    prod_app = create_app(ProdSignupTest, db_path=str(tmp_path / "prod_reg.db"))
    prod_app.config["OPERATOR_ACCOUNTS_PATH"] = str(tmp_path / "prod_accts.json")
    pc = prod_app.test_client()
    p_csrf = _extract_csrf_token(pc.get("/").data)
    assert (
        pc.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": p_csrf},
            json={"username": "prod_op", "password": "StrongPassword1"},
        ).status_code
        == 403
    )

    # 2. Concurrent first-account registration allows exactly 1 winner
    app = create_app(RaceConfig, db_path=str(tmp_path / "race.db"))
    accounts_file = tmp_path / "race_accts.json"
    app.config["OPERATOR_ACCOUNTS_PATH"] = str(accounts_file)

    def _attempt(idx: int) -> int:
        c = app.test_client()
        csrf_tok = _extract_csrf_token(c.get("/").data)
        resp = c.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": csrf_tok},
            json={"username": f"racer_{idx}", "password": f"Password{idx}!!"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(_attempt, range(4)))

    assert statuses.count(201) == 1
    assert statuses.count(403) == 3
    stored = json.loads(accounts_file.read_text(encoding="utf-8"))
    assert len(stored) == 1

    # 3. Registration CSRF, type validation, max password length, and rate limiting
    c2 = app.test_client()
    csrf2 = _extract_csrf_token(c2.get("/").data)
    assert c2.post("/api/operator/register", json={"username": "x123", "password": "ValidPass1"}).status_code == 403
    assert c2.post("/api/operator/register", headers={"X-CSRF-Token": csrf2}, json=["bad"]).status_code == 400
    assert (
        c2.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": csrf2},
            json={"username": "valid_u", "password": "A" * 129},
        ).status_code
        == 400
    )
    # 4 prior concurrent + 2 calls above = 6 >= 5 -> subsequent call hits 429 RATE_LIMIT_EXCEEDED
    rate_hit = c2.post(
        "/api/operator/register",
        headers={"X-CSRF-Token": csrf2},
        json={"username": "valid_u", "password": "ValidPass1"},
    )
    assert rate_hit.status_code == 429
    assert rate_hit.get_json()["error"] == "RATE_LIMIT_EXCEEDED"


def test_operator_key_rotation_session_revocation_and_secret_non_exposure(tmp_path):
    import json

    class RotConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True

    app = create_app(RotConfig, db_path=str(tmp_path / "rot.db"))
    accounts_file = tmp_path / "rot_accts.json"
    app.config["OPERATOR_ACCOUNTS_PATH"] = str(accounts_file)
    c = app.test_client()

    csrf = _extract_csrf_token(c.get("/").data)

    # 1. Login with initial .env OPERATOR_KEY, verify session, then rotate OPERATOR_KEY
    ok_env = c.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"operator_key": RotConfig.OPERATOR_KEY},
    )
    assert ok_env.status_code == 200
    assert c.get("/api/devices").status_code == 200

    # Server rotates OPERATOR_KEY -> old session & old key immediately invalidated!
    app.config["OPERATOR_KEY"] = "rotated-new-operator-key-2026!!"
    assert c.get("/api/devices").status_code == 401

    csrf_new = _extract_csrf_token(c.get("/").data)
    assert (
        c.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": csrf_new},
            json={"operator_key": RotConfig.OPERATOR_KEY},
        ).status_code
        == 401
    )
    assert (
        c.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": csrf_new},
            json={"operator_key": "rotated-new-operator-key-2026!!"},
        ).status_code
        == 200
    )

    # 2. Register account, log in, capture cookie, verify pre-logout cookie replay blocked after logout
    c_acct = app.test_client()
    csrf_a = _extract_csrf_token(c_acct.get("/").data)
    assert (
        c_acct.post(
            "/api/operator/register",
            headers={"X-CSRF-Token": csrf_a},
            json={"username": "auditor", "password": "OldPassword123!"},
        ).status_code
        == 201
    )
    login_a = c_acct.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf_a},
        json={"username": "auditor", "password": "OldPassword123!"},
    )
    assert login_a.status_code == 200
    csrf_logged_in = login_a.get_json()["csrf_token"]

    # Rotate password for 'auditor' -> old password & existing session both fail immediately
    rot_resp = c_acct.post(
        "/api/operator/rotate",
        headers={"X-CSRF-Token": csrf_logged_in},
        json={"username": "auditor", "current_password": "OldPassword123!", "new_password": "NewPassword456!"},
    )
    assert rot_resp.status_code == 200
    assert c_acct.get("/api/devices").status_code == 401

    csrf_b = rot_resp.get_json()["csrf_token"]
    assert (
        c_acct.post(
            "/api/operator/login",
            headers={"X-CSRF-Token": csrf_b},
            json={"username": "auditor", "password": "OldPassword123!"},
        ).status_code
        == 401
    )
    login_new = c_acct.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf_b},
        json={"username": "auditor", "password": "NewPassword456!"},
    )
    assert login_new.status_code == 200
    csrf_post_rot = login_new.get_json()["csrf_token"]

    # Capture session cookie header before logout, then log out and attempt replay of old cookie
    saved_cookie_obj = c_acct.get_cookie("session")
    assert saved_cookie_obj is not None
    saved_cookie = saved_cookie_obj.value
    assert c_acct.post("/api/operator/logout", headers={"X-CSRF-Token": csrf_post_rot}).status_code == 200
    assert c_acct.get("/api/devices").status_code == 401

    replay_client = app.test_client()
    replay_client.set_cookie("session", saved_cookie)
    assert replay_client.get("/api/devices").status_code == 401

    # 3. Verify PBKDF2 metadata, unique salt, and zero secret exposure
    stored_rec = json.loads(accounts_file.read_text(encoding="utf-8"))["auditor"]
    assert stored_rec["algorithm"] == "pbkdf2_hmac_sha256"
    assert stored_rec["iterations"] == 200_000
    assert len(bytes.fromhex(stored_rec["salt_hex"])) == 16
    assert "NewPassword456!" not in json.dumps(stored_rec)
    status_payload = str(c_acct.get("/api/operator/status").get_json())
    assert "password_hash" not in status_payload
    assert "salt_hex" not in status_payload
    assert "NewPassword456!" not in status_payload
    assert "rotated-new-operator-key-2026!!" not in status_payload


def test_legacy_operator_account_without_credential_epoch_logs_in_cleanly(tmp_path):
    import hashlib
    import json
    import secrets

    class LegacyAcctConfig(TestConfig):
        REQUIRE_OPERATOR_LOGIN = True

    app = create_app(LegacyAcctConfig, db_path=str(tmp_path / "leg.db"))
    accounts_file = tmp_path / "leg_accts.json"
    app.config["OPERATOR_ACCOUNTS_PATH"] = str(accounts_file)

    salt = secrets.token_bytes(16)
    pw_hash = hashlib.pbkdf2_hmac("sha256", b"LegacyPass123!", salt, 200_000).hex()
    accounts_file.write_text(
        json.dumps(
            {
                "legacy_op": {
                    "username": "legacy_op",
                    "salt_hex": salt.hex(),
                    "password_hash": pw_hash,
                    "created_at": "2026-12-12T20:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )

    c = app.test_client()
    csrf = _extract_csrf_token(c.get("/").data)
    login = c.post(
        "/api/operator/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "legacy_op", "password": "LegacyPass123!"},
    )
    assert login.status_code == 200
    status = c.get("/api/operator/status").get_json()
    assert status["authenticated"] is True
    assert status["username"] == "legacy_op"
    assert c.get("/api/devices").status_code == 200
