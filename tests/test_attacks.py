"""End-to-end v2 attack simulation tests against the actual Flask gateway."""

import pytest

from app import create_app
from config import TestConfig
from simulator.attack_simulator import AttackSimulator, make_flask_client_transport


@pytest.fixture()
def attack_env(tmp_path):
    db_file = str(tmp_path / "test_attacks.db")
    creds_file = str(tmp_path / "test_sim_creds.json")
    app = create_app(config_class=TestConfig, db_path=db_file)
    app.config["SIMULATOR_CREDENTIALS_PATH"] = creds_file
    return app, creds_file


def test_all_attack_scenarios_via_simulator(attack_env):
    app, creds_file = attack_env
    sim = AttackSimulator(
        transport=make_flask_client_transport(app),
        credentials_path=creds_file,
        provision_key=TestConfig.PROVISION_KEY,
        operator_key=TestConfig.OPERATOR_KEY,
    )
    results = sim.run_all(target_device_id="WATER_001")
    by_name = {r["scenario"]: r for r in results}

    assert by_name["normal"]["actual_outcome"] == "VERIFIED"
    assert by_name["normal"]["http_status"] == 201
    assert by_name["normal"]["gateway_response"]["stored_in_trusted_db"] is True

    assert by_name["tampered"]["actual_outcome"] == "REJECTED"
    assert by_name["tampered"]["gateway_response"]["error_code"] == "INTEGRITY_FAILURE"
    assert by_name["tampered"]["gateway_response"]["failure_layer"] == "integrity"
    assert by_name["tampered"]["gateway_response"]["stored_in_trusted_db"] is False

    assert by_name["tampered_integrity"]["actual_outcome"] == "REJECTED"
    assert by_name["tampered_integrity"]["gateway_response"]["error_code"] == "INTEGRITY_FAILURE"
    assert by_name["tampered_integrity"]["gateway_response"]["failure_layer"] == "integrity"

    assert by_name["encryption_failure"]["actual_outcome"] == "REJECTED"
    assert by_name["encryption_failure"]["gateway_response"]["error_code"] == "DECRYPTION_FAILED"
    assert by_name["encryption_failure"]["gateway_response"]["failure_layer"] == "encryption"

    assert by_name["replay"]["actual_outcome"] == "REJECTED"
    assert by_name["replay"]["baseline_emitted"] is False
    assert by_name["replay"]["gateway_response"]["error_code"] == "REPLAY_ATTACK"
    assert by_name["replay"]["gateway_response"]["failure_layer"] == "replay_protection"
    assert by_name["replay"]["gateway_response"]["stored_in_trusted_db"] is False

    assert by_name["expired_challenge"]["actual_outcome"] == "REJECTED"
    assert by_name["expired_challenge"]["gateway_response"]["error_code"] == "CHALLENGE_EXPIRED"
    assert by_name["expired_challenge"]["gateway_response"]["failure_layer"] == "authentication"

    assert by_name["unregistered"]["actual_outcome"] == "REJECTED"
    assert by_name["unregistered"]["gateway_response"]["error_code"] == "UNREGISTERED_DEVICE"

    assert by_name["invalid_auth"]["actual_outcome"] == "REJECTED"
    assert by_name["invalid_auth"]["gateway_response"]["error_code"] == "INVALID_AUTH_PROOF"
    assert by_name["invalid_auth"]["gateway_response"]["failure_layer"] == "authentication"

    assert by_name["malformed"]["actual_outcome"] == "REJECTED"
    assert by_name["malformed"]["gateway_response"]["error_code"] == "MALFORMED_DATA"
    assert by_name["malformed"]["gateway_response"]["failure_layer"] == "data_validation"


def test_simulate_attack_api_endpoint(attack_env):
    app, _ = attack_env
    client = app.test_client()

    resp = client.post(
        "/api/simulate/attack",
        headers={"X-Operator-Key": TestConfig.OPERATOR_KEY},
        json={"scenario": "all", "device_id": "WATER_001"},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["count"] == 9

    stats = client.get("/api/statistics").get_json()
    # Exactly 1 normal verified packet + 8 rejected attack verdicts (no extra replay baseline)
    assert stats["overview"]["verified_messages"] == 1
    assert stats["overview"]["rejected_messages"] == 8


def test_standalone_replay_on_fresh_device_identifies_baseline(attack_env):
    app, creds_file = attack_env
    sim = AttackSimulator(
        transport=make_flask_client_transport(app),
        credentials_path=creds_file,
        provision_key=TestConfig.PROVISION_KEY,
        operator_key=TestConfig.OPERATOR_KEY,
    )
    res = sim.run_scenario("replay", target_device_id="TEMP_001")
    assert res["actual_outcome"] == "REJECTED"
    assert res["baseline_emitted"] is True
    assert "initial valid baseline packet" in (res["baseline_note"] or "")
    assert res["gateway_response"]["error_code"] == "CHALLENGE_REUSED"


def test_simulate_attack_returns_429_instead_of_500_when_rate_limited(tmp_path):
    from config import TestConfig

    class VeryLowRateLimitConfig(TestConfig):
        CHALLENGE_RATE_LIMIT_COUNT = 2
        CHALLENGE_RATE_LIMIT_WINDOW_SECONDS = 60

    app = create_app(VeryLowRateLimitConfig, db_path=str(tmp_path / "rl.db"))
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "rl_creds.json")
    client = app.test_client()

    resp = client.post(
        "/api/simulate/attack",
        headers={"X-Operator-Key": VeryLowRateLimitConfig.OPERATOR_KEY},
        json={"scenario": "all", "device_id": "POWER_001"},
    )
    assert resp.status_code == 429
    body = resp.get_json()
    assert body["error"] == "RATE_LIMIT_EXCEEDED"
    assert "POWER_001" in body["message"]
