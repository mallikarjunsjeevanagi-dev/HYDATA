"""Integration tests for TrustMesh Flask API endpoints and SQLite persistence."""

import sqlite3
import pytest

from app import create_app
from backend.security.encryption import decode_key_b64
from config import TestConfig
from simulator.device import SimulatedIoTDevice


@pytest.fixture()
def client_and_db(tmp_path):
    db_file = str(tmp_path / "test_gateway.db")
    app = create_app(config_class=TestConfig, db_path=db_file)
    app.config["SIMULATOR_CREDENTIALS_PATH"] = str(tmp_path / "test_gateway_credentials.json")
    return app.test_client(), db_file


def test_health_and_empty_endpoints(client_and_db):
    client, _ = client_and_db
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"

    assert client.get("/api/devices").status_code == 200
    assert client.get("/api/readings").status_code == 200
    assert client.get("/api/alerts").status_code == 200
    assert client.get("/api/statistics").status_code == 200


def test_device_registration_hides_secrets_and_processes_telemetry(client_and_db):
    client, db_file = client_and_db

    reg_resp = client.post(
        "/api/device/register",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={
            "device_id": "WATER_001",
            "device_name": "Canal Sensor 1",
            "device_type": "water_level",
            "location": "Sector 4",
        },
    )
    assert reg_resp.status_code == 201
    reg_data = reg_resp.get_json()
    device_key_b64 = reg_data["credentials"]["device_key_b64"]
    auth_token = reg_data["credentials"]["auth_token"]

    # Duplicate registration must be rejected
    dup_resp = client.post(
        "/api/device/register",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={
            "device_id": "WATER_001",
            "device_name": "Canal Sensor 1",
            "device_type": "water_level",
        },
    )
    assert dup_resp.status_code == 409

    # GET /api/devices must never expose keys or token hashes
    list_resp = client.get("/api/devices").get_json()
    assert list_resp["count"] == 1
    dev_json = str(list_resp)
    assert device_key_b64 not in dev_json
    assert auth_token not in dev_json

    # Database must not store plaintext device_key or auth_token
    conn = sqlite3.connect(db_file)
    row_text = str(conn.execute("SELECT * FROM devices").fetchall())
    conn.close()
    assert device_key_b64 not in row_text
    assert auth_token not in row_text

    # Send valid encrypted telemetry
    sim_dev = SimulatedIoTDevice(
        device_id="WATER_001",
        device_name="Canal Sensor 1",
        device_type="water_level",
        location="Sector 4",
        device_key=decode_key_b64(device_key_b64),
        auth_token=auth_token,
    )
    env, hdr = sim_dev.build_encrypted_packet(
        reading={"sensor_type": "water_level", "metric_name": "water_level", "value": 135.4, "unit": "cm"}
    )
    ingest = client.post("/api/sensor/data", json=env, headers=hdr)
    assert ingest.status_code == 201
    ingest_data = ingest.get_json()
    assert ingest_data["accepted"] is True
    assert ingest_data["reading"]["value"] == 135.4

    # Verify readings and statistics reflect the message
    readings = client.get("/api/readings").get_json()
    assert readings["count"] == 1
    assert readings["readings"][0]["seq_num"] == 1

    stats = client.get("/api/statistics").get_json()
    assert stats["overview"]["verified_messages"] == 1
    assert stats["overview"]["rejected_messages"] == 0


def test_dashboard_html_and_anomaly_warning(client_and_db):
    client, _ = client_and_db

    home = client.get("/")
    assert home.status_code == 200
    assert b"TrustMesh" in home.data

    reg = client.post(
        "/api/device/register",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={
            "device_id": "TEMP_001",
            "device_name": "Heat Sensor 1",
            "device_type": "temperature",
            "location": "Plaza",
        },
    ).get_json()

    sim_dev = SimulatedIoTDevice(
        device_id="TEMP_001",
        device_name="Heat Sensor 1",
        device_type="temperature",
        location="Plaza",
        device_key=decode_key_b64(reg["credentials"]["device_key_b64"]),
        auth_token=reg["credentials"]["auth_token"],
    )
    # 72.5 C is physically valid (-50..150) but outside normal band (-5..55)
    env, hdr = sim_dev.build_encrypted_packet(
        reading={
            "sensor_type": "temperature",
            "metric_name": "ambient_temperature",
            "value": 72.5,
            "unit": "C",
        }
    )
    res = client.post("/api/sensor/data", json=env, headers=hdr)
    assert res.status_code == 201
    body = res.get_json()
    assert body["accepted"] is True
    assert body["reading"]["anomaly_flag"] is True

    alerts = client.get("/api/alerts?event_type=ANOMALY_WARNING").get_json()
    assert alerts["count"] == 1


def test_interactive_transmission_reports_real_verification(client_and_db):
    client, _ = client_and_db
    op_hdr = {"X-Operator-Key": TestConfig.OPERATOR_KEY}

    normal = client.post(
        "/api/sensor/test-transmission",
        headers=op_hdr,
        json={"device_id": "WATER_001", "scenario": "normal", "value": 125.5},
    )
    assert normal.status_code == 201
    normal_body = normal.get_json()
    assert normal_body["gateway_decision"] == "ACCEPTED"
    assert normal_body["authentication"] == "PASS"
    assert normal_body["encryption"] == "PASS"
    assert normal_body["integrity"] == "PASS"
    assert normal_body["replay_protection"] == "PASS"
    assert normal_body["data_validation"] == "PASS"

    tampered = client.post(
        "/api/sensor/test-transmission",
        headers=op_hdr,
        json={"device_id": "WATER_001", "scenario": "integrity", "value": 125.5},
    )
    assert tampered.status_code == 400
    tampered_body = tampered.get_json()
    assert tampered_body["gateway_decision"] == "REJECTED"
    assert tampered_body["authentication"] == "PASS"
    assert tampered_body["encryption"] == "FAIL"
    assert tampered_body["integrity"] == "FAIL"
    assert tampered_body["replay_protection"] == "PASS"


def test_interactive_demo_for_authentication_encryption_and_integrity(client_and_db):
    client, _ = client_and_db
    transmission = "/api/sensor/test-transmission"
    op_hdr = {"X-Operator-Key": TestConfig.OPERATOR_KEY}
    payload = {"device_id": "WATER_001", "value": 125.5}

    accepted = client.post(transmission, headers=op_hdr, json={**payload, "scenario": "normal"})
    assert accepted.status_code == 201
    assert accepted.get_json()["gateway_decision"] == "ACCEPTED"

    authentication = client.post(transmission, headers=op_hdr, json={**payload, "scenario": "authentication"})
    authentication_body = authentication.get_json()
    assert authentication.status_code == 401
    assert authentication_body["authentication"] == "FAIL"
    assert authentication_body["encryption"] == "NOT_REACHED"

    encryption = client.post(transmission, headers=op_hdr, json={**payload, "scenario": "encryption"})
    encryption_body = encryption.get_json()
    assert encryption.status_code == 400
    assert encryption_body["authentication"] == "PASS"
    assert encryption_body["encryption"] == "FAIL"
    assert encryption_body["integrity"] == "NOT_REACHED"
    assert encryption_body["gateway_decision"] == "REJECTED"

    integrity = client.post(transmission, headers=op_hdr, json={**payload, "scenario": "integrity"})
    integrity_body = integrity.get_json()
    assert integrity.status_code == 400
    assert integrity_body["authentication"] == "PASS"
    assert integrity_body["encryption"] == "FAIL"
    assert integrity_body["integrity"] == "FAIL"
    assert integrity_body["gateway_decision"] == "REJECTED"

    readings = client.get("/api/readings").get_json()
    assert readings["count"] == 1


def test_sensor_input_validation_uses_selected_sensor_range(client_and_db):
    client, _ = client_and_db
    transmission = "/api/sensor/test-transmission"
    op_hdr = {"X-Operator-Key": TestConfig.OPERATOR_KEY}

    valid_readings = [
        ("WATER_001", 125.5),
        ("TEMP_001", 22.0),
        ("POWER_001", 120.0),
    ]
    for device_id, value in valid_readings:
        response = client.post(
            transmission,
            headers=op_hdr,
            json={"device_id": device_id, "scenario": "normal", "value": value},
        )
        assert response.status_code == 201
        assert response.get_json()["gateway_decision"] == "ACCEPTED"

    out_of_range = client.post(
        transmission,
        headers=op_hdr,
        json={"device_id": "WATER_001", "scenario": "normal", "value": 1001},
    )
    out_of_range_body = out_of_range.get_json()
    assert out_of_range.status_code == 400
    assert out_of_range_body["authentication"] == "PASS"
    assert out_of_range_body["encryption"] == "PASS"
    assert out_of_range_body["integrity"] == "PASS"
    assert out_of_range_body["data_validation"] == "FAIL"

    readings = client.get("/api/readings").get_json()
    assert readings["count"] == len(valid_readings)


def _build_v2_packet(client, device_id, device_type, device_key_b64, key_epoch_hex, auth_token, seq_num, value):
    import base64
    from datetime import datetime, timezone
    from backend.security.bound_integrity import compute_bound_integrity_mac
    from backend.security.challenge_response import compute_challenge_proof
    from backend.security.encryption import build_v2_aad, encrypt_payload_with_nonce
    from backend.security.key_derivation import derive_device_keys

    ch_resp = client.post(
        "/api/auth/challenge",
        headers={"X-Device-Token": auth_token},
        json={"device_id": device_id},
    )
    assert ch_resp.status_code == 201
    ch = ch_resp.get_json()

    device_key = decode_key_b64(device_key_b64)
    epoch_id = bytes.fromhex(key_epoch_hex)
    keys = derive_device_keys(device_key, device_id, epoch_id)

    challenge_id = bytes.fromhex(ch["challenge_id"])
    server_nonce = base64.b64decode(ch["server_nonce"])
    enc_nonce = base64.b64decode(ch["encryption_nonce"])
    timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    auth_proof = compute_challenge_proof(
        k_auth=keys.k_auth,
        device_id=device_id,
        challenge_id=challenge_id,
        server_nonce=server_nonce,
        key_epoch_id=epoch_id,
        seq_num=seq_num,
    )
    aad = build_v2_aad(device_id, device_type, seq_num, timestamp, ch["challenge_id"])
    nonce_b64, ct_b64 = encrypt_payload_with_nonce(
        plaintext={"sensor_type": device_type, "metric_name": "water_level", "value": value, "unit": "cm"},
        key=keys.k_aes_gcm,
        nonce=enc_nonce,
        associated_data=aad,
    )
    integrity_mac = compute_bound_integrity_mac(
        k_int=keys.k_int,
        device_id=device_id,
        sensor_type=device_type,
        seq_num=seq_num,
        timestamp=timestamp,
        challenge_id=challenge_id,
        nonce=enc_nonce,
        ciphertext=base64.b64decode(ct_b64),
    )
    return {
        "protocol_version": "v2",
        "device_id": device_id,
        "sensor_type": device_type,
        "seq_num": seq_num,
        "timestamp": timestamp,
        "challenge_id": ch["challenge_id"],
        "auth_proof": auth_proof,
        "nonce": nonce_b64,
        "ciphertext": ct_b64,
        "integrity_mac": integrity_mac,
    }


def test_v2_gateway_three_layers_and_atomic_rejection(client_and_db):
    client, db_file = client_and_db
    reg = client.post(
        "/api/device/register",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={
            "device_id": "WATER_001",
            "device_name": "Canal v2",
            "device_type": "water_level",
            "location": "Sector 4",
        },
    ).get_json()
    dk = reg["credentials"]["device_key_b64"]
    epoch_hex = reg["credentials"]["key_epoch_id"]
    auth_token = reg["credentials"]["auth_token"]

    # 1. Valid v2 message succeeds across all 3 layers and stores reading
    pkt1 = _build_v2_packet(client, "WATER_001", "water_level", dk, epoch_hex, auth_token, 1, 148.2)
    r1 = client.post("/api/sensor/data", json=pkt1)
    assert r1.status_code == 201
    b1 = r1.get_json()
    assert b1["accepted"] is True
    assert b1["protocol_version"] == "v2"
    assert b1["authentication"] == "PASS"
    assert b1["replay_protection"] == "PASS"
    assert b1["integrity"] == "PASS"
    assert b1["encryption"] == "PASS"
    assert b1["data_validation"] == "PASS"
    assert b1["stored_in_trusted_db"] is True

    # 2. Replaying consumed challenge is rejected at authentication layer and never stored
    r_replay_ch = client.post("/api/sensor/data", json=pkt1)
    assert r_replay_ch.status_code == 409
    b_rep = r_replay_ch.get_json()
    assert b_rep["accepted"] is False
    assert b_rep["failure_layer"] == "authentication"
    assert b_rep["stored_in_trusted_db"] is False

    # 3. Tampering bound integrity MAC fails at integrity layer before decryption
    pkt2 = _build_v2_packet(client, "WATER_001", "water_level", dk, epoch_hex, auth_token, 2, 150.0)
    pkt2_bad_mac = dict(pkt2, integrity_mac="f" * 64)
    r_int = client.post("/api/sensor/data", json=pkt2_bad_mac)
    assert r_int.status_code == 400
    b_int = r_int.get_json()
    assert b_int["error_code"] == "INTEGRITY_FAILURE"
    assert b_int["failure_layer"] == "integrity"
    assert b_int["stored_in_trusted_db"] is False

    # 4. Tampering ciphertext without updating MAC fails bound integrity
    import base64
    pkt2_ct = _build_v2_packet(client, "WATER_001", "water_level", dk, epoch_hex, auth_token, 2, 150.0)
    raw_ct = bytearray(base64.b64decode(pkt2_ct["ciphertext"]))
    raw_ct[0] ^= 0xFF
    pkt2_bad_ct = dict(pkt2_ct, ciphertext=base64.b64encode(bytes(raw_ct)).decode("ascii"))
    r_ct = client.post("/api/sensor/data", json=pkt2_bad_ct)
    assert r_ct.status_code == 400
    assert r_ct.get_json()["failure_layer"] == "integrity"
    assert r_ct.get_json()["stored_in_trusted_db"] is False

    # 5. Rotate key and verify rotated device still succeeds with new epoch
    rot = client.post(
        "/api/device/rotate",
        headers={"X-Provision-Key": TestConfig.PROVISION_KEY},
        json={"device_id": "WATER_001"},
    )
    assert rot.status_code == 200
    rot_creds = rot.get_json()["credentials"]
    assert rot_creds["key_epoch_id"] != epoch_hex

    pkt3 = _build_v2_packet(
        client,
        "WATER_001",
        "water_level",
        rot_creds["device_key_b64"],
        rot_creds["key_epoch_id"],
        rot_creds["auth_token"],
        2,
        155.5,
    )
    r3 = client.post("/api/sensor/data", json=pkt3)
    assert r3.status_code == 201
    assert r3.get_json()["stored_in_trusted_db"] is True

    # Confirm only the 2 accepted readings entered sensor_readings
    conn = sqlite3.connect(db_file)
    assert conn.execute("SELECT COUNT(*) FROM sensor_readings;").fetchone()[0] == 2
    conn.close()


def test_v2_interactive_test_transmission_and_research_feistel_endpoint(client_and_db):
    client, db_file = client_and_db
    endpoint = "/api/sensor/test-transmission"
    op_hdr = {"X-Operator-Key": TestConfig.OPERATOR_KEY}

    # 1. Valid v2 transmission
    ok = client.post(
        endpoint,
        headers=op_hdr,
        json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": "normal", "value": 140.0},
    )
    assert ok.status_code == 201
    ok_body = ok.get_json()
    assert ok_body["gateway_decision"] == "ACCEPTED"
    assert ok_body["stored_in_trusted_db"] is True
    assert ok_body["failure_layer"] is None

    # 2. Separate Layer 1 (authentication), Layer 2 (encryption), Layer 3 (integrity), replay, expired challenge, malformed
    cases = [
        ("authentication", 401, "authentication"),
        ("expired_challenge", 401, "authentication"),
        ("replay", 409, "replay_protection"),
        ("encryption", 400, "encryption"),
        ("modified_ciphertext", 400, "integrity"),
        ("integrity", 400, "integrity"),
        ("malformed", 400, "data_validation"),
    ]
    for scenario, expected_status, expected_layer in cases:
        res = client.post(
            endpoint,
            headers=op_hdr,
            json={"protocol_version": "v2", "device_id": "WATER_001", "scenario": scenario, "value": 140.0},
        )
        assert res.status_code == expected_status, f"{scenario} gave {res.status_code}: {res.get_json()}"
        body = res.get_json()
        assert body["gateway_decision"] == "REJECTED"
        assert body["failure_layer"] == expected_layer
        assert body["stored_in_trusted_db"] is False

    # 3. Research-only Feistel endpoint works independently and does not touch sensor_readings
    feistel_res = client.post(
        "/api/research/feistel",
        headers=op_hdr,
        json={"sample_text": "WATER_001:140.0cm"},
    )
    assert feistel_res.status_code == 200
    f_body = feistel_res.get_json()
    assert f_body["research_only"] is True
    assert f_body["production_safe"] is False
    assert f_body["rounds"] == 16
    assert f_body["roundtrip_verified"] is True

    conn = sqlite3.connect(db_file)
    assert conn.execute("SELECT COUNT(*) FROM sensor_readings;").fetchone()[0] == 1
    conn.close()


