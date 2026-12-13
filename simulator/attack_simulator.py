"""Attack simulation suite exercising the real TrustMesh v2 3-layer Flask gateway."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import json
import logging
import time
from typing import Any, Callable, Optional

import requests

from backend.security.bound_integrity import compute_bound_integrity_mac
from backend.security.encryption import decode_key_b64, generate_device_key
from backend.security.key_derivation import derive_device_keys
from config import Config
from simulator.device import (
    DEFAULT_DEVICES,
    SimulatedIoTDevice,
    load_credential_store,
    save_credential_store,
)

logger = logging.getLogger("trustmesh.attack_simulator")

VALID_SCENARIOS = {
    "normal",
    "tampered",
    "replay",
    "unregistered",
    "invalid_auth",
    "malformed",
    "expired_challenge",
    "tampered_integrity",
    "encryption_failure",
}


class AttackSimulationError(RuntimeError):
    """Structured error raised when an attack scenario cannot be executed."""

    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


@dataclass
class HttpTransport:
    """Thin transport abstraction allowing live HTTP or Flask test_client execution."""

    get_fn: Callable[..., tuple[int, dict[str, Any]]]
    post_fn: Callable[[str, Any, Optional[dict[str, str]]], tuple[int, dict[str, Any]]]


def make_requests_transport(base_url: str, timeout: float = 5.0) -> HttpTransport:
    base = base_url.rstrip("/")

    def _get(path: str, headers: Optional[dict[str, str]] = None) -> tuple[int, dict[str, Any]]:
        r = requests.get(f"{base}{path}", headers=headers or {}, timeout=timeout)
        return r.status_code, r.json()

    def _post(
        path: str, payload: Any, headers: Optional[dict[str, str]] = None
    ) -> tuple[int, dict[str, Any]]:
        r = requests.post(f"{base}{path}", json=payload, headers=headers or {}, timeout=timeout)
        return r.status_code, r.json()

    return HttpTransport(get_fn=_get, post_fn=_post)


def make_flask_client_transport(app: Any) -> HttpTransport:
    client = app.test_client()

    def _get(path: str, headers: Optional[dict[str, str]] = None) -> tuple[int, dict[str, Any]]:
        r = client.get(path, headers=headers or {})
        return r.status_code, r.get_json() or {}

    def _post(
        path: str, payload: Any, headers: Optional[dict[str, str]] = None
    ) -> tuple[int, dict[str, Any]]:
        r = client.post(path, json=payload, headers=headers or {})
        return r.status_code, r.get_json() or {}

    return HttpTransport(get_fn=_get, post_fn=_post)


class AttackSimulator:
    """Runs realistic v2 security test scenarios against the TrustMesh backend."""

    def __init__(
        self,
        transport: HttpTransport,
        credentials_path: str = Config.SIMULATOR_CREDENTIALS_PATH,
        provision_key: str = Config.PROVISION_KEY,
        operator_key: str = Config.OPERATOR_KEY,
    ) -> None:
        self.transport = transport
        self.credentials_path = credentials_path
        self.provision_key = provision_key
        self.operator_key = operator_key

    def _get_or_provision_device(self, preferred_device_id: str = "WATER_001") -> SimulatedIoTDevice:
        """Obtain a registered device with valid local credentials synced to server seq & epoch."""
        store = load_credential_store(self.credentials_path)
        op_headers = {"X-Operator-Key": self.operator_key} if self.operator_key else None
        status, dev_resp = self.transport.get_fn("/api/devices", op_headers)
        if status != 200:
            raise RuntimeError(f"Failed to query /api/devices (HTTP {status}).")

        server_devices = {d["device_id"]: d for d in dev_resp.get("devices", [])}
        spec = next(
            (d for d in DEFAULT_DEVICES if d["device_id"] == preferred_device_id),
            {
                "device_id": preferred_device_id,
                "device_name": f"Probe Sensor {preferred_device_id}",
                "device_type": "water_level",
                "location": "Sector 1 - Gateway Test",
            },
        )

        target_id = spec["device_id"]
        if target_id in server_devices and target_id not in store:
            target_id = "PROBE_WATER_001"
            spec = {
                "device_id": target_id,
                "device_name": "Attack Probe Sensor 01",
                "device_type": "water_level",
                "location": "Verification Sandbox",
            }

        if target_id not in server_devices:
            prov_headers = {"X-Provision-Key": self.provision_key} if self.provision_key else None
            reg_status, reg_body = self.transport.post_fn("/api/device/register", spec, prov_headers)
            if reg_status not in (200, 201):
                raise RuntimeError(f"Unable to register device '{target_id}': {reg_body}")
            store[target_id] = {
                "device_key_b64": reg_body["credentials"]["device_key_b64"],
                "auth_token": reg_body["credentials"]["auth_token"],
                "key_epoch_id": reg_body["credentials"].get("key_epoch_id"),
                "device_type": spec["device_type"],
            }
            save_credential_store(self.credentials_path, store)
            last_seq = 0
            epoch_hex = reg_body["credentials"].get("key_epoch_id")
        else:
            last_seq = int(server_devices[target_id].get("last_seq_num", 0))
            epoch_hex = server_devices[target_id].get("key_epoch_id") or store[target_id].get("key_epoch_id")

        cred = store[target_id]
        epoch_bytes = bytes.fromhex(epoch_hex) if isinstance(epoch_hex, str) and len(epoch_hex) == 32 else None
        return SimulatedIoTDevice(
            device_id=target_id,
            device_name=spec["device_name"],
            device_type=spec["device_type"],
            location=spec.get("location", ""),
            device_key=decode_key_b64(cred["device_key_b64"]),
            auth_token=cred["auth_token"],
            seq_num=last_seq,
            key_epoch_id=epoch_bytes,
        )

    def _request_challenge(
        self, device: SimulatedIoTDevice, ttl_seconds: int = 60
    ) -> dict[str, Any]:
        status, ch_body = self.transport.post_fn(
            "/api/auth/challenge",
            {"device_id": device.device_id, "ttl_seconds": ttl_seconds},
            {"X-Device-Token": device.auth_token},
        )
        if status != 201:
            err_code = str(ch_body.get("error", "CHALLENGE_ERROR"))
            msg = str(ch_body.get("message", f"Challenge issuance failed for '{device.device_id}'."))
            raise AttackSimulationError(status, err_code, msg)
        return ch_body

    def run_scenario(
        self, scenario: str, target_device_id: str = "WATER_001"
    ) -> dict[str, Any]:
        """Execute a single scenario against /api/sensor/data and return the real result."""
        scenario = scenario.lower().strip()
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario}'.")

        if scenario == "unregistered":
            rogue_key = generate_device_key()
            rogue = SimulatedIoTDevice(
                device_id="ROGUE_999",
                device_name="Unregistered Rogue Node",
                device_type="water_level",
                location="Unknown",
                device_key=rogue_key,
                auth_token="forged-rogue-token",
                key_epoch_id=bytes(16),
            )
            fake_challenge = {
                "challenge_id": "00" * 16,
                "key_epoch_id": "00" * 16,
                "server_nonce": base64.b64encode(b"\x11" * 32).decode("ascii"),
                "encryption_nonce": base64.b64encode(b"\x22" * 12).decode("ascii"),
            }
            envelope = rogue.build_v2_packet(challenge=fake_challenge)
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "unregistered",
                "title": "Unregistered / Fake Device",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": rogue.device_id,
                "gateway_response": resp_body,
            }

        device = self._get_or_provision_device(target_device_id)

        if scenario == "normal":
            challenge = self._request_challenge(device)
            envelope = device.build_v2_packet(challenge=challenge)
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "normal",
                "title": "Normal v2 Authenticated Telemetry",
                "expected_outcome": "VERIFIED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "expired_challenge":
            challenge = self._request_challenge(device, ttl_seconds=1)
            time.sleep(1.15)
            envelope = device.build_v2_packet(challenge=challenge)
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "expired_challenge",
                "title": "Expired Authentication Challenge",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "invalid_auth":
            challenge = self._request_challenge(device)
            envelope = device.build_v2_packet(challenge=challenge)
            envelope["auth_proof"] = "0" * 64
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "invalid_auth",
                "title": "Incorrect Challenge-Response Auth Proof",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "tampered":
            challenge = self._request_challenge(device)
            envelope = device.build_v2_packet(challenge=challenge)
            ct_bytes = bytearray(base64.b64decode(envelope["ciphertext"]))
            ct_bytes[0] ^= 0xFF
            envelope["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "tampered",
                "title": "Modified Ciphertext in Transit",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "tampered_integrity":
            challenge = self._request_challenge(device)
            envelope = device.build_v2_packet(challenge=challenge)
            envelope["integrity_mac"] = "f" * 64
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "tampered_integrity",
                "title": "Tampered Bound-Integrity MAC / Header",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "encryption_failure":
            challenge = self._request_challenge(device)
            envelope = device.build_v2_packet(challenge=challenge)
            ct_bytes = bytearray(base64.b64decode(envelope["ciphertext"]))
            ct_bytes[0] ^= 0xAA
            corrupted_ct = bytes(ct_bytes)
            envelope["ciphertext"] = base64.b64encode(corrupted_ct).decode("ascii")
            keys = derive_device_keys(device.device_key, device.device_id, device.key_epoch_id)
            envelope["integrity_mac"] = compute_bound_integrity_mac(
                k_int=keys.k_int,
                device_id=device.device_id,
                sensor_type=device.device_type,
                seq_num=envelope["seq_num"],
                timestamp=envelope["timestamp"],
                challenge_id=bytes.fromhex(envelope["challenge_id"]),
                nonce=base64.b64decode(envelope["nonce"]),
                ciphertext=corrupted_ct,
            )
            http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
            return {
                "scenario": "encryption_failure",
                "title": "Authenticated Decryption / Tag Failure",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "gateway_response": resp_body,
            }

        if scenario == "replay":
            baseline_emitted = False
            baseline_note = None
            if device.seq_num == 0:
                ch = self._request_challenge(device)
                baseline_env = device.build_v2_packet(challenge=ch)
                base_status, _ = self.transport.post_fn("/api/sensor/data", baseline_env, None)
                baseline_emitted = base_status in (200, 201)
                baseline_note = (
                    f"Sent initial valid baseline packet (seq={baseline_env['seq_num']}) because "
                    f"'{device.device_id}' had 0 prior readings; then replayed that consumed packet."
                )
                http_status, resp_body = self.transport.post_fn("/api/sensor/data", baseline_env, None)
                replayed_seq = baseline_env["seq_num"]
            else:
                replayed_seq = device.seq_num
                ch = self._request_challenge(device)
                replay_env = device.build_v2_packet(challenge=ch, seq_override=replayed_seq)
                http_status, resp_body = self.transport.post_fn("/api/sensor/data", replay_env, None)

            return {
                "scenario": "replay",
                "title": "Replay Attack (Reused Sequence #)",
                "expected_outcome": "REJECTED",
                "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
                "http_status": http_status,
                "device_id": device.device_id,
                "replayed_seq_num": replayed_seq,
                "baseline_emitted": baseline_emitted,
                "baseline_note": baseline_note,
                "gateway_response": resp_body,
            }

        spec_bounds = Config.SENSOR_SPECS[device.device_type]
        bad_sensor_payload = {
            "sensor_type": device.device_type,
            "metric_name": spec_bounds["metric_name"],
            "value": spec_bounds["min_valid"] - 1000.0,
            "unit": spec_bounds["unit"],
        }
        challenge = self._request_challenge(device)
        envelope = device.build_v2_packet(challenge=challenge, reading=bad_sensor_payload)
        http_status, resp_body = self.transport.post_fn("/api/sensor/data", envelope, None)
        return {
            "scenario": "malformed",
            "title": "Malformed / Out-of-Bounds Sensor Data",
            "expected_outcome": "REJECTED",
            "actual_outcome": "VERIFIED" if resp_body.get("accepted") else "REJECTED",
            "http_status": http_status,
            "device_id": device.device_id,
            "gateway_response": resp_body,
        }

    def run_all(self, target_device_id: str = "WATER_001") -> list[dict[str, Any]]:
        """Run all security and attack scenarios sequentially."""
        ordered = [
            "normal",
            "tampered",
            "tampered_integrity",
            "encryption_failure",
            "replay",
            "expired_challenge",
            "unregistered",
            "invalid_auth",
            "malformed",
        ]
        return [self.run_scenario(s, target_device_id=target_device_id) for s in ordered]


def run_attack_scenario_via_client(
    app: Any,
    scenario: str,
    target_device_id: str = "WATER_001",
    credentials_path: str = Config.SIMULATOR_CREDENTIALS_PATH,
    provision_key: str = Config.PROVISION_KEY,
    operator_key: str = Config.OPERATOR_KEY,
) -> list[dict[str, Any]]:
    """Invoke AttackSimulator using Flask's internal test_client for /api/simulate/attack."""
    sim = AttackSimulator(
        transport=make_flask_client_transport(app),
        credentials_path=credentials_path,
        provision_key=provision_key,
        operator_key=operator_key,
    )
    if scenario == "all":
        return sim.run_all(target_device_id=target_device_id)
    return [sim.run_scenario(scenario, target_device_id=target_device_id)]


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="TrustMesh Attack Simulation Suite")
    parser.add_argument(
        "--url",
        default=f"http://{Config.HOST}:{Config.PORT}",
        help="Base URL of the running TrustMesh Flask gateway",
    )
    parser.add_argument(
        "--scenario",
        default="all",
        choices=sorted(VALID_SCENARIOS | {"all"}),
        help="Specific attack scenario to execute (default: all)",
    )
    parser.add_argument(
        "--device-id",
        default="WATER_001",
        help="Target registered device ID (default: WATER_001)",
    )
    parser.add_argument(
        "--provision-key",
        default=Config.PROVISION_KEY,
        help="Provisioning key (X-Provision-Key) if probe device registration is needed",
    )
    parser.add_argument(
        "--operator-key",
        default=Config.OPERATOR_KEY,
        help="Operator key (X-Operator-Key) if querying a protected gateway",
    )
    args = parser.parse_args()

    sim = AttackSimulator(
        transport=make_requests_transport(args.url),
        provision_key=args.provision_key,
        operator_key=args.operator_key,
    )
    results = (
        sim.run_all(target_device_id=args.device_id)
        if args.scenario == "all"
        else [sim.run_scenario(args.scenario, target_device_id=args.device_id)]
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
