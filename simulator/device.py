"""Virtual IoT device representation supporting v2 3-layer security and legacy v1."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Any, Optional

import requests

from backend.security.bound_integrity import compute_bound_integrity_mac
from backend.security.challenge_response import compute_challenge_proof
from backend.security.encryption import (
    build_aad,
    build_v2_aad,
    decode_key_b64,
    encrypt_payload,
    encrypt_payload_with_nonce,
)
from backend.security.key_derivation import derive_device_keys
from simulator.sensor_generator import SensorGenerator


DEFAULT_DEVICES = [
    {
        "device_id": "WATER_001",
        "device_name": "Stormwater Canal Sensor 01",
        "device_type": "water_level",
        "location": "Sector 4 - East Canal",
    },
    {
        "device_id": "TEMP_001",
        "device_name": "Urban Heat Station 01",
        "device_type": "temperature",
        "location": "Central Transit Plaza",
    },
    {
        "device_id": "POWER_001",
        "device_name": "Smart Grid Feeder 01",
        "device_type": "power",
        "location": "Substation North-B",
    },
]


class SimulatedCommunicationError(Exception):
    """Raised when a simulated IoT device experiences a transient network failure."""


class SimulatedIoTDevice:
    """Simulates a constrained Smart City IoT node communicating with TrustMesh."""

    def __init__(
        self,
        device_id: str,
        device_name: str,
        device_type: str,
        location: str,
        device_key: bytes,
        auth_token: str,
        seq_num: int = 0,
        failure_probability: float = 0.0,
        key_epoch_id: Optional[bytes] = None,
    ) -> None:
        self.device_id = device_id
        self.device_name = device_name
        self.device_type = device_type
        self.location = location
        self.device_key = device_key
        self.auth_token = auth_token
        self.seq_num = seq_num
        self.failure_probability = failure_probability
        self.key_epoch_id = key_epoch_id
        self.generator = SensorGenerator()

    def build_encrypted_packet(
        self,
        reading: Optional[dict[str, Any]] = None,
        seq_override: Optional[int] = None,
        inject_anomaly: bool = False,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """Create a legacy v1 AES-256-GCM encrypted telemetry packet."""
        if seq_override is not None:
            next_seq = seq_override
        else:
            self.seq_num += 1
            next_seq = self.seq_num

        timestamp = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        sensor_payload = reading or self.generator.generate(
            self.device_type, inject_anomaly=inject_anomaly
        )
        aad = build_aad(self.device_id, next_seq, timestamp)
        nonce_b64, ciphertext_b64 = encrypt_payload(
            sensor_payload, self.device_key, associated_data=aad
        )

        envelope = {
            "device_id": self.device_id,
            "device_type": self.device_type,
            "seq_num": next_seq,
            "timestamp": timestamp,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
        }
        headers = {
            "Content-Type": "application/json",
            "X-Device-Token": self.auth_token,
        }
        return envelope, headers

    def build_v2_packet(
        self,
        challenge: dict[str, Any],
        reading: Optional[dict[str, Any]] = None,
        seq_override: Optional[int] = None,
        inject_anomaly: bool = False,
    ) -> dict[str, Any]:
        """Create a v2 packet with challenge-response proof, AES-256-GCM, and bound HMAC."""
        epoch_bytes = self.key_epoch_id
        if epoch_bytes is None and challenge.get("key_epoch_id"):
            epoch_bytes = bytes.fromhex(challenge["key_epoch_id"])
        if epoch_bytes is None or len(epoch_bytes) != 16:
            raise ValueError("Valid 16-byte key_epoch_id is required for v2 packets.")

        if seq_override is not None:
            next_seq = seq_override
        else:
            self.seq_num += 1
            next_seq = self.seq_num

        timestamp = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        sensor_payload = reading or self.generator.generate(
            self.device_type, inject_anomaly=inject_anomaly
        )

        keys = derive_device_keys(self.device_key, self.device_id, epoch_bytes)
        challenge_id_hex = str(challenge["challenge_id"])
        challenge_id_bytes = bytes.fromhex(challenge_id_hex)
        server_nonce = base64.b64decode(challenge["server_nonce"])
        enc_nonce = base64.b64decode(challenge["encryption_nonce"])

        auth_proof = compute_challenge_proof(
            k_auth=keys.k_auth,
            device_id=self.device_id,
            challenge_id=challenge_id_bytes,
            server_nonce=server_nonce,
            key_epoch_id=epoch_bytes,
            seq_num=next_seq,
        )
        aad = build_v2_aad(
            device_id=self.device_id,
            sensor_type=self.device_type,
            seq_num=next_seq,
            timestamp=timestamp,
            challenge_id_hex=challenge_id_hex,
        )
        nonce_b64, ciphertext_b64 = encrypt_payload_with_nonce(
            plaintext=sensor_payload,
            key=keys.k_aes_gcm,
            nonce=enc_nonce,
            associated_data=aad,
        )
        integrity_mac = compute_bound_integrity_mac(
            k_int=keys.k_int,
            device_id=self.device_id,
            sensor_type=self.device_type,
            seq_num=next_seq,
            timestamp=timestamp,
            challenge_id=challenge_id_bytes,
            nonce=enc_nonce,
            ciphertext=base64.b64decode(ciphertext_b64),
        )

        return {
            "protocol_version": "v2",
            "device_id": self.device_id,
            "sensor_type": self.device_type,
            "seq_num": next_seq,
            "timestamp": timestamp,
            "challenge_id": challenge_id_hex,
            "auth_proof": auth_proof,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
            "integrity_mac": integrity_mac,
        }

    def send_v2_reading(
        self,
        base_url: str,
        timeout: float = 5.0,
        inject_anomaly: bool = False,
    ) -> dict[str, Any]:
        """Obtain a one-use challenge and send a v2 protected sensor reading."""
        if self.failure_probability > 0 and random.random() < self.failure_probability:
            raise SimulatedCommunicationError(
                f"Simulated packet drop / link timeout for {self.device_id}"
            )

        base = base_url.rstrip("/")
        ch_resp = requests.post(
            f"{base}/api/auth/challenge",
            json={"device_id": self.device_id},
            headers={"X-Device-Token": self.auth_token},
            timeout=timeout,
        )
        ch_resp.raise_for_status()
        challenge = ch_resp.json()

        envelope = self.build_v2_packet(challenge=challenge, inject_anomaly=inject_anomaly)
        resp = requests.post(
            f"{base}/api/sensor/data",
            json=envelope,
            timeout=timeout,
        )
        return {
            "status_code": resp.status_code,
            "response": resp.json(),
            "seq_num": envelope["seq_num"],
        }

    def send_reading(
        self,
        base_url: str,
        timeout: float = 5.0,
        inject_anomaly: bool = False,
    ) -> dict[str, Any]:
        """Transmit telemetry using v2 when key_epoch_id is available, else legacy v1."""
        if self.key_epoch_id is not None:
            return self.send_v2_reading(
                base_url=base_url,
                timeout=timeout,
                inject_anomaly=inject_anomaly,
            )

        if self.failure_probability > 0 and random.random() < self.failure_probability:
            raise SimulatedCommunicationError(
                f"Simulated packet drop / link timeout for {self.device_id}"
            )

        envelope, headers = self.build_encrypted_packet(inject_anomaly=inject_anomaly)
        resp = requests.post(
            f"{base_url.rstrip('/')}/api/sensor/data",
            json=envelope,
            headers=headers,
            timeout=timeout,
        )
        return {
            "status_code": resp.status_code,
            "response": resp.json(),
            "seq_num": envelope["seq_num"],
        }


def load_credential_store(path: str) -> dict[str, dict[str, Any]]:
    """Load locally persisted simulated device credentials."""
    file_path = Path(path)
    if not file_path.exists():
        return {}
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_credential_store(path: str, store: dict[str, dict[str, Any]]) -> None:
    """Persist simulated device credentials locally (gitignored)."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(json.dumps(store, indent=2), encoding="utf-8")


def credentials_to_device(
    spec: dict[str, str],
    cred_entry: dict[str, Any],
    last_seq_num: int = 0,
    failure_probability: float = 0.0,
    key_epoch_hex: Optional[str] = None,
) -> SimulatedIoTDevice:
    """Instantiate a SimulatedIoTDevice from stored credentials."""
    epoch_hex = key_epoch_hex or cred_entry.get("key_epoch_id")
    epoch_bytes = bytes.fromhex(epoch_hex) if isinstance(epoch_hex, str) and len(epoch_hex) == 32 else None
    return SimulatedIoTDevice(
        device_id=spec["device_id"],
        device_name=spec["device_name"],
        device_type=spec["device_type"],
        location=spec.get("location", ""),
        device_key=decode_key_b64(cred_entry["device_key_b64"]),
        auth_token=cred_entry["auth_token"],
        seq_num=last_seq_num,
        failure_probability=failure_probability,
        key_epoch_id=epoch_bytes,
    )
