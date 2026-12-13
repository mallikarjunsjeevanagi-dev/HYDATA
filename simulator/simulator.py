"""CLI runner for the TrustMesh virtual Smart City IoT device fleet."""

from __future__ import annotations

import argparse
import logging
import time
from typing import Any

import requests

from config import Config
from simulator.device import (
    DEFAULT_DEVICES,
    SimulatedCommunicationError,
    SimulatedIoTDevice,
    credentials_to_device,
    load_credential_store,
    save_credential_store,
)

logger = logging.getLogger("trustmesh.simulator")


def ensure_devices_provisioned(
    base_url: str,
    credentials_path: str,
    failure_probability: float = 0.05,
    provision_key: str = Config.PROVISION_KEY,
    operator_key: str = Config.OPERATOR_KEY,
) -> list[SimulatedIoTDevice]:
    """Register WATER_001, TEMP_001, and POWER_001 if needed and sync sequence numbers."""
    store = load_credential_store(credentials_path)
    op_headers = {"X-Operator-Key": operator_key} if operator_key else {}
    resp = requests.get(f"{base_url.rstrip('/')}/api/devices", headers=op_headers, timeout=5.0)
    resp.raise_for_status()
    server_devices: dict[str, dict[str, Any]] = {
        d["device_id"]: d for d in resp.json().get("devices", [])
    }

    fleet: list[SimulatedIoTDevice] = []
    for spec in DEFAULT_DEVICES:
        dev_id = spec["device_id"]
        if dev_id not in server_devices:
            prov_headers = {"X-Provision-Key": provision_key} if provision_key else {}
            reg_resp = requests.post(
                f"{base_url.rstrip('/')}/api/device/register",
                json=spec,
                headers=prov_headers,
                timeout=5.0,
            )
            reg_resp.raise_for_status()
            reg_data = reg_resp.json()
            store[dev_id] = {
                "device_key_b64": reg_data["credentials"]["device_key_b64"],
                "auth_token": reg_data["credentials"]["auth_token"],
                "key_epoch_id": reg_data["credentials"].get("key_epoch_id"),
                "device_type": spec["device_type"],
            }
            save_credential_store(credentials_path, store)
            last_seq = 0
            epoch_hex = reg_data["credentials"].get("key_epoch_id")
            logger.info("Registered new simulated device %s (%s)", dev_id, spec["device_type"])
        else:
            last_seq = int(server_devices[dev_id].get("last_seq_num", 0))
            epoch_hex = server_devices[dev_id].get("key_epoch_id")
            if dev_id not in store:
                raise RuntimeError(
                    f"Device '{dev_id}' exists on server but its local device credentials "
                    f"were not found in '{credentials_path}'. Delete the DB or use matching credentials."
                )

        fleet.append(
            credentials_to_device(
                spec=spec,
                cred_entry=store[dev_id],
                last_seq_num=last_seq,
                failure_probability=failure_probability,
                key_epoch_hex=epoch_hex,
            )
        )

    return fleet


def run_simulator(
    base_url: str,
    interval_seconds: float = 2.5,
    cycles: int = 0,
    failure_probability: float = 0.05,
    anomaly_probability: float = 0.08,
    credentials_path: str = Config.SIMULATOR_CREDENTIALS_PATH,
    provision_key: str = Config.PROVISION_KEY,
    operator_key: str = Config.OPERATOR_KEY,
) -> None:
    """Continuously transmit encrypted telemetry from the three simulated IoT devices."""
    fleet = ensure_devices_provisioned(
        base_url=base_url,
        credentials_path=credentials_path,
        failure_probability=failure_probability,
        provision_key=provision_key,
        operator_key=operator_key,
    )

    logger.info(
        "Starting TrustMesh virtual IoT simulator (%d devices) -> %s",
        len(fleet),
        base_url,
    )
    iteration = 0
    try:
        while cycles <= 0 or iteration < cycles:
            iteration += 1
            for device in fleet:
                inject_anomaly = (iteration % 12 == 0 and device.device_id == "TEMP_001") or (
                    anomaly_probability > 0 and (hash((iteration, device.device_id)) % 100) < int(anomaly_probability * 100)
                )
                try:
                    result = device.send_reading(
                        base_url=base_url,
                        inject_anomaly=inject_anomaly,
                    )
                    body = result["response"]
                    if result["status_code"] in (200, 201) and body.get("accepted"):
                        reading = body["reading"]
                        logger.info(
                            "[VERIFIED] %s seq=%d -> %s %s (%.2f ms)%s",
                            device.device_id,
                            result["seq_num"],
                            reading["value"],
                            reading["unit"],
                            body.get("processing_time_ms", 0.0),
                            " [ANOMALY]" if reading.get("anomaly_flag") else "",
                        )
                    else:
                        logger.warning(
                            "[REJECTED %d] %s seq=%d -> %s",
                            result["status_code"],
                            device.device_id,
                            result["seq_num"],
                            body.get("message"),
                        )
                except SimulatedCommunicationError as exc:
                    logger.warning("[COMM FAILURE] %s (packet dropped before transmission)", exc)
                except requests.RequestException as exc:
                    logger.error("[NETWORK ERROR] %s -> %s", device.device_id, exc)

            if cycles <= 0 or iteration < cycles:
                time.sleep(interval_seconds)
    except KeyboardInterrupt:
        logger.info("Simulator stopped by user.")


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="TrustMesh Virtual IoT Simulator")
    parser.add_argument(
        "--url",
        default=f"http://{Config.HOST}:{Config.PORT}",
        help="Base URL of the TrustMesh Flask gateway",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.5,
        help="Seconds between telemetry cycles (default: 2.5)",
    )
    parser.add_argument(
        "--cycles",
        type=int,
        default=0,
        help="Number of cycles to run (0 = infinite until Ctrl+C)",
    )
    parser.add_argument(
        "--failure-rate",
        type=float,
        default=0.05,
        help="Simulated communication failure probability [0.0 - 1.0]",
    )
    parser.add_argument(
        "--provision-key",
        default=Config.PROVISION_KEY,
        help="Provisioning key (X-Provision-Key) for registering new devices",
    )
    parser.add_argument(
        "--operator-key",
        default=Config.OPERATOR_KEY,
        help="Operator key (X-Operator-Key) if querying a protected gateway",
    )
    args = parser.parse_args()
    run_simulator(
        base_url=args.url,
        interval_seconds=args.interval,
        cycles=args.cycles,
        failure_probability=args.failure_rate,
        provision_key=args.provision_key,
        operator_key=args.operator_key,
    )


if __name__ == "__main__":
    main()
