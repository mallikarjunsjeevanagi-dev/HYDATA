"""Threat classification and optional statistical anomaly detection.

Important architectural boundary:
Encryption and authentication (AES-GCM + device auth tokens) verify message
confidentiality, integrity, and sender identity in transit. They CANNOT detect
a physically compromised or malfunctioning device that signs false readings with
valid keys. Optional anomaly detection below operates strictly as a separate
post-decryption heuristic layer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


SEVERITY_MAP = {
    "VERIFIED_MESSAGE": "INFO",
    "DEVICE_REGISTERED": "INFO",
    "CHALLENGE_ISSUED": "INFO",
    "KEY_ROTATED": "INFO",
    "ANOMALY_WARNING": "MEDIUM",
    "MALFORMED_DATA": "MEDIUM",
    "STALE_MESSAGE": "MEDIUM",
    "CHALLENGE_EXPIRED": "MEDIUM",
    "INVALID_AUTHENTICATION": "HIGH",
    "INVALID_AUTH_PROOF": "HIGH",
    "CHALLENGE_REUSED": "HIGH",
    "UNREGISTERED_DEVICE": "HIGH",
    "REPLAY_ATTACK": "HIGH",
    "INTEGRITY_FAILURE": "CRITICAL",
    "DECRYPTION_FAILED": "CRITICAL",
    "TAMPERED_MESSAGE": "CRITICAL",
}


@dataclass(frozen=True)
class AnomalyResult:
    """Result of optional post-decryption sensor range heuristic."""

    is_anomalous: bool
    reason: str


def classify_event_severity(event_type: str) -> str:
    """Return standardized severity level for a security event type."""
    return SEVERITY_MAP.get(event_type, "MEDIUM")


def evaluate_reading_anomaly(
    device_type: str,
    value: float,
    sensor_specs: dict[str, dict[str, Any]],
    enabled: bool = True,
) -> AnomalyResult:
    """Flag authenticated readings that fall outside normal operating thresholds.

    This is an optional heuristic check separate from cryptographic verification.
    """
    if not enabled:
        return AnomalyResult(is_anomalous=False, reason="Anomaly detection disabled.")

    spec = sensor_specs.get(device_type)
    if not spec:
        return AnomalyResult(is_anomalous=False, reason="No anomaly baseline for device type.")

    normal_min = spec["normal_min"]
    normal_max = spec["normal_max"]
    if value < normal_min or value > normal_max:
        return AnomalyResult(
            is_anomalous=True,
            reason=(
                f"Authenticated reading {value} {spec['unit']} outside normal operating band "
                f"[{normal_min}, {normal_max}] {spec['unit']}."
            ),
        )

    return AnomalyResult(is_anomalous=False, reason="Within normal operating range.")
