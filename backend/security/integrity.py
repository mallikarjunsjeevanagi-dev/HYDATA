"""Input validation and independent HMAC-SHA256 audit log integrity."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import re
from typing import Any, Optional

DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
ALLOWED_DEVICE_TYPES = {"water_level", "temperature", "power"}


class MalformedDataError(Exception):
    """Raised when an incoming envelope or decrypted sensor payload fails validation."""


def parse_iso_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise MalformedDataError("Timestamp must be a non-empty ISO-8601 string.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise MalformedDataError("Invalid ISO-8601 timestamp format.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_device_registration(payload: Any) -> dict[str, str]:
    """Validate incoming POST /api/device/register payload."""
    if not isinstance(payload, dict):
        raise MalformedDataError("Request body must be a JSON object.")

    device_id = payload.get("device_id")
    device_name = payload.get("device_name")
    device_type = payload.get("device_type")
    location = payload.get("location", "")

    if not isinstance(device_id, str) or not DEVICE_ID_PATTERN.match(device_id):
        raise MalformedDataError(
            "device_id must be 3-64 characters using only letters, digits, '-' or '_'."
        )
    if not isinstance(device_name, str) or not (2 <= len(device_name.strip()) <= 80):
        raise MalformedDataError("device_name must be a string between 2 and 80 characters.")
    if not isinstance(device_type, str) or device_type not in ALLOWED_DEVICE_TYPES:
        raise MalformedDataError(
            f"device_type must be one of: {', '.join(sorted(ALLOWED_DEVICE_TYPES))}."
        )
    if not isinstance(location, str) or len(location.strip()) > 120:
        raise MalformedDataError("location must be a string up to 120 characters.")

    return {
        "device_id": device_id.strip(),
        "device_name": device_name.strip(),
        "device_type": device_type.strip(),
        "location": location.strip(),
    }


def validate_envelope(payload: Any) -> dict[str, Any]:
    """Validate outer encrypted telemetry envelope before authentication/decryption."""
    if not isinstance(payload, dict):
        raise MalformedDataError("Telemetry payload must be a JSON object.")

    required_fields = ("device_id", "seq_num", "timestamp", "nonce", "ciphertext")
    for field in required_fields:
        if field not in payload:
            raise MalformedDataError(f"Missing required field: '{field}'.")

    device_id = payload["device_id"]
    if not isinstance(device_id, str) or not DEVICE_ID_PATTERN.match(device_id):
        raise MalformedDataError("Invalid device_id format.")

    seq_num = payload["seq_num"]
    if isinstance(seq_num, bool) or not isinstance(seq_num, int) or seq_num < 1:
        raise MalformedDataError("seq_num must be a positive integer >= 1.")

    timestamp = payload["timestamp"]
    parse_iso_timestamp(timestamp)

    nonce = payload["nonce"]
    ciphertext = payload["ciphertext"]
    if not isinstance(nonce, str) or not nonce:
        raise MalformedDataError("nonce must be a non-empty base64 string.")
    if not isinstance(ciphertext, str) or not ciphertext:
        raise MalformedDataError("ciphertext must be a non-empty base64 string.")

    return {
        "device_id": device_id,
        "seq_num": seq_num,
        "timestamp": timestamp,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "auth_token": payload.get("auth_token"),
    }


def validate_v2_envelope(payload: Any) -> dict[str, Any]:
    """Validate outer v2 telemetry envelope fields prior to 3-layer verification."""
    if not isinstance(payload, dict):
        raise MalformedDataError("Telemetry payload must be a JSON object.")

    required_fields = (
        "device_id",
        "sensor_type",
        "seq_num",
        "timestamp",
        "challenge_id",
        "auth_proof",
        "nonce",
        "ciphertext",
        "integrity_mac",
    )
    for field in required_fields:
        if field not in payload:
            raise MalformedDataError(f"Missing required v2 field: '{field}'.")

    device_id = payload["device_id"]
    if not isinstance(device_id, str) or not DEVICE_ID_PATTERN.match(device_id):
        raise MalformedDataError("Invalid device_id format.")

    sensor_type = payload["sensor_type"]
    if not isinstance(sensor_type, str) or not sensor_type.strip():
        raise MalformedDataError("sensor_type must be a non-empty string.")

    seq_num = payload["seq_num"]
    if isinstance(seq_num, bool) or not isinstance(seq_num, int) or seq_num < 1:
        raise MalformedDataError("seq_num must be a positive integer >= 1.")

    timestamp = payload["timestamp"]
    parse_iso_timestamp(timestamp)

    for str_field in ("challenge_id", "auth_proof", "nonce", "ciphertext", "integrity_mac"):
        val = payload[str_field]
        if not isinstance(val, str) or not val.strip():
            raise MalformedDataError(f"'{str_field}' must be a non-empty string.")

    return {
        "protocol_version": "v2",
        "device_id": device_id.strip(),
        "sensor_type": sensor_type.strip(),
        "seq_num": seq_num,
        "timestamp": timestamp,
        "challenge_id": payload["challenge_id"].strip(),
        "auth_proof": payload["auth_proof"].strip(),
        "nonce": payload["nonce"].strip(),
        "ciphertext": payload["ciphertext"].strip(),
        "integrity_mac": payload["integrity_mac"].strip(),
    }


def validate_sensor_payload(
    plaintext_bytes: bytes,
    expected_device_type: str,
    sensor_specs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Decode and strictly validate decrypted JSON sensor reading."""
    try:
        decoded = json.loads(plaintext_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedDataError("Decrypted sensor payload is not valid UTF-8 JSON.") from exc

    if not isinstance(decoded, dict):
        raise MalformedDataError("Decrypted sensor payload must be a JSON object.")

    sensor_type = decoded.get("sensor_type")
    value = decoded.get("value")
    unit = decoded.get("unit")

    if sensor_type != expected_device_type:
        raise MalformedDataError(
            f"Sensor type mismatch: expected '{expected_device_type}', got '{sensor_type}'."
        )

    spec = sensor_specs.get(expected_device_type)
    if not spec:
        raise MalformedDataError(f"Unsupported sensor type '{expected_device_type}'.")

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MalformedDataError("Sensor 'value' must be a numeric value.")

    numeric_value = float(value)
    if not math.isfinite(numeric_value):
        raise MalformedDataError("Sensor 'value' must be finite (no NaN or Infinity).")

    if numeric_value < spec["min_valid"] or numeric_value > spec["max_valid"]:
        raise MalformedDataError(
            f"Sensor value {numeric_value} outside physical bounds "
            f"[{spec['min_valid']}, {spec['max_valid']}] for '{expected_device_type}'."
        )

    if not isinstance(unit, str) or unit != spec["unit"]:
        raise MalformedDataError(
            f"Invalid sensor unit '{unit}'; expected '{spec['unit']}'."
        )

    metric_name = decoded.get("metric_name") or spec["metric_name"]
    if not isinstance(metric_name, str) or not metric_name.strip():
        raise MalformedDataError("metric_name must be a non-empty string.")

    return {
        "sensor_type": sensor_type,
        "metric_name": metric_name.strip(),
        "value": round(numeric_value, 3),
        "unit": unit,
    }


def compute_log_hmac(
    master_key: bytes,
    event_type: str,
    severity: str,
    status: str,
    device_id: Optional[str],
    seq_num: Optional[int],
    reason: str,
    created_at: str,
) -> str:
    """Compute an independent HMAC-SHA256 tag for a security audit log entry.

    This ensures audit log records in SQLite are tamper-evident.
    """
    canonical = "|".join(
        [
            event_type,
            severity,
            status,
            device_id or "",
            str(seq_num) if seq_num is not None else "",
            reason,
            created_at,
        ]
    )
    return hmac.new(master_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_log_hmac(
    master_key: bytes,
    log_record: dict[str, Any],
) -> bool:
    """Verify the HMAC-SHA256 integrity tag of a stored security log entry."""
    expected = compute_log_hmac(
        master_key=master_key,
        event_type=str(log_record["event_type"]),
        severity=str(log_record["severity"]),
        status=str(log_record["status"]),
        device_id=log_record.get("device_id"),
        seq_num=log_record.get("seq_num"),
        reason=str(log_record["reason"]),
        created_at=str(log_record["created_at"]),
    )
    return hmac.compare_digest(expected, str(log_record.get("log_hmac", "")))
