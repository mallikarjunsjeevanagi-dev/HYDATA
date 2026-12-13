"""Data models and safe serialization helpers for TrustMesh."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional
import sqlite3


@dataclass(frozen=True)
class DeviceRecord:
    """Internal representation of a registered IoT device.

    `auth_token_hash` and `encrypted_device_key` are kept internal and
    never included in `to_public_dict()`.
    """

    id: int
    device_id: str
    device_name: str
    device_type: str
    location: str
    auth_token_hash: str
    encrypted_device_key: str
    key_epoch_id: bytes
    last_seq_num: int
    is_active: bool
    created_at: str
    last_seen_at: Optional[str]
    reading_count: int = 0

    @classmethod
    def from_row(cls, row: sqlite3.Row, reading_count: int = 0) -> "DeviceRecord":
        return cls(
            id=int(row["id"]),
            device_id=str(row["device_id"]),
            device_name=str(row["device_name"]),
            device_type=str(row["device_type"]),
            location=str(row["location"] or ""),
            auth_token_hash=str(row["auth_token_hash"]),
            encrypted_device_key=str(row["encrypted_device_key"]),
            key_epoch_id=bytes(row["key_epoch_id"]),
            last_seq_num=int(row["last_seq_num"]),
            is_active=bool(row["is_active"]),
            created_at=str(row["created_at"]),
            last_seen_at=row["last_seen_at"],
            reading_count=reading_count,
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize device metadata safely without any secret material."""
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "device_type": self.device_type,
            "location": self.location,
            "key_epoch_id": self.key_epoch_id.hex(),
            "last_seq_num": self.last_seq_num,
            "is_active": self.is_active,
            "created_at": self.created_at,
            "last_seen_at": self.last_seen_at,
            "reading_count": self.reading_count,
        }


@dataclass(frozen=True)
class SensorReadingRecord:
    """Verified sensor reading stored in SQLite."""

    id: int
    device_id: str
    device_type: str
    seq_num: int
    metric_name: str
    value: float
    unit: str
    status: str
    anomaly_flag: bool
    payload_bytes: int
    processing_time_ms: float
    device_timestamp: str
    received_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "SensorReadingRecord":
        return cls(
            id=int(row["id"]),
            device_id=str(row["device_id"]),
            device_type=str(row["device_type"]),
            seq_num=int(row["seq_num"]),
            metric_name=str(row["metric_name"]),
            value=float(row["value"]),
            unit=str(row["unit"]),
            status=str(row["status"]),
            anomaly_flag=bool(row["anomaly_flag"]),
            payload_bytes=int(row["payload_bytes"]),
            processing_time_ms=float(row["processing_time_ms"]),
            device_timestamp=str(row["device_timestamp"]),
            received_at=str(row["received_at"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "device_id": self.device_id,
            "device_type": self.device_type,
            "seq_num": self.seq_num,
            "metric_name": self.metric_name,
            "value": self.value,
            "unit": self.unit,
            "status": self.status,
            "anomaly_flag": self.anomaly_flag,
            "payload_bytes": self.payload_bytes,
            "processing_time_ms": round(self.processing_time_ms, 3),
            "device_timestamp": self.device_timestamp,
            "received_at": self.received_at,
        }


@dataclass(frozen=True)
class SecurityLogRecord:
    """Security audit log entry stored in SQLite."""

    id: int
    event_type: str
    severity: str
    status: str
    device_id: Optional[str]
    seq_num: Optional[int]
    reason: str
    source_ip: Optional[str]
    processing_time_ms: float
    log_hmac: str
    created_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "SecurityLogRecord":
        return cls(
            id=int(row["id"]),
            event_type=str(row["event_type"]),
            severity=str(row["severity"]),
            status=str(row["status"]),
            device_id=row["device_id"],
            seq_num=int(row["seq_num"]) if row["seq_num"] is not None else None,
            reason=str(row["reason"]),
            source_ip=row["source_ip"],
            processing_time_ms=float(row["processing_time_ms"]),
            log_hmac=str(row["log_hmac"]),
            created_at=str(row["created_at"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "event_type": self.event_type,
            "severity": self.severity,
            "status": self.status,
            "device_id": self.device_id,
            "seq_num": self.seq_num,
            "reason": self.reason,
            "source_ip": self.source_ip,
            "processing_time_ms": round(self.processing_time_ms, 3),
            "log_hmac": self.log_hmac,
            "created_at": self.created_at,
        }
