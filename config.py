"""Configuration management for TrustMesh Smart City IoT Security Gateway."""

from __future__ import annotations

import base64
import logging
import os
from pathlib import Path
import secrets
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

logger = logging.getLogger("trustmesh.config")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


def _load_or_generate_master_key() -> bytes:
    """Load a 32-byte master key from TRUSTMESH_MASTER_KEY or generate an ephemeral dev key.

    Production deployments must set TRUSTMESH_MASTER_KEY in the environment.
    """
    raw = os.environ.get("TRUSTMESH_MASTER_KEY", "").strip()
    if raw:
        try:
            if len(raw) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw):
                key = bytes.fromhex(raw)
            else:
                padded = raw + "=" * (-len(raw) % 4)
                key = base64.urlsafe_b64decode(padded.encode("utf-8"))
            if len(key) != 32:
                raise ValueError("TRUSTMESH_MASTER_KEY must decode to exactly 32 bytes (256 bits).")
            return key
        except Exception as exc:
            raise ValueError(f"Invalid TRUSTMESH_MASTER_KEY format: {exc}") from exc

    flask_env = os.environ.get("FLASK_ENV", "development").lower()
    if flask_env == "production":
        raise RuntimeError(
            "TRUSTMESH_MASTER_KEY must be set in environment when FLASK_ENV=production."
        )

    instance_dir = BASE_DIR / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    dev_key_file = instance_dir / ".dev_master.key"
    if dev_key_file.exists():
        stored = dev_key_file.read_text(encoding="utf-8").strip()
        key = base64.urlsafe_b64decode(stored.encode("utf-8"))
        if len(key) == 32:
            return key

    ephemeral_dev_key = secrets.token_bytes(32)
    dev_key_file.write_text(
        base64.urlsafe_b64encode(ephemeral_dev_key).decode("utf-8"),
        encoding="utf-8",
    )
    logger.warning(
        "TRUSTMESH_MASTER_KEY not set; generated local development key at %s",
        dev_key_file,
    )
    return ephemeral_dev_key


class Config:
    """Base application configuration with secure production defaults."""

    APP_NAME = "TrustMesh"
    VERSION = "1.0.0"

    FLASK_ENV = os.environ.get("FLASK_ENV", "development").strip().lower()
    DEBUG = _parse_bool_env("FLASK_DEBUG", False) and FLASK_ENV != "production"
    HOST = os.environ.get("HOST", "127.0.0.1").strip()
    PORT = int(os.environ.get("PORT", "5000"))

    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", "").strip() or secrets.token_hex(32)
    MASTER_KEY = _load_or_generate_master_key()

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = FLASK_ENV == "production"

    _db_env = os.environ.get("TRUSTMESH_DB_PATH", "instance/trustmesh.db")
    DATABASE_PATH = str((BASE_DIR / _db_env).resolve()) if not Path(_db_env).is_absolute() else _db_env

    SIMULATOR_CREDENTIALS_PATH = str((BASE_DIR / "instance" / "sim_device_credentials.json").resolve())
    OPERATOR_ACCOUNTS_PATH = str((BASE_DIR / "instance" / "operator_accounts.json").resolve())

    # Provisioning & operator secrets are never hardcoded; empty means fail closed.
    PROVISION_KEY = os.environ.get("TRUSTMESH_PROVISION_KEY", "").strip()
    OPERATOR_KEY = os.environ.get("TRUSTMESH_OPERATOR_KEY", "").strip()

    # Simulation endpoints disabled by default in production.
    ALLOW_SIMULATION_ENDPOINTS = (
        False
        if FLASK_ENV == "production"
        and not _parse_bool_env("TRUSTMESH_ALLOW_SIMULATION_ENDPOINTS", False)
        else _parse_bool_env(
            "TRUSTMESH_ALLOW_SIMULATION_ENDPOINTS",
            FLASK_ENV != "production",
        )
    )

    EXPOSED_BEYOND_LOCALHOST = HOST not in LOOPBACK_HOSTS
    REQUIRE_OPERATOR_LOGIN = (
        _parse_bool_env("TRUSTMESH_REQUIRE_OPERATOR_LOGIN", False)
        or (FLASK_ENV == "production")
        or EXPOSED_BEYOND_LOCALHOST
    )
    OPERATOR_MAX_FAILED_ATTEMPTS = int(
        os.environ.get("TRUSTMESH_OPERATOR_MAX_FAILED_ATTEMPTS", "3")
    )
    OPERATOR_LOCKOUT_SECONDS = int(
        os.environ.get("TRUSTMESH_OPERATOR_LOCKOUT_SECONDS", "60")
    )

    # Challenge issuance & cleanup guardrails
    CHALLENGE_TTL_SECONDS = 60
    MAX_OUTSTANDING_CHALLENGES_PER_DEVICE = int(
        os.environ.get("TRUSTMESH_MAX_OUTSTANDING_CHALLENGES", "10")
    )
    CHALLENGE_RATE_LIMIT_COUNT = int(
        os.environ.get("TRUSTMESH_CHALLENGE_RATE_LIMIT", "60")
    )
    CHALLENGE_RATE_LIMIT_WINDOW_SECONDS = int(
        os.environ.get("TRUSTMESH_CHALLENGE_RATE_WINDOW", "60")
    )
    CHALLENGE_CLEANUP_RETENTION_SECONDS = int(
        os.environ.get("TRUSTMESH_CHALLENGE_RETENTION", "3600")
    )

    ENABLE_ANOMALY_DETECTION = _parse_bool_env("TRUSTMESH_ENABLE_ANOMALY_DETECTION", True)

    # Sensor physical sanity ranges (used for input validation, independent of anomaly warnings)
    SENSOR_SPECS = {
        "water_level": {
            "metric_name": "water_level",
            "unit": "cm",
            "min_valid": 0.0,
            "max_valid": 1000.0,
            "normal_min": 20.0,
            "normal_max": 350.0,
        },
        "temperature": {
            "metric_name": "ambient_temperature",
            "unit": "C",
            "min_valid": -50.0,
            "max_valid": 150.0,
            "normal_min": -5.0,
            "normal_max": 55.0,
        },
        "power": {
            "metric_name": "power_consumption",
            "unit": "kW",
            "min_valid": 0.0,
            "max_valid": 5000.0,
            "normal_min": 0.5,
            "normal_max": 500.0,
        },
    }


class TestConfig(Config):
    """Configuration overrides for automated testing."""

    TESTING = True
    DEBUG = False
    FLASK_ENV = "testing"
    MASTER_KEY = b"\x11" * 32
    SECRET_KEY = "test-flask-session-secret-key-not-for-prod"
    SESSION_COOKIE_SECURE = False
    PROVISION_KEY = "test-provision-key-32-chars-min!"
    OPERATOR_KEY = "test-operator-key-32-chars-min!!"
    ALLOW_SIMULATION_ENDPOINTS = True
    EXPOSED_BEYOND_LOCALHOST = False
    REQUIRE_OPERATOR_LOGIN = False
    OPERATOR_MAX_FAILED_ATTEMPTS = 3
    OPERATOR_LOCKOUT_SECONDS = 60
    ENABLE_ANOMALY_DETECTION = True


class ProductionConfig(Config):
    """Strict production configuration refusing insecure fallbacks."""

    FLASK_ENV = "production"
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    ALLOW_SIMULATION_ENDPOINTS = _parse_bool_env("TRUSTMESH_ALLOW_SIMULATION_ENDPOINTS", False)
