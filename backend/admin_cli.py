"""Secure CLI provisioning tool for TrustMesh Security Administrator accounts.

Requires TRUSTMESH_PROVISION_KEY (matching the configured application key).
Never hardcodes credentials or bypasses provisioning checks.
"""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import os
from pathlib import Path
import sys

from backend.admin_manager import AdminManager, AdminPortalError
from backend.database import DatabaseManager
from backend.device_manager import DeviceManager
from config import Config


def provision_admin_cli(
    username: str,
    password: str,
    provision_key: str,
    config_cls: type[Config] = Config,
    db_path: str | None = None,
) -> dict[str, object]:
    """Validate TRUSTMESH_PROVISION_KEY and provision an administrator account cleanly."""
    expected_key = str(getattr(config_cls, "PROVISION_KEY", "") or "").strip()
    if not expected_key:
        raise AdminPortalError(
            "PROVISIONING_UNCONFIGURED",
            "TRUSTMESH_PROVISION_KEY is not configured. Set it in .env before provisioning admins.",
            503,
        )
    if not provision_key or not hmac.compare_digest(expected_key, provision_key.strip()):
        raise AdminPortalError(
            "UNAUTHORIZED",
            "Invalid TRUSTMESH_PROVISION_KEY. Administrator provisioning rejected.",
            401,
        )

    target_db = db_path or config_cls.DATABASE_PATH
    db = DatabaseManager(target_db)
    db.init_db()
    dm = DeviceManager(
        db=db,
        master_key=config_cls.MASTER_KEY,
        sensor_specs=config_cls.SENSOR_SPECS,
        enable_anomaly_detection=config_cls.ENABLE_ANOMALY_DETECTION,
    )
    admin_mgr = AdminManager(db=db, master_key=config_cls.MASTER_KEY, device_manager=dm)

    op_path = Path(db.db_path).parent / "operator_accounts.json"
    op_usernames: set[str] = set()
    if op_path.exists():
        try:
            loaded = json.loads(op_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                op_usernames = set(loaded.keys())
        except Exception:
            op_usernames = set()

    return admin_mgr.provision_admin(
        username=username,
        password=password,
        provisioned_by="cli_provision_key",
        existing_operator_usernames=op_usernames,
        source_ip="local-cli",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision a TrustMesh Security Administrator account securely."
    )
    parser.add_argument("--username", required=True, help="Administrator username (3-32 chars).")
    parser.add_argument(
        "--password",
        default=None,
        help="Administrator password (>= 8 chars). If omitted, prompts securely.",
    )
    parser.add_argument(
        "--provision-key",
        default=None,
        help="TRUSTMESH_PROVISION_KEY (defaults to TRUSTMESH_PROVISION_KEY env var).",
    )
    parser.add_argument("--db-path", default=None, help="Optional SQLite DB path override.")
    args = parser.parse_args(argv)

    prov_key = args.provision_key if args.provision_key is not None else os.environ.get("TRUSTMESH_PROVISION_KEY", "")
    pw = args.password
    if pw is None:
        pw = getpass.getpass("Administrator password (min 8 chars): ")
        confirm = getpass.getpass("Confirm administrator password: ")
        if pw != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1

    try:
        result = provision_admin_cli(
            username=args.username,
            password=pw,
            provision_key=prov_key,
            db_path=args.db_path,
        )
        print(
            f"Provisioned Security Administrator '{result['username']}' "
            f"(role={result['role']}, created_at={result['created_at']})."
        )
        return 0
    except AdminPortalError as exc:
        print(f"Error [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
