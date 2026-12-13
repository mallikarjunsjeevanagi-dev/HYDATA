"""Flask HTTP routes for TrustMesh Smart City IoT Gateway and Dashboard."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

from flask import Blueprint, current_app, jsonify, render_template, request, session

from backend.admin_manager import AdminPortalError
from backend.device_manager import DeviceAlreadyExistsError, utc_now_iso
from backend.security.challenge_response import ChallengeError
from backend.security.integrity import MalformedDataError
from config import Config, LOOPBACK_HOSTS

_ASSET_VERSION = str(int(time.time()))
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
_ACCOUNT_LOCK = threading.Lock()

web_bp = Blueprint("web", __name__)
api_bp = Blueprint("api", __name__, url_prefix="/api")


def _parse_positive_int_query(name: str, default: int, max_value: int = 200) -> int:
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise MalformedDataError(f"Query parameter '{name}' must be an integer.") from exc
    if val < 1:
        raise MalformedDataError(f"Query parameter '{name}' must be >= 1.")
    return min(val, max_value)


def _is_loopback_request() -> bool:
    if request.headers.get("X-Forwarded-For"):
        return False
    return (request.remote_addr or "") in LOOPBACK_HOSTS


def _is_exposed_beyond_localhost() -> bool:
    return bool(current_app.config.get("EXPOSED_BEYOND_LOCALHOST", False)) or (
        not _is_loopback_request()
    )


def _is_production() -> bool:
    return str(current_app.config.get("FLASK_ENV", "development")).lower() == "production"


def _is_login_required() -> bool:
    return (
        bool(current_app.config.get("REQUIRE_OPERATOR_LOGIN", False))
        or _is_production()
        or _is_exposed_beyond_localhost()
    )


class OperatorLoginGuard:
    """Thread-safe brute-force lockout guard for repeated failed or empty login attempts."""

    def __init__(self, max_failed_attempts: int = 3, lockout_seconds: int = 60) -> None:
        self._lock = threading.Lock()
        self.max_failed_attempts = max(1, int(max_failed_attempts))
        self.lockout_seconds = max(5, int(lockout_seconds))
        self._records: dict[str, dict[str, float | int]] = {}

    def _prune_expired(self, key: str, now: float) -> dict[str, float | int]:
        rec = self._records.get(key)
        if not rec:
            return {"failed_attempts": 0, "locked_until": 0.0}
        locked_until = float(rec.get("locked_until", 0.0))
        if locked_until > 0.0 and now >= locked_until:
            self._records.pop(key, None)
            return {"failed_attempts": 0, "locked_until": 0.0}
        return rec

    def get_status(self, client_key: str) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            rec = self._prune_expired(client_key, now)
            locked_until = float(rec.get("locked_until", 0.0))
            failed_attempts = int(rec.get("failed_attempts", 0))
            locked = locked_until > now
            retry_after = max(0, int(math.ceil(locked_until - now))) if locked else 0
            return {
                "locked": locked,
                "retry_after_seconds": retry_after,
                "failed_attempts": failed_attempts,
                "max_attempts": self.max_failed_attempts,
                "attempts_remaining": max(0, self.max_failed_attempts - failed_attempts),
            }

    def record_failure(self, client_key: str) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            rec = self._prune_expired(client_key, now)
            failed_attempts = int(rec.get("failed_attempts", 0)) + 1
            if failed_attempts >= self.max_failed_attempts:
                locked_until = now + self.lockout_seconds
                self._records[client_key] = {
                    "failed_attempts": failed_attempts,
                    "locked_until": locked_until,
                }
                return {
                    "locked": True,
                    "retry_after_seconds": self.lockout_seconds,
                    "failed_attempts": failed_attempts,
                    "max_attempts": self.max_failed_attempts,
                    "attempts_remaining": 0,
                }
            self._records[client_key] = {
                "failed_attempts": failed_attempts,
                "locked_until": 0.0,
            }
            return {
                "locked": False,
                "retry_after_seconds": 0,
                "failed_attempts": failed_attempts,
                "max_attempts": self.max_failed_attempts,
                "attempts_remaining": self.max_failed_attempts - failed_attempts,
            }

    def record_success(self, client_key: str) -> None:
        with self._lock:
            self._records.pop(client_key, None)


def _get_operator_accounts_path() -> Path:
    explicit = current_app.config.get("OPERATOR_ACCOUNTS_PATH")
    db_path = Path(current_app.config.get("DATABASE_PATH", "instance/trustmesh.db"))
    default_path = Path(Config.OPERATOR_ACCOUNTS_PATH)
    if explicit and Path(explicit) != default_path:
        return Path(explicit)
    return db_path.parent / "operator_accounts.json"


def _save_operator_accounts_unlocked(accounts: dict[str, dict[str, Any]]) -> None:
    """Atomically write operator_accounts.json with owner-only permissions (0o600)."""
    path = _get_operator_accounts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    payload = json.dumps(accounts, indent=2).encode("utf-8")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(str(tmp_path), stat.S_IRUSR | stat.S_IWUSR)
        os.replace(str(tmp_path), str(path))
        os.chmod(str(path), stat.S_IRUSR | stat.S_IWUSR)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _load_operator_accounts_unlocked() -> dict[str, dict[str, Any]]:
    path = _get_operator_accounts_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _load_operator_accounts() -> dict[str, dict[str, Any]]:
    with _ACCOUNT_LOCK:
        return _load_operator_accounts_unlocked()


def _hash_operator_password(password: str, salt_hex: Optional[str] = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex(), digest.hex()


def _verify_operator_password(password: str, record: dict[str, Any]) -> bool:
    try:
        salt_hex = str(record.get("salt_hex", ""))
        expected_hex = str(record.get("password_hash", ""))
        if not salt_hex or not expected_hex or not password or len(password) > 128:
            return False
        _, actual_hex = _hash_operator_password(password, salt_hex=salt_hex)
        return hmac.compare_digest(expected_hex, actual_hex)
    except Exception:
        return False


class OperatorSessionRegistry:
    """Server-side active operator session registry preventing post-logout or post-rotation cookie replay."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, str]] = {}

    def issue(self, username: str, cred_epoch: str) -> str:
        jti = secrets.token_hex(16)
        with self._lock:
            self._sessions[jti] = {"username": username, "cred_epoch": cred_epoch}
        return jti

    def is_valid(self, jti: Optional[str], username: Optional[str], current_epoch: str) -> bool:
        if not jti or not username or not current_epoch:
            return False
        with self._lock:
            rec = self._sessions.get(jti)
            if not rec:
                return False
            return rec["username"] == username and hmac.compare_digest(rec["cred_epoch"], current_epoch)

    def revoke(self, jti: Optional[str]) -> None:
        if not jti:
            return
        with self._lock:
            self._sessions.pop(jti, None)

    def revoke_user(self, username: str) -> None:
        with self._lock:
            stale = [k for k, v in self._sessions.items() if v.get("username") == username]
            for k in stale:
                self._sessions.pop(k, None)


class RegistrationRateLimiter:
    """Sliding-window per-IP rate limiter for operator account registration."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self._lock = threading.Lock()
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(5, int(window_seconds))
        self._timestamps: dict[str, list[float]] = {}

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            recent = [t for t in self._timestamps.get(client_key, []) if t > cutoff]
            if len(recent) >= self.max_requests:
                self._timestamps[client_key] = recent
                return False
            recent.append(now)
            self._timestamps[client_key] = recent
            return True


def _get_session_registry() -> OperatorSessionRegistry:
    reg = current_app.extensions.get("operator_session_registry")
    if reg is None:
        reg = OperatorSessionRegistry()
        current_app.extensions["operator_session_registry"] = reg
    return reg


def _get_registration_limiter() -> RegistrationRateLimiter:
    lim = current_app.extensions.get("operator_registration_limiter")
    if lim is None:
        lim = RegistrationRateLimiter(
            max_requests=current_app.config.get("OPERATOR_REGISTER_RATE_LIMIT", 10),
            window_seconds=60,
        )
        current_app.extensions["operator_registration_limiter"] = lim
    return lim


def _compute_current_cred_epoch(username: Optional[str], accounts: Optional[dict[str, dict[str, Any]]] = None) -> str:
    if not username:
        return ""
    if username == "env_operator":
        op_secret = str(current_app.config.get("OPERATOR_KEY", "")).strip()
        if not op_secret:
            return ""
        return hashlib.sha256(op_secret.encode("utf-8")).hexdigest()[:16]
    acct_map = accounts if accounts is not None else _load_operator_accounts()
    rec = acct_map.get(username)
    if not rec:
        return ""
    epoch = str(rec.get("credential_epoch", "")).strip()
    if epoch:
        return epoch
    pw_hash = str(rec.get("password_hash", "")).strip()
    if not pw_hash:
        return ""
    return hashlib.sha256(pw_hash.encode("utf-8")).hexdigest()[:16]


def _is_operator_session_active() -> bool:
    if session.get("operator_authenticated") is not True or session.get("explicit_logout") is True:
        return False
    mode = session.get("operator_mode")
    if mode == "local_demo":
        return not _is_login_required()
    if mode == "operator_login":
        username = session.get("operator_username")
        admin_mgr = current_app.extensions.get("admin_manager")
        if admin_mgr and username and username != "env_operator":
            if admin_mgr.get_user_restriction(username).get("is_admin_blocked"):
                return False
        current_epoch = _compute_current_cred_epoch(username)
        return _get_session_registry().is_valid(session.get("operator_jti"), username, current_epoch)
    return False


def _get_admin_session_registry() -> OperatorSessionRegistry:
    reg = current_app.extensions.get("admin_session_registry")
    if reg is None:
        reg = OperatorSessionRegistry()
        current_app.extensions["admin_session_registry"] = reg
    return reg


def _get_admin_login_guard() -> OperatorLoginGuard:
    guard = current_app.extensions.get("admin_login_guard")
    if guard is None:
        guard = OperatorLoginGuard(
            max_failed_attempts=current_app.config.get("OPERATOR_MAX_FAILED_ATTEMPTS", 3),
            lockout_seconds=current_app.config.get("OPERATOR_LOCKOUT_SECONDS", 60),
        )
        current_app.extensions["admin_login_guard"] = guard
    return guard


def _is_admin_session_active() -> bool:
    if (
        session.get("admin_authenticated") is not True
        or session.get("admin_role") != "admin"
        or session.get("admin_explicit_logout") is True
    ):
        return False
    username = session.get("admin_username")
    admin_mgr = current_app.extensions.get("admin_manager")
    if not admin_mgr or not username:
        return False
    current_epoch = admin_mgr.get_admin_epoch(username)
    return _get_admin_session_registry().is_valid(session.get("admin_jti"), username, current_epoch)


def _require_admin_auth(require_csrf_for_session: bool = True) -> Optional[tuple[Any, int]]:
    if _is_admin_session_active():
        if require_csrf_for_session:
            return _verify_same_origin_and_csrf()
        return None

    dm = current_app.extensions["device_manager"]
    actor = session.get("operator_username") or "anonymous"
    is_normal_user = bool(session.get("operator_authenticated") and session.get("operator_mode") == "operator_login")
    admin_mgr = current_app.extensions.get("admin_manager")
    reason = f"Unauthorized request to administrator endpoint '{request.path}' by '{actor}'."
    if is_normal_user and admin_mgr and actor != "env_operator":
        admin_mgr.record_user_suspicious_activity(
            username=actor,
            event_type="ADMIN_UNAUTHORIZED_ACCESS",
            reason=reason,
            source_ip=request.remote_addr,
            severity="HIGH",
        )
    else:
        dm.log_security_event(
            event_type="ADMIN_UNAUTHORIZED_ACCESS",
            status="REJECTED",
            reason=reason,
            device_id=f"ADMIN_GATE:{actor}",
            source_ip=request.remote_addr,
            severity="HIGH",
        )
    if is_normal_user:
        return (
            jsonify(
                {
                    "error": "FORBIDDEN",
                    "message": "Security Administrator privileges required. Normal users cannot access admin APIs.",
                }
            ),
            403,
        )
    return (
        jsonify(
            {
                "error": "UNAUTHORIZED",
                "message": "Security Administrator authentication required.",
            }
        ),
        401,
    )


def _get_login_guard() -> OperatorLoginGuard:
    guard = current_app.extensions.get("operator_login_guard")
    if guard is None:
        guard = OperatorLoginGuard(
            max_failed_attempts=current_app.config.get("OPERATOR_MAX_FAILED_ATTEMPTS", 3),
            lockout_seconds=current_app.config.get("OPERATOR_LOCKOUT_SECONDS", 60),
        )
        current_app.extensions["operator_login_guard"] = guard
    return guard


def _simulation_enabled() -> bool:
    if not current_app.config.get("ALLOW_SIMULATION_ENDPOINTS", False):
        return False
    # Never allow simulation endpoints in production without an operator key configured.
    if _is_production() and not current_app.config.get("OPERATOR_KEY", "").strip():
        return False
    return True


def _require_provision_key() -> Optional[tuple[Any, int]]:
    provision_secret = str(current_app.config.get("PROVISION_KEY", "")).strip()
    if not provision_secret:
        return (
            jsonify(
                {
                    "error": "PROVISIONING_UNCONFIGURED",
                    "message": "TRUSTMESH_PROVISION_KEY is not configured; operation failed closed.",
                }
            ),
            503,
        )
    provided_secret = str(request.headers.get("X-Provision-Key", "")).strip()
    if not provided_secret or not hmac.compare_digest(provision_secret, provided_secret):
        return (
            jsonify(
                {
                    "error": "UNAUTHORIZED",
                    "message": "Valid X-Provision-Key header is required.",
                }
            ),
            401,
        )
    return None


def _verify_same_origin_and_csrf() -> Optional[tuple[Any, int]]:
    origin = request.headers.get("Origin")
    if origin:
        parsed = urlparse(origin)
        if parsed.netloc and parsed.netloc != request.host:
            return (
                jsonify({"error": "CSRF_FAILED", "message": "Cross-origin request rejected."}),
                403,
            )

    expected_csrf = session.get("csrf_token")
    provided_csrf = request.headers.get("X-CSRF-Token", "")
    if (
        not isinstance(expected_csrf, str)
        or not expected_csrf
        or not provided_csrf
        or not hmac.compare_digest(expected_csrf, provided_csrf)
    ):
        return (
            jsonify({"error": "CSRF_FAILED", "message": "Missing or invalid CSRF token."}),
            403,
        )
    return None


def _require_operator_auth(require_csrf_for_session: bool = True) -> Optional[tuple[Any, int]]:
    operator_secret = str(current_app.config.get("OPERATOR_KEY", "")).strip()
    provided_key = request.headers.get("X-Operator-Key")
    if provided_key is not None:
        if not operator_secret or not provided_key or not hmac.compare_digest(
            operator_secret, provided_key.strip()
        ):
            return (
                jsonify({"error": "UNAUTHORIZED", "message": "Invalid X-Operator-Key."}),
                401,
            )
        return None

    if _is_operator_session_active():
        if require_csrf_for_session:
            return _verify_same_origin_and_csrf()
        return None

    return (
        jsonify({"error": "UNAUTHORIZED", "message": "Operator authorization required."}),
        401,
    )


def _require_simulation_access() -> Optional[tuple[Any, int]]:
    if not _simulation_enabled():
        return (
            jsonify(
                {
                    "error": "SIMULATION_DISABLED",
                    "message": "Simulation endpoints are disabled in this configuration.",
                }
            ),
            403,
        )
    return _require_operator_auth(require_csrf_for_session=True)


def _require_sensitive_read_auth_if_exposed() -> Optional[tuple[Any, int]]:
    if _is_login_required() or session.get("explicit_logout") is True:
        return _require_operator_auth(require_csrf_for_session=False)
    return None


@web_bp.route("/", methods=["GET"])
def dashboard() -> str:
    """Serve the TrustMesh cybersecurity monitoring dashboard."""
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)

    login_required = _is_login_required()
    local_demo_allowed = (
        not login_required
        and _simulation_enabled()
        and session.get("explicit_logout") is not True
    )
    if local_demo_allowed and session.get("operator_mode") != "operator_login":
        session["operator_authenticated"] = True
        session["operator_mode"] = "local_demo"
    elif session.get("operator_mode") == "local_demo":
        session.pop("operator_authenticated", None)
        session.pop("operator_mode", None)

    active = _is_operator_session_active()
    return render_template(
        "index.html",
        csrf_token=session["csrf_token"],
        simulation_enabled=_simulation_enabled(),
        operator_authenticated=active,
        requires_operator_login=bool(login_required or session.get("explicit_logout") or not active),
        asset_version=_ASSET_VERSION,
    )


@api_bp.route("/operator/status", methods=["GET"])
def operator_status() -> tuple[Any, int]:
    """Return current session authorization and lockout status without exposing secrets."""
    guard = _get_login_guard()
    client_ip = request.remote_addr or "unknown"
    lock_info = guard.get_status(client_ip)
    accounts = _load_operator_accounts()
    signup_open = (
        len(accounts) == 0
        and not _is_production()
        and not _is_exposed_beyond_localhost()
    )
    active = _is_operator_session_active()
    return (
        jsonify(
            {
                "authenticated": active,
                "requires_login": bool(_is_login_required() or session.get("explicit_logout") or not active),
                "operator_configured": bool(str(current_app.config.get("OPERATOR_KEY", "")).strip()),
                "has_operator_accounts": len(accounts) > 0,
                "account_count": len(accounts),
                "signup_open": signup_open,
                "username": session.get("operator_username") if active else None,
                **lock_info,
            }
        ),
        200,
    )


@api_bp.route("/operator/register", methods=["POST"])
def operator_register() -> tuple[Any, int]:
    """Create a salted PBKDF2 operator account (first-time localhost setup or authorized admin)."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err

    client_ip = request.remote_addr or "unknown"
    if not _get_registration_limiter().allow(client_ip):
        return (
            jsonify(
                {
                    "error": "RATE_LIMIT_EXCEEDED",
                    "message": "Too many operator registration attempts. Try again later.",
                }
            ),
            429,
        )

    if _is_production():
        return (
            jsonify(
                {
                    "error": "SIGNUP_DISABLED",
                    "message": "Operator self-registration is disabled in production.",
                }
            ),
            403,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON object body."}), 400

    requested_role = payload.get("role")
    if requested_role is not None and str(requested_role).strip().lower() not in ("", "user", "operator"):
        dm = current_app.extensions["device_manager"]
        dm.log_security_event(
            event_type="PRIVILEGE_ESCALATION_ATTEMPT",
            status="REJECTED",
            reason=f"Blocked role escalation during public user signup (requested role={requested_role!r}).",
            device_id="OPERATOR_AUTH",
            source_ip=client_ip,
            severity="HIGH",
        )
        return (
            jsonify(
                {
                    "error": "PRIVILEGE_ESCALATION_BLOCKED",
                    "message": "Normal account registration cannot create administrator accounts.",
                }
            ),
            403,
        )

    raw_user = payload.get("username", "")
    raw_pass = payload.get("password", "")
    if not isinstance(raw_user, str) or not isinstance(raw_pass, str):
        return jsonify({"error": "BAD_REQUEST", "message": "username and password must be strings."}), 400

    username = raw_user.strip()
    password = raw_pass

    if not _USERNAME_RE.match(username):
        return (
            jsonify(
                {
                    "error": "INVALID_USERNAME",
                    "message": "Username must be 3–32 characters (letters, numbers, '.', '_', '-').",
                }
            ),
            400,
        )
    if len(password.strip()) < 6 or len(password) > 128:
        return (
            jsonify(
                {
                    "error": "WEAK_PASSWORD",
                    "message": "Password must be 6–128 characters (at least 6 non-space characters).",
                }
            ),
            400,
        )

    is_authenticated_admin = _is_operator_session_active()
    provision_secret = str(current_app.config.get("PROVISION_KEY", "")).strip()
    provided_prov = str(request.headers.get("X-Provision-Key", "")).strip()
    has_provision = bool(provision_secret and provided_prov and hmac.compare_digest(provision_secret, provided_prov))
    exposed = _is_exposed_beyond_localhost()

    admin_mgr = current_app.extensions.get("admin_manager")
    if admin_mgr and admin_mgr.admin_exists(username):
        return (
            jsonify(
                {
                    "error": "USERNAME_RESERVED",
                    "message": f"Username '{username}' is reserved and cannot be registered.",
                }
            ),
            409,
        )

    salt_hex, password_hash = _hash_operator_password(password)
    cred_epoch = secrets.token_hex(8)

    with _ACCOUNT_LOCK:
        accounts = _load_operator_accounts_unlocked()
        first_time_local = len(accounts) == 0 and not exposed
        if not (first_time_local or is_authenticated_admin or has_provision):
            return (
                jsonify(
                    {
                        "error": "SIGNUP_CLOSED",
                        "message": "Operator account already exists. Sign in with existing credentials or provide operator/provision authorization.",
                    }
                ),
                403,
            )
        if username in accounts:
            return (
                jsonify(
                    {
                        "error": "USERNAME_EXISTS",
                        "message": f"Operator username '{username}' already exists.",
                    }
                ),
                409,
            )

        accounts[username] = {
            "username": username,
            "algorithm": "pbkdf2_hmac_sha256",
            "iterations": 200_000,
            "salt_hex": salt_hex,
            "password_hash": password_hash,
            "credential_epoch": cred_epoch,
            "created_at": utc_now_iso(),
        }
        _save_operator_accounts_unlocked(accounts)

    dm = current_app.extensions["device_manager"]
    if admin_mgr:
        admin_mgr.sync_registered_users({username: accounts[username]})
    dm.log_security_event(
        event_type="OPERATOR_ACCOUNT_CREATED",
        status="INFO",
        reason=f"Created salted PBKDF2 operator account '{username}'.",
        device_id="OPERATOR_AUTH",
        source_ip=request.remote_addr,
        severity="LOW",
    )
    return (
        jsonify(
            {
                "created": True,
                "username": username,
                "message": f"Operator account '{username}' created. You can now sign in.",
            }
        ),
        201,
    )


@api_bp.route("/operator/login", methods=["POST"])
def operator_login() -> tuple[Any, int]:
    """Authenticate a browser operator session (Username+Password or Operator Key) with lockout protection."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err

    operator_secret = str(current_app.config.get("OPERATOR_KEY", "")).strip()
    accounts = _load_operator_accounts()
    if not operator_secret and not accounts:
        return (
            jsonify(
                {
                    "error": "OPERATOR_AUTH_UNCONFIGURED",
                    "message": "No operator account or TRUSTMESH_OPERATOR_KEY is configured.",
                }
            ),
            503,
        )

    dm = current_app.extensions["device_manager"]
    guard = _get_login_guard()
    client_ip = request.remote_addr or "unknown"
    status = guard.get_status(client_ip)

    if status["locked"]:
        peek_payload = request.get_json(silent=True)
        peek_user = str(peek_payload.get("username", "")).strip() if isinstance(peek_payload, dict) else ""
        target_tag = f"USER:{peek_user}" if peek_user and peek_user in accounts else "OPERATOR_AUTH"
        for_user = f" for '{peek_user}'" if peek_user else ""
        dm.log_security_event(
            event_type="OPERATOR_LOGIN_BLOCKED",
            status="REJECTED",
            reason=f"Blocked operator login attempt{for_user} from {client_ip} during active lockout ({status['retry_after_seconds']}s remaining).",
            device_id=target_tag,
            source_ip=client_ip,
            severity="HIGH",
        )
        return (
            jsonify(
                {
                    "error": "OPERATOR_LOCKED",
                    "message": f"Repeated failed login attempts detected. Access blocked for {status['retry_after_seconds']}s.",
                    **status,
                }
            ),
            429,
        )

    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    elif not isinstance(payload, dict):
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON object body."}), 400

    raw_user = payload.get("username", "")
    raw_pass = payload.get("password", "")
    raw_key = payload.get("operator_key", "")
    if not isinstance(raw_user, str) or not isinstance(raw_pass, str) or not isinstance(raw_key, str):
        return jsonify({"error": "BAD_REQUEST", "message": "Credential fields must be strings."}), 400

    username = raw_user.strip()
    password = raw_pass
    provided_key = raw_key.strip()
    admin_mgr = current_app.extensions.get("admin_manager")

    if username and admin_mgr and username in accounts:
        restriction = admin_mgr.get_user_restriction(username)
        if restriction.get("is_admin_blocked"):
            block_reason = restriction.get("admin_block_reason") or "Administrative restriction active."
            dm.log_security_event(
                event_type="BLOCKED_ACCOUNT_LOGIN_ATTEMPT",
                status="REJECTED",
                reason=f"Blocked login attempt for administratively blocked account '{username}' ({block_reason}).",
                device_id=f"USER:{username}",
                source_ip=client_ip,
                severity="HIGH",
            )
            return (
                jsonify(
                    {
                        "error": "ACCOUNT_ADMIN_BLOCKED",
                        "message": f"Account '{username}' has been blocked by a Security Administrator: {block_reason}",
                        "admin_blocked": True,
                        "reason": block_reason,
                    }
                ),
                403,
            )

    authenticated_user: Optional[str] = None
    is_missing = False

    if username:
        if not password:
            is_missing = True
        elif len(password) <= 128:
            rec = accounts.get(username)
            if rec and _verify_operator_password(password, rec):
                authenticated_user = username
    else:
        secret_candidate = provided_key or password.strip()
        if not secret_candidate:
            is_missing = True
        elif len(secret_candidate) <= 256 and operator_secret and hmac.compare_digest(operator_secret, secret_candidate):
            authenticated_user = "env_operator"

    if not authenticated_user:
        if username and admin_mgr and username in accounts:
            admin_mgr.record_user_login_failure(
                username=username,
                max_attempts=guard.max_failed_attempts,
                lockout_seconds=guard.lockout_seconds,
                source_ip=client_ip,
            )
        fail_state = guard.record_failure(client_ip)
        target_tag = f"USER:{username}" if username and username in accounts else "OPERATOR_AUTH"
        for_user = f" for '{username}'" if username else ""
        if fail_state["locked"]:
            dm.log_security_event(
                event_type="OPERATOR_LOGIN_LOCKOUT",
                status="REJECTED",
                reason=f"Operator account{for_user} locked for {fail_state['retry_after_seconds']}s after {fail_state['failed_attempts']} failed credential attempts.",
                device_id=target_tag,
                source_ip=client_ip,
                severity="HIGH",
            )
            return (
                jsonify(
                    {
                        "error": "OPERATOR_LOCKED",
                        "message": f"Too many failed/empty credential attempts ({fail_state['failed_attempts']}). Login blocked for {fail_state['retry_after_seconds']}s.",
                        **fail_state,
                    }
                ),
                429,
            )

        reason = (
            f"Missing operator credentials{for_user} rejected ({fail_state['attempts_remaining']} attempts remaining before lockout)."
            if is_missing
            else f"Invalid operator credentials{for_user} rejected ({fail_state['attempts_remaining']} attempts remaining before lockout)."
        )
        dm.log_security_event(
            event_type="OPERATOR_LOGIN_FAILED",
            status="REJECTED",
            reason=reason,
            device_id=target_tag,
            source_ip=client_ip,
            severity="MEDIUM",
        )
        return (
            jsonify(
                {
                    "error": "MISSING_CREDENTIALS" if is_missing else "UNAUTHORIZED",
                    "message": reason,
                    **fail_state,
                }
            ),
            401,
        )

    guard.record_success(client_ip)
    if admin_mgr and authenticated_user != "env_operator":
        admin_mgr.record_user_login_success(authenticated_user, source_ip=client_ip)
    cred_epoch = _compute_current_cred_epoch(authenticated_user, accounts=accounts)
    jti = _get_session_registry().issue(authenticated_user, cred_epoch)
    session.pop("explicit_logout", None)
    session["operator_authenticated"] = True
    session["operator_mode"] = "operator_login"
    session["operator_username"] = authenticated_user
    session["operator_jti"] = jti
    session["user_role"] = "user"
    session["csrf_token"] = secrets.token_urlsafe(32)
    dm.log_security_event(
        event_type="OPERATOR_LOGIN_SUCCESS",
        status="INFO",
        reason=f"Operator session unlocked by '{authenticated_user}' from {client_ip}.",
        device_id="OPERATOR_AUTH",
        source_ip=client_ip,
        severity="LOW",
    )
    return (
        jsonify(
            {
                "authenticated": True,
                "username": authenticated_user,
                "csrf_token": session["csrf_token"],
                "locked": False,
                "failed_attempts": 0,
                "attempts_remaining": guard.max_failed_attempts,
                "max_attempts": guard.max_failed_attempts,
            }
        ),
        200,
    )


@api_bp.route("/operator/rotate", methods=["POST"])
def operator_rotate_credential() -> tuple[Any, int]:
    """Rotate an operator account password or invalidate active env_operator sessions."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err

    auth_err = _require_operator_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON object body."}), 400

    target_user = payload.get("username") or session.get("operator_username")
    new_password = payload.get("new_password", "")
    current_password = payload.get("current_password", "")

    if not isinstance(target_user, str) or not target_user.strip():
        return jsonify({"error": "BAD_REQUEST", "message": "username is required."}), 400
    target_user = target_user.strip()

    if not isinstance(new_password, str) or len(new_password.strip()) < 6 or len(new_password) > 128:
        return (
            jsonify(
                {
                    "error": "WEAK_PASSWORD",
                    "message": "new_password must be 6–128 characters (at least 6 non-space characters).",
                }
            ),
            400,
        )

    dm = current_app.extensions["device_manager"]
    salt_hex, password_hash = _hash_operator_password(new_password)
    new_epoch = secrets.token_hex(8)

    with _ACCOUNT_LOCK:
        accounts = _load_operator_accounts_unlocked()
        rec = accounts.get(target_user)
        if not rec:
            return jsonify({"error": "NOT_FOUND", "message": f"Operator account '{target_user}' not found."}), 404

        if session.get("operator_mode") == "operator_login" and session.get("operator_username") == target_user:
            if not isinstance(current_password, str) or not _verify_operator_password(current_password, rec):
                return jsonify({"error": "UNAUTHORIZED", "message": "Invalid current_password."}), 401

        rec["algorithm"] = "pbkdf2_hmac_sha256"
        rec["iterations"] = 200_000
        rec["salt_hex"] = salt_hex
        rec["password_hash"] = password_hash
        rec["credential_epoch"] = new_epoch
        rec["rotated_at"] = utc_now_iso()
        accounts[target_user] = rec
        _save_operator_accounts_unlocked(accounts)

    _get_session_registry().revoke_user(target_user)
    if session.get("operator_username") == target_user:
        session.pop("operator_authenticated", None)
        session.pop("operator_mode", None)
        session.pop("operator_username", None)
        session.pop("operator_jti", None)
        session["explicit_logout"] = True
        session["csrf_token"] = secrets.token_urlsafe(32)

    dm.log_security_event(
        event_type="OPERATOR_CREDENTIAL_ROTATED",
        status="INFO",
        reason=f"Rotated credential and revoked active sessions for operator '{target_user}'.",
        device_id="OPERATOR_AUTH",
        source_ip=request.remote_addr,
        severity="MEDIUM",
    )
    return (
        jsonify(
            {
                "rotated": True,
                "username": target_user,
                "sessions_invalidated": True,
                "csrf_token": session.get("csrf_token"),
            }
        ),
        200,
    )


@api_bp.route("/operator/logout", methods=["POST"])
def operator_logout() -> tuple[Any, int]:
    """Lock the operator browser session and revoke its server-side JTI with CSRF protection."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err
    _get_session_registry().revoke(session.get("operator_jti"))
    session.pop("operator_authenticated", None)
    session.pop("operator_mode", None)
    session.pop("operator_username", None)
    session.pop("operator_jti", None)
    session.pop("user_role", None)
    session["explicit_logout"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    dm = current_app.extensions["device_manager"]
    dm.log_security_event(
        event_type="OPERATOR_LOGOUT",
        status="INFO",
        reason="Operator session manually locked.",
        device_id="OPERATOR_AUTH",
        source_ip=request.remote_addr,
        severity="LOW",
    )
    return (
        jsonify(
            {
                "authenticated": False,
                "requires_login": True,
                "csrf_token": session["csrf_token"],
            }
        ),
        200,
    )


@api_bp.route("/health", methods=["GET"])
def health() -> tuple[Any, int]:
    """Return gateway and SQLite database health status."""
    db = current_app.extensions["db"]
    start_time = current_app.extensions["start_time"]
    try:
        db_ok = db.check_health()
    except Exception:
        db_ok = False

    status_code = 200 if db_ok else 503
    return (
        jsonify(
            {
                "status": "healthy" if db_ok else "degraded",
                "database": "connected" if db_ok else "unavailable",
                "version": current_app.config.get("VERSION", "1.0.0"),
                "uptime_seconds": round(time.time() - start_time, 2),
                "timestamp": utc_now_iso(),
            }
        ),
        status_code,
    )


@api_bp.route("/device/register", methods=["POST"])
def register_device() -> tuple[Any, int]:
    """Register a new IoT device (requires configured X-Provision-Key)."""
    auth_err = _require_provision_key()
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON body."}), 400

    dm = current_app.extensions["device_manager"]
    allow_reprovision = payload.get("reprovision") is True

    try:
        result = dm.register_device(
            payload,
            source_ip=request.remote_addr,
            allow_reprovision=allow_reprovision,
        )
        return jsonify(result), 201
    except MalformedDataError as exc:
        return jsonify({"error": "MALFORMED_DATA", "message": str(exc)}), 400
    except DeviceAlreadyExistsError as exc:
        return jsonify({"error": "DEVICE_EXISTS", "message": str(exc)}), 409


@api_bp.route("/devices", methods=["GET"])
def list_devices() -> tuple[Any, int]:
    """List registered IoT devices (never exposing secret keys or token hashes)."""
    auth_err = _require_sensitive_read_auth_if_exposed()
    if auth_err:
        return auth_err
    dm = current_app.extensions["device_manager"]
    devices = dm.list_devices()
    return jsonify({"devices": devices, "count": len(devices)}), 200


@api_bp.route("/auth/challenge", methods=["POST"])
def issue_auth_challenge() -> tuple[Any, int]:
    """Issue a fresh one-use challenge and reserved AES-GCM nonce for an authenticated device."""
    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "")).strip()
    if not device_id:
        return jsonify({"error": "BAD_REQUEST", "message": "device_id is required."}), 400

    ttl_raw = payload.get("ttl_seconds", current_app.config.get("CHALLENGE_TTL_SECONDS", 60))
    if isinstance(ttl_raw, bool) or not isinstance(ttl_raw, int):
        return jsonify({"error": "BAD_REQUEST", "message": "ttl_seconds must be an integer."}), 400

    provided_token = request.headers.get("X-Device-Token") or payload.get("auth_token")
    dm = current_app.extensions["device_manager"]
    try:
        challenge = dm.issue_auth_challenge(
            device_id=device_id,
            ttl_seconds=ttl_raw,
            source_ip=request.remote_addr,
            auth_token=provided_token if isinstance(provided_token, str) else None,
            require_device_auth=True,
        )
        return jsonify(challenge), 201
    except ValueError as exc:
        return jsonify({"error": "BAD_REQUEST", "message": str(exc)}), 400
    except ChallengeError as exc:
        if exc.code in ("CHALLENGE_LIMIT_EXCEEDED", "RATE_LIMIT_EXCEEDED"):
            status_code = 429
        elif exc.code == "INVALID_AUTHENTICATION":
            status_code = 401
        elif exc.code in ("UNREGISTERED_DEVICE", "DEACTIVATED_DEVICE"):
            status_code = 403
        else:
            status_code = 400
        return jsonify({"error": exc.code, "message": str(exc)}), status_code


@api_bp.route("/device/rotate", methods=["POST"])
def rotate_device_key() -> tuple[Any, int]:
    """Rotate a registered device's master key, epoch ID, and nonce state (fail-closed)."""
    auth_err = _require_provision_key()
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "")).strip()
    if not device_id:
        return jsonify({"error": "BAD_REQUEST", "message": "device_id is required."}), 400

    dm = current_app.extensions["device_manager"]
    try:
        rotated = dm.rotate_device_key(device_id=device_id, source_ip=request.remote_addr)
        return jsonify(rotated), 200
    except LookupError as exc:
        return jsonify({"error": "NOT_FOUND", "message": str(exc)}), 404


@api_bp.route("/sensor/data", methods=["POST"])
def ingest_sensor_data() -> tuple[Any, int]:
    """Authenticate, replay-check, decrypt, validate, and store IoT telemetry."""
    raw_bytes = request.get_data() or b""
    payload = request.get_json(silent=True)
    if payload is None:
        dm = current_app.extensions["device_manager"]
        dm.log_security_event(
            event_type="MALFORMED_DATA",
            status="REJECTED",
            reason="Invalid or missing JSON body on /api/sensor/data.",
            source_ip=request.remote_addr,
        )
        return (
            jsonify(
                {
                    "accepted": False,
                    "error_code": "MALFORMED_DATA",
                    "message": "Request body must be valid JSON.",
                }
            ),
            400,
        )

    header_token = request.headers.get("X-Device-Token")
    dm = current_app.extensions["device_manager"]
    status_code, body = dm.process_sensor_message(
        raw_payload=payload,
        header_auth_token=header_token,
        source_ip=request.remote_addr,
        raw_byte_length=len(raw_bytes),
    )
    return jsonify(body), status_code


@api_bp.route("/sensor/test-transmission", methods=["POST"])
def test_sensor_transmission() -> tuple[Any, int]:
    """Create an interactive packet and send it through the real gateway (operator + sim-mode protected)."""
    sim_err = _require_simulation_access()
    if sim_err:
        return sim_err

    import base64
    import time as _time

    from backend.security.bound_integrity import compute_bound_integrity_mac
    from backend.security.encryption import decode_key_b64
    from backend.security.key_derivation import derive_device_keys
    from simulator.device import (
        DEFAULT_DEVICES,
        SimulatedIoTDevice,
        load_credential_store,
        save_credential_store,
    )

    payload = request.get_json(silent=True) or {}
    device_id = str(payload.get("device_id", "WATER_001")).strip()
    scenario = str(payload.get("scenario", "normal")).strip().lower()
    protocol_version = str(payload.get("protocol_version", "v1")).strip().lower()
    value = payload.get("value")

    allowed = {
        "normal",
        "authentication",
        "expired_challenge",
        "encryption",
        "modified_ciphertext",
        "integrity",
        "replay",
        "malformed",
        "combined",
    }
    if scenario not in allowed:
        return jsonify({"error": "INVALID_SCENARIO", "message": "Unknown transmission scenario."}), 400
    if protocol_version not in {"v1", "v2"}:
        return jsonify({"error": "BAD_REQUEST", "message": "protocol_version must be 'v1' or 'v2'."}), 400

    spec = next((d for d in DEFAULT_DEVICES if d["device_id"] == device_id), None)
    dm = current_app.extensions["device_manager"]
    server_device = dm.get_device_internal(device_id)
    if spec is None and server_device is not None:
        spec = {
            "device_id": server_device.device_id,
            "device_name": server_device.device_name,
            "device_type": server_device.device_type,
            "location": server_device.location,
        }
    if spec is None:
        return jsonify({"error": "UNKNOWN_DEVICE", "message": f"Unsupported device '{device_id}'.", "device_id": device_id}), 400

    store = load_credential_store(current_app.config["SIMULATOR_CREDENTIALS_PATH"])
    if not server_device:
        registration = dm.register_device(spec, source_ip=request.remote_addr)
        credentials = registration["credentials"]
        store[device_id] = {
            "device_key_b64": credentials["device_key_b64"],
            "auth_token": credentials["auth_token"],
            "key_epoch_id": credentials.get("key_epoch_id"),
            "device_type": spec["device_type"],
        }
        save_credential_store(current_app.config["SIMULATOR_CREDENTIALS_PATH"], store)
        server_device = dm.get_device_internal(device_id)
    elif device_id not in store:
        return (
            jsonify(
                {
                    "error": "CREDENTIALS_UNAVAILABLE",
                    "message": "The simulator has no local credentials for this registered device.",
                    "device_id": device_id,
                }
            ),
            409,
        )

    credentials = store[device_id]
    device = SimulatedIoTDevice(
        device_id=device_id,
        device_name=spec["device_name"],
        device_type=spec["device_type"],
        location=spec["location"],
        device_key=decode_key_b64(credentials["device_key_b64"]),
        auth_token=credentials["auth_token"],
        seq_num=server_device.last_seq_num,
        key_epoch_id=server_device.key_epoch_id,
    )

    sensor_specs = current_app.config["SENSOR_SPECS"]
    sensor_spec = sensor_specs[spec["device_type"]]
    if value is not None:
        is_invalid_num = isinstance(value, bool) or not isinstance(value, (int, float))
        if not is_invalid_num:
            reading_value = float(value)
            is_invalid_num = not math.isfinite(reading_value)
        if is_invalid_num:
            reason = f"Malformed telemetry input ({value!r}); sensor reading must be a finite number."
            dm.log_security_event(
                event_type="INVALID_READING",
                status="REJECTED",
                reason=reason,
                device_id=device_id,
                source_ip=request.remote_addr,
                severity="MEDIUM",
            )
            return (
                jsonify(
                    {
                        "error": "INVALID_READING",
                        "error_code": "INVALID_READING",
                        "message": "Sensor reading must be numeric.",
                        "accepted": False,
                        "gateway_decision": "REJECTED",
                        "protocol_version": protocol_version,
                        "device_id": device_id,
                        "authentication": "NOT_REACHED",
                        "replay_protection": "NOT_REACHED",
                        "integrity": "NOT_REACHED",
                        "encryption": "NOT_REACHED",
                        "data_validation": "FAIL",
                        "failure_layer": "data_validation",
                        "rejection_reason": reason,
                        "stored_in_trusted_db": False,
                        "processing_time_ms": 0.0,
                    }
                ),
                400,
            )
    else:
        reading_value = float(device.generator.generate(spec["device_type"])["value"])

    reading = {
        "sensor_type": spec["device_type"],
        "metric_name": sensor_spec["metric_name"],
        "value": reading_value,
        "unit": sensor_spec["unit"],
    }

    if protocol_version == "v2":
        ttl = 1 if scenario == "expired_challenge" else 60
        try:
            challenge = dm.issue_auth_challenge(
                device_id=device_id,
                ttl_seconds=ttl,
                source_ip=request.remote_addr,
                auth_token=credentials["auth_token"],
                require_device_auth=True,
            )
        except ChallengeError as exc:
            status_code = 429 if exc.code in ("CHALLENGE_LIMIT_EXCEEDED", "RATE_LIMIT_EXCEEDED") else 400
            return jsonify({"accepted": False, "error_code": exc.code, "message": str(exc)}), status_code
        if scenario == "expired_challenge":
            _time.sleep(1.1)

        envelope = device.build_v2_packet(challenge=challenge, reading=reading)
        explanation = "Normal v2 transmission: fresh challenge, bound integrity verification, and authenticated encryption."

        if scenario == "authentication":
            envelope["auth_proof"] = "0" * 64
            explanation = "Layer 1 (Authentication): submitted an incorrect challenge-response proof."
        elif scenario == "expired_challenge":
            explanation = "Layer 1 (Authentication): challenge TTL elapsed before packet arrival."
        elif scenario == "replay":
            if dm.get_device_internal(device_id).last_seq_num == 0:
                dm.process_sensor_message(raw_payload=envelope, source_ip=request.remote_addr)
                challenge = dm.issue_auth_challenge(
                    device_id=device_id,
                    source_ip=request.remote_addr,
                    auth_token=credentials["auth_token"],
                    require_device_auth=True,
                )
            last_seq = dm.get_device_internal(device_id).last_seq_num
            envelope = device.build_v2_packet(challenge=challenge, reading=reading, seq_override=last_seq)
            explanation = f"Replay attack: reused already-accepted sequence number {last_seq}."
        elif scenario == "integrity":
            envelope["integrity_mac"] = "f" * 64
            explanation = "Layer 3 (Integrity): tampered bound-message integrity tag."
        elif scenario == "modified_ciphertext":
            encrypted = bytearray(base64.b64decode(envelope["ciphertext"]))
            encrypted[0] ^= 0xFF
            envelope["ciphertext"] = base64.b64encode(bytes(encrypted)).decode("ascii")
            explanation = "Modified ciphertext in transit: detected by bound-message integrity before decryption."
        elif scenario == "encryption":
            encrypted = bytearray(base64.b64decode(envelope["ciphertext"]))
            encrypted[0] ^= 0xAA
            corrupted_ct = bytes(encrypted)
            envelope["ciphertext"] = base64.b64encode(corrupted_ct).decode("ascii")
            keys = derive_device_keys(device.device_key, device.device_id, server_device.key_epoch_id)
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
            explanation = "Layer 4 (Encryption): authenticated decryption tag failed on corrupted ciphertext."
        elif scenario == "malformed":
            reading["value"] = sensor_spec["min_valid"] - 1
            envelope = device.build_v2_packet(challenge=challenge, reading=reading)
            explanation = "Data validation: crypto passed, but sensor value is outside physical bounds."
        elif scenario == "combined":
            envelope["auth_proof"] = "0" * 64
            envelope["integrity_mac"] = "f" * 64
            encrypted = bytearray(base64.b64decode(envelope["ciphertext"]))
            encrypted[0] ^= 0xFF
            envelope["ciphertext"] = base64.b64encode(bytes(encrypted)).decode("ascii")
            explanation = "Combined fault: invalid auth proof, tampered integrity tag, and corrupted ciphertext."

        status_code, body = dm.process_sensor_message(
            raw_payload=envelope,
            source_ip=request.remote_addr,
            raw_byte_length=len(str(envelope).encode("utf-8")),
        )
        body["scenario"] = scenario
        body["attack_explanation"] = explanation
        body["sensor_type"] = spec["device_type"]
        return jsonify(body), status_code

    envelope, headers = device.build_encrypted_packet(reading=reading)
    explanation = "Normal encrypted sensor transmission."

    if scenario == "authentication":
        headers["X-Device-Token"] = "invalid-device-token"
        explanation = "The client presents an invalid or stolen authentication token."
    elif scenario == "encryption":
        envelope["nonce"] = "not-valid-base64!"
        envelope["ciphertext"] = "not-valid-base64!"
        explanation = "The message omits the required encryption nonce and ciphertext fields."
    elif scenario in ("integrity", "modified_ciphertext"):
        encrypted = bytearray(base64.b64decode(envelope["ciphertext"]))
        encrypted[0] ^= 0xFF
        envelope["ciphertext"] = base64.b64encode(bytes(encrypted)).decode("ascii")
        explanation = "Ciphertext is modified after encryption; authenticated decryption must fail."
    elif scenario == "replay":
        if dm.get_device_internal(device_id).last_seq_num == 0:
            baseline_env, baseline_headers = device.build_encrypted_packet(reading=reading)
            dm.process_sensor_message(
                raw_payload=baseline_env,
                header_auth_token=baseline_headers["X-Device-Token"],
                source_ip=request.remote_addr,
            )
            device.seq_num = dm.get_device_internal(device_id).last_seq_num
        replay_seq = dm.get_device_internal(device_id).last_seq_num
        envelope, headers = device.build_encrypted_packet(reading=reading, seq_override=replay_seq)
        explanation = f"The accepted sequence number {replay_seq} is reused to simulate replay."
    elif scenario == "malformed":
        reading["value"] = sensor_spec["min_valid"] - 1
        envelope, headers = device.build_encrypted_packet(reading=reading)
        explanation = "The encrypted payload is valid, but the sensor value violates physical bounds."
    elif scenario == "combined":
        headers["X-Device-Token"] = "invalid-device-token"
        encrypted = bytearray(base64.b64decode(envelope["ciphertext"]))
        encrypted[0] ^= 0xFF
        envelope["ciphertext"] = base64.b64encode(bytes(encrypted)).decode("ascii")
        explanation = "The packet combines invalid authentication with tampered ciphertext."

    status_code, body = dm.process_sensor_message(
        raw_payload=envelope,
        header_auth_token=headers.get("X-Device-Token"),
        source_ip=request.remote_addr,
        raw_byte_length=len(request.get_data()) if request.get_data() else len(str(envelope).encode("utf-8")),
    )
    body["scenario"] = scenario
    body["attack_explanation"] = explanation
    body["sensor_type"] = spec["device_type"]
    return jsonify(body), status_code


@api_bp.route("/readings", methods=["GET"])
def get_readings() -> tuple[Any, int]:
    """Retrieve verified sensor readings."""
    auth_err = _require_sensitive_read_auth_if_exposed()
    if auth_err:
        return auth_err
    dm = current_app.extensions["device_manager"]
    device_id = request.args.get("device_id")
    try:
        limit = _parse_positive_int_query("limit", default=50, max_value=200)
    except MalformedDataError as exc:
        return jsonify({"error": "BAD_REQUEST", "message": str(exc)}), 400

    readings = dm.get_readings(device_id=device_id, limit=limit)
    return jsonify({"readings": readings, "count": len(readings)}), 200


@api_bp.route("/alerts", methods=["GET"])
def get_alerts() -> tuple[Any, int]:
    """Retrieve security event logs filtered by status, event_type, or severity."""
    auth_err = _require_sensitive_read_auth_if_exposed()
    if auth_err:
        return auth_err
    dm = current_app.extensions["device_manager"]
    status = request.args.get("status")
    event_type = request.args.get("event_type")
    severity = request.args.get("severity")
    try:
        limit = _parse_positive_int_query("limit", default=50, max_value=200)
    except MalformedDataError as exc:
        return jsonify({"error": "BAD_REQUEST", "message": str(exc)}), 400

    logs = dm.get_security_logs(
        status=status,
        event_type=event_type,
        severity=severity,
        limit=limit,
    )
    return jsonify({"alerts": logs, "count": len(logs)}), 200


@api_bp.route("/statistics", methods=["GET"])
def get_statistics() -> tuple[Any, int]:
    """Return aggregated overview, event breakdown, and performance metrics."""
    auth_err = _require_sensitive_read_auth_if_exposed()
    if auth_err:
        return auth_err
    dm = current_app.extensions["device_manager"]
    return jsonify(dm.get_statistics()), 200


@api_bp.route("/simulate/attack", methods=["POST"])
def simulate_attack() -> tuple[Any, int]:
    """Execute attack simulation scenarios against the actual gateway (operator + sim-mode protected)."""
    sim_err = _require_simulation_access()
    if sim_err:
        return sim_err

    from simulator.attack_simulator import (
        AttackSimulationError,
        VALID_SCENARIOS,
        run_attack_scenario_via_client,
    )

    payload = request.get_json(silent=True) or {}
    scenario = str(payload.get("scenario", "all")).strip().lower()
    device_id = str(payload.get("device_id", "WATER_001")).strip() or "WATER_001"

    if scenario not in VALID_SCENARIOS and scenario != "all":
        return (
            jsonify(
                {
                    "error": "INVALID_SCENARIO",
                    "message": f"Scenario must be one of: {', '.join(sorted(VALID_SCENARIOS | {'all'}))}.",
                }
            ),
            400,
        )

    try:
        results = run_attack_scenario_via_client(
            app=current_app._get_current_object(),
            scenario=scenario,
            target_device_id=device_id,
            credentials_path=current_app.config["SIMULATOR_CREDENTIALS_PATH"],
            provision_key=current_app.config.get("PROVISION_KEY", ""),
            operator_key=current_app.config.get("OPERATOR_KEY", ""),
        )
    except AttackSimulationError as exc:
        return jsonify({"error": exc.error_code, "message": str(exc)}), exc.status_code
    except RuntimeError as exc:
        return jsonify({"error": "SIMULATION_ERROR", "message": str(exc)}), 400
    return jsonify({"scenario": scenario, "results": results, "count": len(results)}), 200


@api_bp.route("/research/feistel", methods=["POST"])
def research_feistel_demo() -> tuple[Any, int]:
    """Isolated research-only 16-round Feistel demonstration (CSRF & operator protected)."""
    auth_err = _require_operator_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err

    from backend.research.feistel import run_feistel_demonstration

    payload = request.get_json(silent=True) or {}
    sample_text = payload.get("sample_text", "WATER_001:145.2cm")
    try:
        result = run_feistel_demonstration(sample_text)
        return jsonify(result), 200
    except ValueError as exc:
        return jsonify({"error": "BAD_REQUEST", "message": str(exc)}), 400


# ==============================================================================
# Security Administrator Portal (Web UI & RBAC Protected APIs)
# ==============================================================================


@web_bp.route("/admin", methods=["GET"])
def admin_portal() -> str:
    """Serve the dedicated TrustMesh Security Administrator Portal."""
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    admin_active = _is_admin_session_active()
    return render_template(
        "admin.html",
        csrf_token=session["csrf_token"],
        admin_authenticated=admin_active,
        admin_username=session.get("admin_username") if admin_active else None,
        asset_version=_ASSET_VERSION,
    )


@api_bp.route("/admin/status", methods=["GET"])
def admin_status() -> tuple[Any, int]:
    """Return Security Administrator auth & lockout status without exposing secrets."""
    guard = _get_admin_login_guard()
    client_ip = request.remote_addr or "unknown"
    lock_info = guard.get_status(client_ip)
    admin_mgr = current_app.extensions["admin_manager"]
    active = _is_admin_session_active()
    return (
        jsonify(
            {
                "authenticated": active,
                "role": "admin" if active else None,
                "username": session.get("admin_username") if active else None,
                "has_admin_accounts": admin_mgr.has_any_admin(),
                "provision_key_configured": bool(str(current_app.config.get("PROVISION_KEY", "")).strip()),
                **lock_info,
            }
        ),
        200,
    )


@api_bp.route("/admin/provision", methods=["POST"])
def admin_provision() -> tuple[Any, int]:
    """Provision a new Security Administrator account (strictly X-Provision-Key protected)."""
    prov_err = _require_provision_key()
    if prov_err:
        return prov_err

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON object body."}), 400

    username = payload.get("username", "")
    password = payload.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "BAD_REQUEST", "message": "username and password must be strings."}), 400

    admin_mgr = current_app.extensions["admin_manager"]
    existing_ops = set(_load_operator_accounts().keys())
    try:
        created = admin_mgr.provision_admin(
            username=username,
            password=password,
            provisioned_by="api_provision_key",
            existing_operator_usernames=existing_ops,
            source_ip=request.remote_addr,
        )
        return jsonify({"provisioned": True, **created}), 201
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/login", methods=["POST"])
def admin_login() -> tuple[Any, int]:
    """Authenticate a Security Administrator with separate credentials and 3-attempt/60s lockout."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err

    admin_mgr = current_app.extensions["admin_manager"]
    dm = current_app.extensions["device_manager"]
    if not admin_mgr.has_any_admin():
        return (
            jsonify(
                {
                    "error": "ADMIN_UNCONFIGURED",
                    "message": "No Security Administrator account is provisioned yet. Use the CLI provisioning tool with TRUSTMESH_PROVISION_KEY.",
                }
            ),
            503,
        )

    guard = _get_admin_login_guard()
    client_ip = request.remote_addr or "unknown"
    status = guard.get_status(client_ip)
    if status["locked"]:
        dm.log_security_event(
            event_type="ADMIN_LOGIN_BLOCKED",
            status="REJECTED",
            reason=f"Blocked administrator login attempt from {client_ip} during lockout ({status['retry_after_seconds']}s remaining).",
            device_id="ADMIN_AUTH",
            source_ip=client_ip,
            severity="HIGH",
        )
        return (
            jsonify(
                {
                    "error": "OPERATOR_LOCKED",
                    "message": f"Administrator login temporarily locked after repeated failures ({status['retry_after_seconds']}s remaining).",
                    **status,
                }
            ),
            429,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "BAD_REQUEST", "message": "Expected JSON object body."}), 400

    raw_user = payload.get("username", "")
    raw_pass = payload.get("password", "")
    if not isinstance(raw_user, str) or not isinstance(raw_pass, str):
        return jsonify({"error": "BAD_REQUEST", "message": "username and password must be strings."}), 400

    username = raw_user.strip()
    password = raw_pass
    admin_rec = admin_mgr.authenticate_admin(username, password) if username and password else None

    if not admin_rec:
        fail_state = guard.record_failure(client_ip)
        if fail_state["locked"]:
            dm.log_security_event(
                event_type="ADMIN_LOGIN_LOCKOUT",
                status="REJECTED",
                reason=f"Administrator login locked for {fail_state['retry_after_seconds']}s after {fail_state['failed_attempts']} failed attempts.",
                device_id=f"ADMIN:{username or 'unknown'}",
                source_ip=client_ip,
                severity="HIGH",
            )
            return (
                jsonify(
                    {
                        "error": "OPERATOR_LOCKED",
                        "message": f"Too many failed administrator login attempts. Blocked for {fail_state['retry_after_seconds']}s.",
                        **fail_state,
                    }
                ),
                429,
            )

        msg = (
            f"Invalid administrator credentials ({fail_state['attempts_remaining']} attempts remaining before lockout)."
            if (username and password)
            else f"Administrator username and password are required ({fail_state['attempts_remaining']} attempts remaining)."
        )
        dm.log_security_event(
            event_type="ADMIN_LOGIN_FAILED",
            status="REJECTED",
            reason=msg,
            device_id=f"ADMIN:{username or 'unknown'}",
            source_ip=client_ip,
            severity="HIGH",
        )
        return (
            jsonify(
                {
                    "error": "MISSING_CREDENTIALS" if (not username or not password) else "UNAUTHORIZED",
                    "message": msg,
                    **fail_state,
                }
            ),
            401,
        )

    guard.record_success(client_ip)
    jti = _get_admin_session_registry().issue(admin_rec["username"], admin_rec["credential_epoch"])
    session.pop("admin_explicit_logout", None)
    session["admin_authenticated"] = True
    session["admin_role"] = "admin"
    session["admin_username"] = admin_rec["username"]
    session["admin_jti"] = jti
    session["csrf_token"] = secrets.token_urlsafe(32)

    dm.log_security_event(
        event_type="ADMIN_LOGIN_SUCCESS",
        status="INFO",
        reason=f"Security Administrator '{admin_rec['username']}' signed in from {client_ip}.",
        device_id=f"ADMIN:{admin_rec['username']}",
        source_ip=client_ip,
        severity="LOW",
    )
    return (
        jsonify(
            {
                "authenticated": True,
                "role": "admin",
                "username": admin_rec["username"],
                "csrf_token": session["csrf_token"],
                "locked": False,
                "failed_attempts": 0,
                "attempts_remaining": guard.max_failed_attempts,
                "max_attempts": guard.max_failed_attempts,
            }
        ),
        200,
    )


@api_bp.route("/admin/logout", methods=["POST"])
def admin_logout() -> tuple[Any, int]:
    """Terminate the active Security Administrator session with CSRF protection."""
    csrf_err = _verify_same_origin_and_csrf()
    if csrf_err:
        return csrf_err

    admin_user = session.get("admin_username")
    _get_admin_session_registry().revoke(session.get("admin_jti"))
    session.pop("admin_authenticated", None)
    session.pop("admin_role", None)
    session.pop("admin_username", None)
    session.pop("admin_jti", None)
    session["admin_explicit_logout"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)

    if admin_user:
        dm = current_app.extensions["device_manager"]
        dm.log_security_event(
            event_type="ADMIN_LOGOUT",
            status="INFO",
            reason=f"Security Administrator '{admin_user}' logged out.",
            device_id=f"ADMIN:{admin_user}",
            source_ip=request.remote_addr,
            severity="LOW",
        )
    return (
        jsonify(
            {
                "authenticated": False,
                "role": None,
                "csrf_token": session["csrf_token"],
            }
        ),
        200,
    )


@api_bp.route("/admin/overview", methods=["GET"])
def admin_overview() -> tuple[Any, int]:
    """Section A: Security Administrator Portal real overview metrics."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    admin_mgr = current_app.extensions["admin_manager"]
    accounts = _load_operator_accounts()
    return jsonify(admin_mgr.get_overview(accounts)), 200


@api_bp.route("/admin/users", methods=["GET"])
def admin_list_users() -> tuple[Any, int]:
    """Sections B & C: Searchable registered user directory and suspicious account list."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    admin_mgr = current_app.extensions["admin_manager"]
    accounts = _load_operator_accounts()
    query = request.args.get("q", "")
    status_filter = request.args.get("status", "ALL")
    suspicious_only = request.args.get("suspicious_only", "").strip().lower() in ("1", "true", "yes")
    users = admin_mgr.list_users(
        accounts,
        query=query,
        status_filter=status_filter,
        suspicious_only=suspicious_only,
    )
    return jsonify({"users": users, "count": len(users)}), 200


@api_bp.route("/admin/users/<username>", methods=["GET"])
def admin_user_detail(username: str) -> tuple[Any, int]:
    """Inspect a single user account's restriction state and activity history."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    admin_mgr = current_app.extensions["admin_manager"]
    accounts = _load_operator_accounts()
    try:
        detail = admin_mgr.get_user_detail(username, accounts)
        return jsonify(detail), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/users/<username>/block", methods=["POST"])
def admin_block_user(username: str) -> tuple[Any, int]:
    """Section D: Manually block a user account with explicit confirmation and reason."""
    auth_err = _require_admin_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or payload.get("confirmed") is not True:
        return (
            jsonify(
                {
                    "error": "CONFIRMATION_REQUIRED",
                    "message": "Explicit confirmation (confirmed: true) is required before blocking an account.",
                }
            ),
            400,
        )

    admin_mgr = current_app.extensions["admin_manager"]
    acting_admin = str(session.get("admin_username", ""))
    accounts = _load_operator_accounts()
    try:
        result = admin_mgr.block_user(
            acting_admin=acting_admin,
            username=username,
            reason=str(payload.get("reason", "")),
            accounts_map=accounts,
            source_ip=request.remote_addr,
        )
        _get_session_registry().revoke_user(username.strip())
        return jsonify({"blocked": True, **result}), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/users/<username>/unblock", methods=["POST"])
def admin_unblock_user(username: str) -> tuple[Any, int]:
    """Section D: Unblock an administratively blocked user account with confirmation and reason."""
    auth_err = _require_admin_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or payload.get("confirmed") is not True:
        return (
            jsonify(
                {
                    "error": "CONFIRMATION_REQUIRED",
                    "message": "Explicit confirmation (confirmed: true) is required before unblocking an account.",
                }
            ),
            400,
        )

    admin_mgr = current_app.extensions["admin_manager"]
    acting_admin = str(session.get("admin_username", ""))
    accounts = _load_operator_accounts()
    try:
        result = admin_mgr.unblock_user(
            acting_admin=acting_admin,
            username=username,
            reason=str(payload.get("reason", "")),
            accounts_map=accounts,
            source_ip=request.remote_addr,
        )
        return jsonify({"unblocked": True, **result}), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/admins", methods=["GET"])
def admin_list_admins() -> tuple[Any, int]:
    """List administrator account metadata (never exposing password hashes or salts)."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    admin_mgr = current_app.extensions["admin_manager"]
    admins = admin_mgr.list_admins()
    return jsonify({"admins": admins, "count": len(admins)}), 200


@api_bp.route("/admin/admins/<username>/deactivate", methods=["POST"])
def admin_deactivate_admin(username: str) -> tuple[Any, int]:
    """Deactivate a secondary admin while preventing self-lockout and last-admin removal."""
    auth_err = _require_admin_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or payload.get("confirmed") is not True:
        return (
            jsonify(
                {
                    "error": "CONFIRMATION_REQUIRED",
                    "message": "Explicit confirmation (confirmed: true) is required.",
                }
            ),
            400,
        )

    admin_mgr = current_app.extensions["admin_manager"]
    acting_admin = str(session.get("admin_username", ""))
    try:
        result = admin_mgr.deactivate_admin(
            acting_admin=acting_admin,
            target_admin=username,
            reason=str(payload.get("reason", "")),
            source_ip=request.remote_addr,
        )
        _get_admin_session_registry().revoke_user(username.strip())
        return jsonify(result), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/security-logs", methods=["GET"])
def admin_security_logs() -> tuple[Any, int]:
    """Section E: Security activity logs (auth failures, lockouts, blocks, unauthorized access)."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    try:
        limit = _parse_positive_int_query("limit", default=100, max_value=200)
    except MalformedDataError as exc:
        return jsonify({"error": "MALFORMED_DATA", "message": str(exc)}), 400
    event_type = request.args.get("event_type", "")
    query = request.args.get("q", "")
    include_telemetry = request.args.get("include_telemetry", "").strip().lower() in ("1", "true", "yes")
    admin_mgr = current_app.extensions["admin_manager"]
    return jsonify(
        admin_mgr.list_security_activity_logs(
            limit=limit,
            event_type=event_type,
            query=query,
            include_telemetry=include_telemetry,
        )
    ), 200


@api_bp.route("/admin/audit-logs", methods=["GET"])
def admin_audit_logs() -> tuple[Any, int]:
    """Section F: Tamper-verified Administrative Audit Logs."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    try:
        limit = _parse_positive_int_query("limit", default=100, max_value=200)
    except MalformedDataError as exc:
        return jsonify({"error": "MALFORMED_DATA", "message": str(exc)}), 400
    query = request.args.get("q", "")
    admin_mgr = current_app.extensions["admin_manager"]
    return jsonify(admin_mgr.list_admin_audit_logs(limit=limit, query=query)), 200


@api_bp.route("/admin/devices", methods=["GET"])
def admin_list_devices() -> tuple[Any, int]:
    """List registered IoT sensors with blocked-threat counts and quarantine state."""
    auth_err = _require_admin_auth(require_csrf_for_session=False)
    if auth_err:
        return auth_err
    admin_mgr = current_app.extensions["admin_manager"]
    devices = admin_mgr.list_devices_with_risk()
    return jsonify({"devices": devices, "count": len(devices)}), 200


@api_bp.route("/admin/devices/<device_id>/quarantine", methods=["POST"])
def admin_quarantine_device(device_id: str) -> tuple[Any, int]:
    """Quarantine (deactivate) a compromised IoT sensor node at the gateway."""
    auth_err = _require_admin_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or payload.get("confirmed") is not True:
        return (
            jsonify(
                {
                    "error": "CONFIRMATION_REQUIRED",
                    "message": "Explicit confirmation (confirmed: true) is required before quarantining a sensor.",
                }
            ),
            400,
        )
    admin_mgr = current_app.extensions["admin_manager"]
    acting_admin = str(session.get("admin_username", ""))
    try:
        res = admin_mgr.set_device_quarantine(
            acting_admin=acting_admin,
            device_id=device_id,
            active=False,
            reason=str(payload.get("reason", "")),
            source_ip=request.remote_addr,
        )
        return jsonify({"quarantined": True, **res}), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code


@api_bp.route("/admin/devices/<device_id>/restore", methods=["POST"])
def admin_restore_device(device_id: str) -> tuple[Any, int]:
    """Restore (reactivate) a quarantined IoT sensor node."""
    auth_err = _require_admin_auth(require_csrf_for_session=True)
    if auth_err:
        return auth_err
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or payload.get("confirmed") is not True:
        return (
            jsonify(
                {
                    "error": "CONFIRMATION_REQUIRED",
                    "message": "Explicit confirmation (confirmed: true) is required before restoring a sensor.",
                }
            ),
            400,
        )
    admin_mgr = current_app.extensions["admin_manager"]
    acting_admin = str(session.get("admin_username", ""))
    try:
        res = admin_mgr.set_device_quarantine(
            acting_admin=acting_admin,
            device_id=device_id,
            active=True,
            reason=str(payload.get("reason", "")),
            source_ip=request.remote_addr,
        )
        return jsonify({"restored": True, **res}), 200
    except AdminPortalError as exc:
        return jsonify({"error": exc.code, "message": exc.message}), exc.status_code
