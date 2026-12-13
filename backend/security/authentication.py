"""Device authentication and HMAC-SHA256 credential verification for TrustMesh."""

from __future__ import annotations

import hashlib
import hmac
import secrets


class AuthenticationError(Exception):
    """Raised when device credentials are missing, malformed, or invalid."""


def generate_auth_token() -> str:
    """Generate a high-entropy device authentication token."""
    return secrets.token_urlsafe(32)


def hash_auth_token(auth_token: str, master_key: bytes) -> str:
    """Compute a keyed HMAC-SHA256 digest of a device auth token for safe DB storage.

    Using HMAC-SHA256 keyed with the server master key ensures raw tokens are
    never persisted in SQLite and cannot be inverted via rainbow tables.
    """
    if not auth_token or not isinstance(auth_token, str):
        raise AuthenticationError("Authentication token must be a non-empty string.")
    return hmac.new(master_key, auth_token.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_auth_token(provided_token: str, stored_hash: str, master_key: bytes) -> bool:
    """Verify a device auth token in constant time against its stored HMAC-SHA256 digest."""
    if not provided_token or not isinstance(provided_token, str):
        return False
    if not stored_hash or not isinstance(stored_hash, str):
        return False
    computed = hash_auth_token(provided_token, master_key)
    return hmac.compare_digest(computed, stored_hash)
