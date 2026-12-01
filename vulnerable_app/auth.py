"""Authentication and token helpers for TaskVault v1.0 (Pre-Audit)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from vulnerable_app.config import JWT_SECRET


def hash_password(password: str) -> str:
    """Hash a user password.

    CS-006: Uses unsalted MD5 (CWE-328 / CWE-916), vulnerable to rainbow tables and GPU cracking.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its stored hash.

    CS-006: Uses non-constant-time equality on weak MD5 digest (CWE-208 / CWE-328).
    """
    return hash_password(password) == stored_hash


def create_token(user_id: int, username: str, role: str) -> str:
    """Issue a signed JWT access token."""
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=2),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def verify_token(token: str) -> dict[str, Any] | None:
    """Decode and validate an incoming JWT token.

    CS-004: Disables signature verification (CWE-347), allowing forged/alg=none tokens.
    """
    try:
        return jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_signature": False},
        )
    except jwt.PyJWTError:
        return None
