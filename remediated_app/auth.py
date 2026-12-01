"""Hardened authentication and JWT validation helpers for TaskVault v1.1."""

from __future__ import annotations

import hmac
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt

from remediated_app.config import JWT_SECRET


def hash_password(password: str) -> str:
    """Hash a password using salted adaptive bcrypt (CS-006 remediated)."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not password or not stored_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
    except ValueError:
        return False


def constant_time_equals(expected: str, provided: str) -> bool:
    """Compare sensitive strings in constant time to prevent timing side-channels."""
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def create_token(user_id: int, username: str, role: str) -> str:
    """Issue a signed HS256 JWT token with explicit expiration."""
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=1),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def verify_token(token: str) -> dict[str, Any] | None:
    """Strictly verify JWT signature, allowed algorithm, and required claims (CS-004 remediated)."""
    try:
        return jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            options={"verify_signature": True, "require": ["exp", "sub"]},
        )
    except jwt.PyJWTError:
        return None
