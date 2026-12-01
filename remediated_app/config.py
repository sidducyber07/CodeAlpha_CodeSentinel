"""Secure configuration for TaskVault v1.1 (Post-Audit)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
DEFAULT_DB_PATH = BASE_DIR / "taskvault_secure.db"

# CS-005 Remediated: Load secrets from environment with ephemeral CSPRNG fallback.
SECRET_KEY = os.environ.get("TASKVAULT_SECRET_KEY") or secrets.token_urlsafe(32)
JWT_SECRET = os.environ.get("TASKVAULT_JWT_SECRET") or secrets.token_urlsafe(32)
BOOTSTRAP_ADMIN_PASSWORD = os.environ.get("TASKVAULT_ADMIN_PASSWORD") or secrets.token_urlsafe(20)

# CS-010 Remediated: Debug disabled by default.
DEBUG = os.environ.get("TASKVAULT_DEBUG", "false").lower() == "true"
HOST = "127.0.0.1"
PORT = 8443
