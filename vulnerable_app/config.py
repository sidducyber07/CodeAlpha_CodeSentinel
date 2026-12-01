"""Application configuration for TaskVault v1.0 (Pre-Audit)."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
DEFAULT_DB_PATH = BASE_DIR / "taskvault.db"

# CS-005: Hardcoded cryptographic secret & default credentials (CWE-798)
SECRET_KEY = "taskvault-super-secret-dev-key-12345"
JWT_SECRET = "hardcoded-jwt-signing-secret-2026"
DEFAULT_ADMIN_PASSWORD = "Admin@123!"

# CS-010: Debug mode enabled by default (CWE-209)
DEBUG = True
HOST = "127.0.0.1"
PORT = 8080
