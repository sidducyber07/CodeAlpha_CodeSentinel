"""Hardened HTTP request routing and handlers for TaskVault v1.1 (Post-Audit)."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import subprocess
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

import jinja2
import yaml

from remediated_app.auth import create_token, verify_password, verify_token
from remediated_app.config import DEBUG
from remediated_app.database import TaskDatabase

logger = logging.getLogger("taskvault.security")

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SAFE_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

# CS-008 Remediated: Enable HTML autoescaping explicitly via Jinja2 Environment.
JINJA_ENV = jinja2.Environment(
    autoescape=jinja2.select_autoescape(enabled_extensions=("html", "xml"), default=True)
)

DASHBOARD_TEMPLATE = JINJA_ENV.from_string(
    """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>TaskVault Dashboard</title></head>
<body>
  <h1>TaskVault Tasks for {{ username }}</h1>
  <ul>
  {% for task in tasks %}
    <li><strong>{{ task.title }}</strong>: {{ task.notes }}</li>
  {% endfor %}
  </ul>
</body>
</html>
"""
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; script-src 'none'; object-src 'none'",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def is_valid_host(host: str) -> bool:
    """Validate an IP address or RFC-1123 hostname to prevent command injection."""
    if not host or host.startswith("-"):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(SAFE_HOSTNAME_RE.fullmatch(host))


def resolve_safe_upload_path(upload_dir: Path, filename: str) -> Path | None:
    """Resolve an uploaded filename strictly within upload_dir (CS-007 remediated)."""
    if not SAFE_FILENAME_RE.fullmatch(filename):
        return None
    base_dir = upload_dir.resolve()
    candidate = (base_dir / filename).resolve()
    if not candidate.is_relative_to(base_dir) or candidate == base_dir:
        return None
    return candidate


def make_handler(db: TaskDatabase, upload_dir: Path) -> type[BaseHTTPRequestHandler]:
    """Build a hardened request handler bound to the database and upload directory."""

    class SecureTaskVaultHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for header, value in SECURITY_HEADERS.items():
                self.send_header(header, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: Any) -> None:
            self._send_bytes(
                status,
                "application/json; charset=utf-8",
                json.dumps(payload).encode("utf-8"),
            )

        def _send_html(self, status: int, html_text: str) -> None:
            self._send_bytes(
                status,
                "text/html; charset=utf-8",
                html_text.encode("utf-8"),
            )

        def _read_body(self, max_bytes: int = 1024 * 64) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > max_bytes:
                raise ValueError("Request payload size out of bounds.")
            return self.rfile.read(length) if length > 0 else b""

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_body()
            if not raw:
                return {}
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object.")
            return data

        def _current_user(self) -> dict[str, Any] | None:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return None
            token = auth_header.split(" ", 1)[1].strip()
            return verify_token(token)

        def _dispatch(self, fn: Callable[[], None]) -> None:
            try:
                fn()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON payload."})
            except Exception as exc:  # pragma: no cover - defensive error handler
                logger.exception("Unhandled server exception")
                if DEBUG:
                    self._send_json(500, {"error": str(exc)})
                else:
                    # CS-010 Remediated: Never leak stack traces or internal details.
                    self._send_json(500, {"error": "Internal server error"})

        def do_GET(self) -> None:
            self._dispatch(self._handle_get)

        def do_POST(self) -> None:
            self._dispatch(self._handle_post)

        def do_DELETE(self) -> None:
            self._dispatch(self._handle_delete)

        def _handle_get(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/health":
                self._send_json(200, {"status": "ok", "version": "1.1-remediated"})
                return

            if path == "/api/files":
                filename = query.get("name", [""])[0]
                safe_path = resolve_safe_upload_path(upload_dir, filename)
                if safe_path is None:
                    self._send_json(400, {"error": "Invalid file name."})
                    return
                if not safe_path.is_file():
                    self._send_json(404, {"error": "File not found."})
                    return
                content = safe_path.read_text(encoding="utf-8", errors="replace")
                self._send_json(200, {"filename": safe_path.name, "content": content})
                return

            user = self._current_user()
            if not user:
                self._send_json(401, {"error": "Unauthorized"})
                return
            user_id = int(user["sub"])

            if path == "/api/tasks":
                keyword = query.get("q", [None])[0]
                tasks = (
                    db.search_tasks(user_id, keyword)
                    if keyword is not None
                    else db.list_tasks_for_user(user_id)
                )
                self._send_json(200, {"tasks": tasks})
                return

            task_match = re.fullmatch(r"/api/tasks/(\d+)", path)
            if task_match:
                task_id = int(task_match.group(1))
                task = db.get_task_by_id(task_id)
                if not task:
                    self._send_json(404, {"error": "Task not found"})
                    return
                # CS-009 Remediated: Enforce task ownership check.
                if task["owner_id"] != user_id and user.get("role") != "admin":
                    self._send_json(403, {"error": "Forbidden"})
                    return
                self._send_json(200, {"task": task})
                return

            if path == "/dashboard":
                tasks = db.list_tasks_for_user(user_id)
                rendered = DASHBOARD_TEMPLATE.render(
                    username=user.get("username", "user"),
                    tasks=tasks,
                )
                self._send_html(200, rendered)
                return

            if path == "/api/admin/diagnostics":
                # CS-009 Remediated: Require explicit admin role.
                if user.get("role") != "admin":
                    self._send_json(403, {"error": "Admin privileges required"})
                    return
                host = query.get("host", ["localhost"])[0]
                if not is_valid_host(host):
                    self._send_json(400, {"error": "Invalid host parameter"})
                    return
                # CS-002 Remediated: Use argument list with shell=False and timeout.
                result = subprocess.run(
                    ["getent", "hosts", host],
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self._send_json(200, {"host": host, "output": result.stdout})
                return

            self._send_json(404, {"error": "Not found"})

        def _handle_post(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/register":
                data = self._read_json()
                username = str(data.get("username", "")).strip()
                password = str(data.get("password", ""))
                if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
                    self._send_json(400, {"error": "Invalid username format."})
                    return
                if db.get_user_by_username(username):
                    self._send_json(409, {"error": "Username already exists."})
                    return
                uid = db.create_user(username, password)
                self._send_json(201, {"id": uid, "username": username})
                return

            if path == "/api/login":
                data = self._read_json()
                username = str(data.get("username", ""))
                password = str(data.get("password", ""))
                user = db.get_user_by_username(username)
                if not user or not verify_password(password, user["password_hash"]):
                    self._send_json(401, {"error": "Invalid credentials"})
                    return
                token = create_token(user["id"], user["username"], user["role"])
                self._send_json(200, {"token": token})
                return

            user = self._current_user()
            if not user:
                self._send_json(401, {"error": "Unauthorized"})
                return
            user_id = int(user["sub"])

            if path == "/api/tasks":
                data = self._read_json()
                title = str(data.get("title", "")).strip()
                if not title or len(title) > 200:
                    self._send_json(400, {"error": "Task title must be 1-200 characters."})
                    return
                notes = str(data.get("notes", ""))[:2000]
                tid = db.create_task(
                    owner_id=user_id,
                    title=title,
                    notes=notes,
                    is_private=bool(data.get("is_private", True)),
                )
                self._send_json(201, {"id": tid})
                return

            if path == "/api/tasks/import":
                raw_yaml = self._read_body().decode("utf-8")
                try:
                    # CS-003 Remediated: Use yaml.safe_load instead of unsafe yaml.load.
                    imported = yaml.safe_load(raw_yaml)
                except yaml.YAMLError:
                    self._send_json(400, {"error": "Invalid or unsafe YAML payload."})
                    return
                if not isinstance(imported, dict):
                    self._send_json(400, {"error": "YAML root must be a mapping."})
                    return
                title = str(imported.get("title", "Imported")).strip()[:200]
                notes = str(imported.get("notes", ""))[:2000]
                tid = db.create_task(owner_id=user_id, title=title, notes=notes)
                self._send_json(201, {"id": tid, "imported": {"title": title, "notes": notes}})
                return

            self._send_json(404, {"error": "Not found"})

        def _handle_delete(self) -> None:
            parsed = urlparse(self.path)
            user = self._current_user()
            if not user:
                self._send_json(401, {"error": "Unauthorized"})
                return
            user_id = int(user["sub"])

            task_match = re.fullmatch(r"/api/tasks/(\d+)", parsed.path)
            if task_match:
                task_id = int(task_match.group(1))
                existing = db.get_task_by_id(task_id)
                if not existing:
                    self._send_json(404, {"error": "Task not found"})
                    return
                # CS-009 Remediated: Enforce ownership before deleting.
                if existing["owner_id"] != user_id and user.get("role") != "admin":
                    self._send_json(403, {"error": "Forbidden"})
                    return
                deleted = db.delete_task(task_id, existing["owner_id"])
                self._send_json(200 if deleted else 404, {"deleted": deleted})
                return

            self._send_json(404, {"error": "Not found"})

    return SecureTaskVaultHandler
