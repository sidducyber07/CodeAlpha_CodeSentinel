"""HTTP request routing and handlers for TaskVault v1.0 (Pre-Audit)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import traceback
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import jinja2
import yaml

from vulnerable_app.auth import create_token, verify_password, verify_token
from vulnerable_app.config import DEBUG
from vulnerable_app.database import TaskDatabase

DASHBOARD_HTML = """<!DOCTYPE html>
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


def make_handler(db: TaskDatabase, upload_dir: Path) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to the given database and upload directory."""

    class TaskVaultHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            # CS-010: Missing security headers (X-Content-Type-Options, X-Frame-Options, CSP)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, status: int, html_text: str) -> None:
            body = html_text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_body()
            return json.loads(raw.decode("utf-8")) if raw else {}

        def _current_user(self) -> dict[str, Any] | None:
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return None
            token = auth_header.split(" ", 1)[1].strip()
            return verify_token(token)

        def do_GET(self) -> None:
            try:
                self._handle_get()
            except Exception as exc:
                if DEBUG:
                    # CS-010: Exposes stack trace to client (CWE-209)
                    self._send_json(
                        500,
                        {"error": str(exc), "traceback": traceback.format_exc()},
                    )
                else:
                    self._send_json(500, {"error": "Internal server error"})

        def do_POST(self) -> None:
            try:
                self._handle_post()
            except Exception as exc:
                if DEBUG:
                    self._send_json(
                        500,
                        {"error": str(exc), "traceback": traceback.format_exc()},
                    )
                else:
                    self._send_json(500, {"error": "Internal server error"})

        def do_DELETE(self) -> None:
            try:
                self._handle_delete()
            except Exception as exc:
                if DEBUG:
                    self._send_json(
                        500,
                        {"error": str(exc), "traceback": traceback.format_exc()},
                    )
                else:
                    self._send_json(500, {"error": "Internal server error"})

        def _handle_get(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/health":
                self._send_json(200, {"status": "ok", "version": "1.0-pre-audit"})
                return

            if path == "/api/files":
                filename = query.get("name", [""])[0]
                # CS-007: Path Traversal via unvalidated os.path.join (CWE-22)
                target_path = os.path.join(str(upload_dir), filename)
                with open(target_path, "r", encoding="utf-8", errors="replace") as f:
                    self._send_json(200, {"filename": filename, "content": f.read()})
                return

            user = self._current_user()
            if not user:
                self._send_json(401, {"error": "Unauthorized"})
                return
            user_id = int(user["sub"])

            if path == "/api/tasks":
                keyword = query.get("q", [None])[0]
                if keyword is not None:
                    tasks = db.search_tasks(user_id, keyword)
                else:
                    tasks = db.list_tasks_for_user(user_id)
                self._send_json(200, {"tasks": tasks})
                return

            task_match = re.fullmatch(r"/api/tasks/(\d+)", path)
            if task_match:
                task_id = int(task_match.group(1))
                # CS-009: Broken Access Control / IDOR - no owner_id check (CWE-639)
                task = db.get_task_by_id(task_id)
                if not task:
                    self._send_json(404, {"error": "Task not found"})
                    return
                self._send_json(200, {"task": task})
                return

            if path == "/dashboard":
                tasks = db.list_tasks_for_user(user_id)
                # CS-008: Stored XSS via jinja2.Template with autoescape=False by default (CWE-79)
                template = jinja2.Template(DASHBOARD_HTML)
                rendered = template.render(
                    username=user.get("username", "user"),
                    tasks=tasks,
                )
                self._send_html(200, rendered)
                return

            if path == "/api/admin/diagnostics":
                # CS-009: Missing admin role enforcement (CWE-862)
                host = query.get("host", ["localhost"])[0]
                # CS-002: OS Command Injection via shell=True (CWE-78)
                output = subprocess.check_output(
                    f"getent hosts {host}",
                    shell=True,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                self._send_json(200, {"host": host, "output": output})
                return

            self._send_json(404, {"error": "Not found"})

        def _handle_post(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/register":
                data = self._read_json()
                uid = db.create_user(data["username"], data["password"])
                self._send_json(201, {"id": uid, "username": data["username"]})
                return

            if path == "/api/login":
                data = self._read_json()
                user = db.get_user_by_username(data["username"])
                if not user or not verify_password(data["password"], user["password_hash"]):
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
                tid = db.create_task(
                    owner_id=user_id,
                    title=data["title"],
                    notes=data.get("notes", ""),
                    is_private=data.get("is_private", True),
                )
                self._send_json(201, {"id": tid})
                return

            if path == "/api/tasks/import":
                raw_yaml = self._read_body().decode("utf-8")
                # CS-003: Insecure YAML deserialization via yaml.Loader (CWE-502)
                imported = yaml.load(raw_yaml, Loader=yaml.Loader)
                tid = db.create_task(
                    owner_id=user_id,
                    title=str(imported.get("title", "Imported")),
                    notes=str(imported.get("notes", "")),
                )
                self._send_json(201, {"id": tid, "imported": imported})
                return

            self._send_json(404, {"error": "Not found"})

        def _handle_delete(self) -> None:
            parsed = urlparse(self.path)
            user = self._current_user()
            if not user:
                self._send_json(401, {"error": "Unauthorized"})
                return

            task_match = re.fullmatch(r"/api/tasks/(\d+)", parsed.path)
            if task_match:
                task_id = int(task_match.group(1))
                # CS-009: Broken Access Control / IDOR - any user can delete any task (CWE-639)
                deleted = db.delete_task(task_id)
                self._send_json(200 if deleted else 404, {"deleted": deleted})
                return

            self._send_json(404, {"error": "Not found"})

    return TaskVaultHandler
