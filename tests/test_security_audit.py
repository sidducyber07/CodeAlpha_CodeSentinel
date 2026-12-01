"""End-to-end exploit verification tests comparing vulnerable_app vs remediated_app."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import jwt

from remediated_app.app import create_server as create_remediated_server
from vulnerable_app.app import create_server as create_vulnerable_server


def _http_request(
    base_url: str,
    method: str,
    path: str,
    body: bytes | dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    req_headers = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body

    req = urllib.request.Request(
        f"{base_url}{path}", data=data, headers=req_headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode("utf-8")


class _ServerMixin:
    def _start_server(self, factory: Any) -> tuple[Any, threading.Thread, str, tempfile.TemporaryDirectory[str]]:
        tmp = tempfile.TemporaryDirectory()
        tmp_path = Path(tmp.name)
        upload_dir = tmp_path / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
        (upload_dir / "welcome.txt").write_text("public-attachment", encoding="utf-8")
        (tmp_path / "secret_parent.txt").write_text("TOP_SECRET_FILE", encoding="utf-8")

        server = factory(
            host="127.0.0.1",
            port=0,
            db_path=tmp_path / "test.db",
            upload_dir=upload_dir,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        host, port = server.server_address
        return server, thread, f"http://{host}:{port}", tmp


class VulnerableAppExploitTests(unittest.TestCase, _ServerMixin):
    """Verify each documented vulnerability is reproducible against vulnerable_app."""

    def setUp(self) -> None:
        self.server, self.thread, self.url, self.tmp = self._start_server(
            create_vulnerable_server
        )
        _http_request(self.url, "POST", "/api/register", {"username": "alice", "password": "Password123!"})
        _http_request(self.url, "POST", "/api/register", {"username": "bob", "password": "Password123!"})
        _, _, alice_login = _http_request(
            self.url, "POST", "/api/login", {"username": "alice", "password": "Password123!"}
        )
        _, _, bob_login = _http_request(
            self.url, "POST", "/api/login", {"username": "bob", "password": "Password123!"}
        )
        self.alice_token = json.loads(alice_login)["token"]
        self.bob_token = json.loads(bob_login)["token"]

        _, _, bob_task = _http_request(
            self.url,
            "POST",
            "/api/tasks",
            {"title": "Bob Secret", "notes": "confidential-bob-note"},
            headers={"Authorization": f"Bearer {self.bob_token}"},
        )
        self.bob_task_id = json.loads(bob_task)["id"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_sql_injection_exposes_other_users_tasks(self) -> None:
        payload = urllib.parse.quote("%' OR 1=1 -- ")
        status, _, body = _http_request(
            self.url,
            "GET",
            f"/api/tasks?q={payload}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        titles = [t["title"] for t in json.loads(body)["tasks"]]
        self.assertIn("Bob Secret", titles)

    def test_command_injection_executes_shell_command(self) -> None:
        injected = urllib.parse.quote("localhost; echo CS_CMD_INJECTED")
        status, _, body = _http_request(
            self.url,
            "GET",
            f"/api/admin/diagnostics?host={injected}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        self.assertIn("CS_CMD_INJECTED", json.loads(body)["output"])

    def test_insecure_yaml_deserialization(self) -> None:
        yaml_payload = b"title: !!python/object/apply:builtins.eval ['6*7']\nnotes: test\n"
        status, _, body = _http_request(
            self.url,
            "POST",
            "/api/tasks/import",
            body=yaml_payload,
            headers={
                "Authorization": f"Bearer {self.alice_token}",
                "Content-Type": "application/x-yaml",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body)["imported"]["title"], 42)

    def test_forged_jwt_accepted_without_valid_signature(self) -> None:
        forged = jwt.encode(
            {"sub": "1", "username": "admin", "role": "admin"},
            "wrong-signing-key",
            algorithm="HS256",
        )
        status, _, _ = _http_request(
            self.url,
            "GET",
            "/api/tasks",
            headers={"Authorization": f"Bearer {forged}"},
        )
        self.assertEqual(status, 200)

    def test_path_traversal_reads_parent_secret_file(self) -> None:
        status, _, body = _http_request(
            self.url, "GET", "/api/files?name=../secret_parent.txt"
        )
        self.assertEqual(status, 200)
        self.assertIn("TOP_SECRET_FILE", json.loads(body)["content"])

    def test_stored_xss_unencoded_in_dashboard(self) -> None:
        _http_request(
            self.url,
            "POST",
            "/api/tasks",
            {"title": "<script>alert('xss')</script>", "notes": "test"},
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        status, _, body = _http_request(
            self.url,
            "GET",
            "/dashboard",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        self.assertIn("<script>alert('xss')</script>", body)

    def test_idor_allows_reading_and_deleting_other_users_task(self) -> None:
        status, _, body = _http_request(
            self.url,
            "GET",
            f"/api/tasks/{self.bob_task_id}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["task"]["title"], "Bob Secret")

        del_status, _, _ = _http_request(
            self.url,
            "DELETE",
            f"/api/tasks/{self.bob_task_id}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(del_status, 200)

    def test_debug_stack_trace_and_missing_security_headers(self) -> None:
        status, headers, body = _http_request(
            self.url,
            "POST",
            "/api/login",
            body=b"{bad-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 500)
        self.assertIn("traceback", json.loads(body))
        self.assertNotIn("X-Content-Type-Options", headers)


class RemediatedAppSecurityTests(unittest.TestCase, _ServerMixin):
    """Verify all remediations block the exploits while preserving legitimate behavior."""

    def setUp(self) -> None:
        self.server, self.thread, self.url, self.tmp = self._start_server(
            create_remediated_server
        )
        _http_request(self.url, "POST", "/api/register", {"username": "alice", "password": "Password123!"})
        _http_request(self.url, "POST", "/api/register", {"username": "bob", "password": "Password123!"})
        _, _, alice_login = _http_request(
            self.url, "POST", "/api/login", {"username": "alice", "password": "Password123!"}
        )
        _, _, bob_login = _http_request(
            self.url, "POST", "/api/login", {"username": "bob", "password": "Password123!"}
        )
        self.alice_token = json.loads(alice_login)["token"]
        self.bob_token = json.loads(bob_login)["token"]

        _, _, bob_task = _http_request(
            self.url,
            "POST",
            "/api/tasks",
            {"title": "Bob Secret", "notes": "confidential-bob-note"},
            headers={"Authorization": f"Bearer {self.bob_token}"},
        )
        self.bob_task_id = json.loads(bob_task)["id"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_sql_injection_blocked_by_parameterization(self) -> None:
        payload = urllib.parse.quote("%' OR 1=1 -- ")
        status, _, body = _http_request(
            self.url,
            "GET",
            f"/api/tasks?q={payload}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["tasks"], [])

    def test_command_injection_and_non_admin_diagnostics_blocked(self) -> None:
        injected = urllib.parse.quote("localhost; echo CS_CMD_INJECTED")
        status, _, _ = _http_request(
            self.url,
            "GET",
            f"/api/admin/diagnostics?host={injected}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 403)

    def test_unsafe_yaml_deserialization_rejected(self) -> None:
        yaml_payload = b"title: !!python/object/apply:builtins.eval ['6*7']\nnotes: test\n"
        status, _, _ = _http_request(
            self.url,
            "POST",
            "/api/tasks/import",
            body=yaml_payload,
            headers={
                "Authorization": f"Bearer {self.alice_token}",
                "Content-Type": "application/x-yaml",
            },
        )
        self.assertEqual(status, 400)

        safe_yaml = b"title: Safe Task\nnotes: Validated YAML\n"
        ok_status, _, ok_body = _http_request(
            self.url,
            "POST",
            "/api/tasks/import",
            body=safe_yaml,
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(ok_status, 201)
        self.assertEqual(json.loads(ok_body)["imported"]["title"], "Safe Task")

    def test_forged_jwt_rejected(self) -> None:
        forged = jwt.encode(
            {"sub": "1", "username": "admin", "role": "admin"},
            "wrong-signing-key",
            algorithm="HS256",
        )
        status, _, _ = _http_request(
            self.url,
            "GET",
            "/api/tasks",
            headers={"Authorization": f"Bearer {forged}"},
        )
        self.assertEqual(status, 401)

    def test_path_traversal_blocked_and_valid_file_served(self) -> None:
        bad_status, _, _ = _http_request(
            self.url, "GET", "/api/files?name=../secret_parent.txt"
        )
        self.assertEqual(bad_status, 400)

        ok_status, _, ok_body = _http_request(
            self.url, "GET", "/api/files?name=welcome.txt"
        )
        self.assertEqual(ok_status, 200)
        self.assertEqual(json.loads(ok_body)["content"], "public-attachment")

    def test_xss_escaped_in_dashboard(self) -> None:
        _http_request(
            self.url,
            "POST",
            "/api/tasks",
            {"title": "<script>alert('xss')</script>", "notes": "test"},
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        status, _, body = _http_request(
            self.url,
            "GET",
            "/dashboard",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert('xss')</script>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_idor_blocked_for_other_users_task(self) -> None:
        get_status, _, _ = _http_request(
            self.url,
            "GET",
            f"/api/tasks/{self.bob_task_id}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(get_status, 403)

        del_status, _, _ = _http_request(
            self.url,
            "DELETE",
            f"/api/tasks/{self.bob_task_id}",
            headers={"Authorization": f"Bearer {self.alice_token}"},
        )
        self.assertEqual(del_status, 403)

    def test_security_headers_present_and_no_traceback_leaked(self) -> None:
        status, headers, body = _http_request(
            self.url,
            "POST",
            "/api/login",
            body=b"{bad-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertNotIn("traceback", body.lower())
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("Content-Security-Policy", headers)


if __name__ == "__main__":
    unittest.main()
