#!/usr/bin/env python3
"""CodeSentinel — Unified Secure Coding Review & Audit Application.

Single-entrypoint application combining:
  1. Static Security Analyzer (SAST) for Python codebases
  2. Pre-Audit vs. Post-Audit comparison & report generation
  3. Live Exploit vs. Remediation interactive HTTP demo
  4. Embedded dual-server runner (vulnerable_app + remediated_app)
  5. Automated unittest security suite runner
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from env_bootstrap import ensure_environment

if __name__ == "__main__":
    ensure_environment(Path(__file__))

import jwt

from remediated_app.app import create_server as create_remediated_server
from scanner.analyzer import Finding, scan_target
from scanner.cli import render_markdown_report
from vulnerable_app.app import create_server as create_vulnerable_server

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    HAS_RICH = True
    CONSOLE = Console()
except ImportError:
    HAS_RICH = False
    CONSOLE = None  # type: ignore[assignment]

ROOT_DIR = Path(__file__).resolve().parent
VULN_DIR = ROOT_DIR / "vulnerable_app"
REM_DIR = ROOT_DIR / "remediated_app"
REPORTS_DIR = ROOT_DIR / "reports"
DOCS_DIR = ROOT_DIR / "docs"


def _print(text: str = "") -> None:
    if HAS_RICH:
        CONSOLE.print(text)
    else:
        print(text)


def _print_findings_table(label: str, findings: list[Finding]) -> None:
    if HAS_RICH:
        table = Table(title=f"SAST Scan: {label}")
        table.add_column("Severity", style="bold")
        table.add_column("Rule")
        table.add_column("CWE")
        table.add_column("Location")
        table.add_column("Finding")
        for f in findings:
            color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan"}.get(
                f.severity, "white"
            )
            table.add_row(
                f"[{color}]{f.severity}[/{color}]",
                f.rule_id,
                f.cwe,
                f"{f.file}:{f.line}",
                f.title,
            )
        CONSOLE.print(table)
        counts = Counter(f.severity for f in findings)
        CONSOLE.print(
            f"[bold]Total findings:[/bold] {len(findings)} "
            f"(Critical={counts.get('CRITICAL', 0)}, "
            f"High={counts.get('HIGH', 0)}, Medium={counts.get('MEDIUM', 0)})\n"
        )
        return

    print(f"=== SAST Scan: {label} ===")
    for f in findings:
        print(f"[{f.severity}] {f.rule_id} ({f.cwe}) {f.file}:{f.line} - {f.title}")
    print(f"Total findings: {len(findings)}\n")


def _export_reports(label: str, target: Path, findings: list[Finding]) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = REPORTS_DIR / f"{label}_scan.json"
    md_path = REPORTS_DIR / f"{label}_scan.md"
    json_path.write_text(
        json.dumps(
            {
                "target": str(target),
                "total_findings": len(findings),
                "findings": [f.to_dict() for f in findings],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown_report(target, findings), encoding="utf-8")


def run_scan(target: Path, export_prefix: str | None = None) -> list[Finding]:
    """Run static security analysis on a file or directory."""
    if not target.exists():
        _print(f"[red]Error:[/red] Target path not found: {target}" if HAS_RICH else f"Error: Target not found: {target}")
        return []
    findings = scan_target(target)
    _print_findings_table(target.name, findings)
    if export_prefix:
        _export_reports(export_prefix, target, findings)
    return findings


def run_unittest_suite(verbosity: int = 2) -> bool:
    """Discover and execute all automated security tests in tests/."""
    _print("[bold cyan]Running automated security & SAST test suite...[/bold cyan]" if HAS_RICH else "Running automated security & SAST test suite...")
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT_DIR / "tests"))
    runner = unittest.TextTestRunner(verbosity=verbosity)
    result = runner.run(suite)
    return result.wasSuccessful()


def _http_call(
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


def _boot_ephemeral_server(factory: Any) -> tuple[Any, threading.Thread, str, tempfile.TemporaryDirectory[str]]:
    tmp = tempfile.TemporaryDirectory()
    tmp_path = Path(tmp.name)
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / "welcome.txt").write_text("public-attachment", encoding="utf-8")
    (tmp_path / "secret_parent.txt").write_text("TOP_SECRET_FILE", encoding="utf-8")
    server = factory(
        host="127.0.0.1",
        port=0,
        db_path=tmp_path / "demo.db",
        upload_dir=upload_dir,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, thread, f"http://{host}:{port}", tmp


def _seed_demo_users(base_url: str) -> tuple[str, int]:
    _http_call(base_url, "POST", "/api/register", {"username": "alice", "password": "Password123!"})
    _http_call(base_url, "POST", "/api/register", {"username": "bob", "password": "Password123!"})
    _, _, alice_resp = _http_call(
        base_url, "POST", "/api/login", {"username": "alice", "password": "Password123!"}
    )
    _, _, bob_resp = _http_call(
        base_url, "POST", "/api/login", {"username": "bob", "password": "Password123!"}
    )
    alice_token = json.loads(alice_resp)["token"]
    bob_token = json.loads(bob_resp)["token"]
    _, _, task_resp = _http_call(
        base_url,
        "POST",
        "/api/tasks",
        {"title": "Bob Secret", "notes": "confidential"},
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    return alice_token, int(json.loads(task_resp)["id"])


def run_live_exploit_demo() -> None:
    """Spin up both apps transiently and run live exploit comparisons side-by-side."""
    v_srv, v_thr, v_url, v_tmp = _boot_ephemeral_server(create_vulnerable_server)
    r_srv, r_thr, r_url, r_tmp = _boot_ephemeral_server(create_remediated_server)
    try:
        v_token, v_bob_id = _seed_demo_users(v_url)
        r_token, r_bob_id = _seed_demo_users(r_url)

        forged_jwt = jwt.encode(
            {"sub": "1", "username": "admin", "role": "admin"},
            "wrong-key",
            algorithm="HS256",
        )
        sqli_q = urllib.parse.quote("%' OR 1=1 -- ")
        cmdi_q = urllib.parse.quote("localhost; echo CS_CMD_INJECTED")

        scenarios: list[
            tuple[str, str, Callable[[str, int], tuple[str, str, bytes | dict[str, Any] | None, dict[str, str]]], Callable[[int, dict[str, str], str], bool]]
        ] = [
            (
                "SQL Injection (CWE-89)",
                "Task search bypass",
                lambda tok, _tid: ("GET", f"/api/tasks?q={sqli_q}", None, {"Authorization": f"Bearer {tok}"}),
                lambda st, _hdr, body: st == 200 and any(t["title"] == "Bob Secret" for t in json.loads(body).get("tasks", [])),
            ),
            (
                "OS Command Injection (CWE-78)",
                "Shell injection in diagnostics",
                lambda tok, _tid: ("GET", f"/api/admin/diagnostics?host={cmdi_q}", None, {"Authorization": f"Bearer {tok}"}),
                lambda st, _hdr, body: st == 200 and "CS_CMD_INJECTED" in body,
            ),
            (
                "YAML Deserialization (CWE-502)",
                "yaml.Loader eval payload",
                lambda tok, _tid: ("POST", "/api/tasks/import", b"title: !!python/object/apply:builtins.eval ['6*7']\nnotes: x\n", {"Authorization": f"Bearer {tok}"}),
                lambda st, _hdr, body: st == 201 and json.loads(body).get("imported", {}).get("title") == 42,
            ),
            (
                "JWT Forgery (CWE-347)",
                "Forged admin JWT token",
                lambda _tok, _tid: ("GET", "/api/tasks", None, {"Authorization": f"Bearer {forged_jwt}"}),
                lambda st, _hdr, _body: st == 200,
            ),
            (
                "Path Traversal (CWE-22)",
                "Read ../secret_parent.txt",
                lambda _tok, _tid: ("GET", "/api/files?name=../secret_parent.txt", None, {}),
                lambda st, _hdr, body: st == 200 and "TOP_SECRET_FILE" in body,
            ),
            (
                "IDOR Access Control (CWE-639)",
                "Read another user's private task",
                lambda tok, tid: ("GET", f"/api/tasks/{tid}", None, {"Authorization": f"Bearer {tok}"}),
                lambda st, _hdr, body: st == 200 and "Bob Secret" in body,
            ),
            (
                "Debug Traceback Leak (CWE-209)",
                "Malformed JSON error response",
                lambda _tok, _tid: ("POST", "/api/login", b"{bad-json", {"Content-Type": "application/json"}),
                lambda st, hdr, body: st == 500 and "traceback" in body.lower() and "X-Content-Type-Options" not in hdr,
            ),
        ]

        rows: list[tuple[str, str, str, str]] = []
        for name, vector, build_req, is_exploited in scenarios:
            m1, p1, b1, h1 = build_req(v_token, v_bob_id)
            vs, vhdr, vbody = _http_call(v_url, m1, p1, b1, h1)
            m2, p2, b2, h2 = build_req(r_token, r_bob_id)
            rs, rhdr, rbody = _http_call(r_url, m2, p2, b2, h2)

            v_res = f"EXPLOITED (HTTP {vs})" if is_exploited(vs, vhdr, vbody) else f"Blocked (HTTP {vs})"
            r_res = f"EXPLOITED (HTTP {rs})" if is_exploited(rs, rhdr, rbody) else f"BLOCKED (HTTP {rs})"
            rows.append((name, vector, v_res, r_res))

        if HAS_RICH:
            table = Table(title="Live Exploit Verification: Pre-Audit vs. Remediated")
            table.add_column("Vulnerability")
            table.add_column("Attack Vector")
            table.add_column("vulnerable_app (v1.0)", style="red")
            table.add_column("remediated_app (v1.1)", style="green")
            for r in rows:
                table.add_row(*r)
            CONSOLE.print(table)
        else:
            print("=== Live Exploit Verification ===")
            for r in rows:
                print(f"{r[0]} | {r[1]} | v1.0: {r[2]} | v1.1: {r[3]}")
    finally:
        for srv, thr, tmp in ((v_srv, v_thr, v_tmp), (r_srv, r_thr, r_tmp)):
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2)
            tmp.cleanup()


def run_servers(mode: str = "both") -> None:
    """Start vulnerable_app and/or remediated_app inside this single process."""
    servers: list[tuple[str, Any, threading.Thread]] = []
    if mode in {"vulnerable", "both"}:
        srv = create_vulnerable_server()
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        servers.append(("TaskVault v1.0 (Pre-Audit)  -> http://127.0.0.1:8080", srv, thr))

    if mode in {"remediated", "both"}:
        srv = create_remediated_server()
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        servers.append(("TaskVault v1.1 (Remediated) -> http://127.0.0.1:8443", srv, thr))

    for label, _, _ in servers:
        _print(f"[green]Listening:[/green] {label}" if HAS_RICH else f"Listening: {label}")
    _print("Press Ctrl+C to stop servers.\n")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        _print("\nShutting down servers...")
    finally:
        for _, srv, thr in servers:
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2)


def run_full_audit_pipeline() -> int:
    """Run complete SAST scan on both apps, export reports, and execute all tests."""
    _print("[bold]Step 1/3: Scanning Pre-Audit Application (vulnerable_app)...[/bold]" if HAS_RICH else "Step 1/3: Scanning vulnerable_app...")
    vuln_findings = run_scan(VULN_DIR, export_prefix="vulnerable_app")

    _print("[bold]Step 2/3: Scanning Remediated Application (remediated_app)...[/bold]" if HAS_RICH else "Step 2/3: Scanning remediated_app...")
    rem_findings = run_scan(REM_DIR, export_prefix="remediated_app")

    _print("[bold]Step 3/3: Running Live Exploit Comparison & Unit Tests...[/bold]" if HAS_RICH else "Step 3/3: Running Live Exploit Comparison & Unit Tests...")
    run_live_exploit_demo()
    tests_ok = run_unittest_suite(verbosity=1)

    _print(
        f"\n[bold]Audit Complete:[/bold] vulnerable_app={len(vuln_findings)} SAST findings | "
        f"remediated_app={len(rem_findings)} SAST findings | "
        f"tests={'PASS' if tests_ok else 'FAIL'}"
        if HAS_RICH
        else f"\nAudit Complete: vulnerable_app={len(vuln_findings)} | remediated_app={len(rem_findings)} | tests={'PASS' if tests_ok else 'FAIL'}"
    )
    return 0 if (len(rem_findings) == 0 and tests_ok) else 1


def interactive_menu() -> int:
    """Launch the single-app interactive CodeSentinel console."""
    while True:
        if HAS_RICH:
            CONSOLE.print(
                Panel.fit(
                    "[bold cyan]CodeAlpha_CodeSentinel[/bold cyan] — Unified Secure Coding Review Suite\n"
                    "[1] Run Full Security Audit (SAST + Reports + Live Demo + Tests)\n"
                    "[2] Scan a Custom Python File or Directory\n"
                    "[3] Run Live Exploit vs. Remediation Comparison Demo\n"
                    "[4] Run Automated Test Suite (unittest)\n"
                    "[5] Start TaskVault Web Servers (:8080 & :8443)\n"
                    "[6] View Audit Report Summary (docs/AUDIT_REPORT.md)\n"
                    "[0] Exit",
                    border_style="cyan",
                )
            )
        else:
            print(
                "\n=== CodeAlpha_CodeSentinel ===\n"
                "[1] Run Full Security Audit\n"
                "[2] Scan Custom Path\n"
                "[3] Run Live Exploit Demo\n"
                "[4] Run Automated Tests\n"
                "[5] Start Web Servers (:8080 & :8443)\n"
                "[6] View Audit Report\n"
                "[0] Exit"
            )

        try:
            choice = input("Select an option [0-6]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if choice == "1":
            run_full_audit_pipeline()
        elif choice == "2":
            raw_path = input("Enter Python file or directory path: ").strip()
            if raw_path:
                run_scan(Path(raw_path))
        elif choice == "3":
            run_live_exploit_demo()
        elif choice == "4":
            run_unittest_suite(verbosity=2)
        elif choice == "5":
            run_servers("both")
        elif choice == "6":
            report_path = DOCS_DIR / "AUDIT_REPORT.md"
            if report_path.exists():
                _print(report_path.read_text(encoding="utf-8"))
        elif choice == "0":
            return 0
        else:
            _print("Invalid selection. Choose 0-6.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codesentinel.py",
        description="CodeSentinel — Unified Secure Coding Review Application",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("audit", help="Run full SAST scan, live exploit comparison, and test suite")
    scan_p = sub.add_parser("scan", help="Scan a specific Python file or directory")
    scan_p.add_argument("target", type=Path, help="Path to scan")
    scan_p.add_argument("--fail-on-findings", action="store_true")

    sub.add_parser("demo", help="Run live HTTP exploit vs. remediation comparison")
    sub.add_parser("test", help="Run automated unittest suite")

    serve_p = sub.add_parser("serve", help="Run TaskVault web server(s)")
    serve_p.add_argument(
        "--mode",
        choices=("vulnerable", "remediated", "both"),
        default="both",
        help="Which server(s) to launch",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        return interactive_menu()
    if args.command == "audit":
        return run_full_audit_pipeline()
    if args.command == "scan":
        findings = run_scan(args.target)
        return 1 if (args.fail_on_findings and findings) else 0
    if args.command == "demo":
        run_live_exploit_demo()
        return 0
    if args.command == "test":
        return 0 if run_unittest_suite(verbosity=2) else 1
    if args.command == "serve":
        run_servers(args.mode)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
