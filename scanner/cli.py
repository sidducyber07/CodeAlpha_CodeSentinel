"""Command-line interface for CodeSentinel SAST scanner."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from scanner.analyzer import Finding, scan_target

try:
    from rich.console import Console
    from rich.table import Table

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


def render_markdown_report(target: Path, findings: list[Finding]) -> str:
    """Format scan findings as a Markdown security audit report."""
    counts = Counter(f.severity for f in findings)
    lines = [
        f"# CodeSentinel SAST Scan Report — `{target.name}`",
        "",
        f"- **Target**: `{target}`",
        f"- **Total Findings**: **{len(findings)}**",
        f"- **Severity Breakdown**: "
        f"Critical={counts.get('CRITICAL', 0)}, "
        f"High={counts.get('HIGH', 0)}, "
        f"Medium={counts.get('MEDIUM', 0)}, "
        f"Low={counts.get('LOW', 0)}",
        "",
    ]
    if not findings:
        lines.append("No static security vulnerabilities detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Rule | CWE | OWASP 2021 | Location | Description |",
            "|---|---|---|---|---|---|",
        ]
    )
    for f in findings:
        lines.append(
            f"| {f.severity} | `{f.rule_id}` | {f.cwe} | {f.owasp} | "
            f"`{f.file}:{f.line}` | {f.title} |"
        )

    lines.append("")
    lines.append("## Detailed Findings & Remediation")
    lines.append("")
    for idx, f in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {idx}. [{f.severity}] {f.title} (`{f.rule_id}` / {f.cwe})",
                f"- **File**: `{f.file}:{f.line}`",
                f"- **OWASP Category**: {f.owasp}",
                f"- **Code Snippet**: `{f.snippet}`",
                f"- **Risk**: {f.description}",
                f"- **Remediation**: {f.remediation}",
                "",
            ]
        )
    return "\n".join(lines)


def _print_console_summary(target: Path, findings: list[Finding]) -> None:
    if HAS_RICH:
        console = Console()
        table = Table(title=f"CodeSentinel SAST Results: {target}")
        table.add_column("Severity", style="bold")
        table.add_column("Rule")
        table.add_column("CWE")
        table.add_column("Location")
        table.add_column("Finding")
        for f in findings:
            style = {
                "CRITICAL": "red",
                "HIGH": "yellow",
                "MEDIUM": "cyan",
            }.get(f.severity, "white")
            table.add_row(
                f"[{style}]{f.severity}[/{style}]",
                f.rule_id,
                f.cwe,
                f"{f.file}:{f.line}",
                f.title,
            )
        console.print(table)
        console.print(f"Total findings: {len(findings)}")
        return

    print(f"=== CodeSentinel SAST Results: {target} ===")
    for f in findings:
        print(f"[{f.severity}] {f.rule_id} ({f.cwe}) {f.file}:{f.line} - {f.title}")
    print(f"Total findings: {len(findings)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel_audit",
        description="CodeSentinel Python Static Security Analyzer",
    )
    parser.add_argument("target", type=Path, help="Python file or directory to scan")
    parser.add_argument("--json-out", type=Path, help="Write JSON report to path")
    parser.add_argument("--md-out", type=Path, help="Write Markdown report to path")
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any findings are discovered",
    )
    args = parser.parse_args(argv)

    if not args.target.exists():
        print(f"Error: target not found: {args.target}", file=sys.stderr)
        return 2

    findings = scan_target(args.target)
    _print_console_summary(args.target, findings)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "target": str(args.target),
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(
            render_markdown_report(args.target, findings), encoding="utf-8"
        )

    if args.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
