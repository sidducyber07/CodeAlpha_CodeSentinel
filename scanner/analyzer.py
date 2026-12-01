"""Python AST-based Static Application Security Testing (SAST) analyzer."""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from scanner.rules import RULES

SENSITIVE_VAR_RE = re.compile(
    r"(SECRET|PASSWORD|PASSWD|API_KEY|JWT_SECRET|PRIVATE_KEY|ACCESS_TOKEN)",
    re.IGNORECASE,
)
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    snippet: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _attr_chain(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_dynamic_sql_expr(node: ast.AST, tainted_vars: set[str]) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return True
    return False


def _const_bool(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dict_has_false_verify(node: ast.AST) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    for k, v in zip(node.keys, node.values):
        key_str = _const_str(k)
        if key_str in {"verify_signature", "verify_sig"} and _const_bool(v) is False:
            return True
    return False


class _FileSecurityVisitor(ast.NodeVisitor):
    """Per-file AST security inspector with lightweight intra-function taint tracking."""

    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[Finding] = []
        self._seen: set[tuple[str, int]] = set()
        self._tainted_sql_vars: set[str] = set()
        self._join_lines: list[int] = []
        self._has_open_in_fn = False
        self._has_path_containment = False

    def _add(self, rule_id: str, line: int) -> None:
        key = (rule_id, line)
        if key in self._seen:
            return
        self._seen.add(key)
        rule = RULES[rule_id]
        snippet = self.lines[line - 1].strip() if 1 <= line <= len(self.lines) else ""
        self.findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                owasp=rule.owasp,
                file=self.rel_path,
                line=line,
                snippet=snippet,
                description=rule.description,
                remediation=rule.remediation,
            )
        )

    def _visit_function_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_tainted = self._tainted_sql_vars
        prev_joins = self._join_lines
        prev_open = self._has_open_in_fn
        prev_contain = self._has_path_containment

        self._tainted_sql_vars = set()
        self._join_lines = []
        self._has_open_in_fn = False
        self._has_path_containment = False

        self.generic_visit(node)

        if self._join_lines and self._has_open_in_fn and not self._has_path_containment:
            for join_line in self._join_lines:
                self._add("CS-PATH", join_line)

        self._tainted_sql_vars = prev_tainted
        self._join_lines = prev_joins
        self._has_open_in_fn = prev_open
        self._has_path_containment = prev_contain

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_body(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_body(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id
                if _is_dynamic_sql_expr(node.value, self._tainted_sql_vars):
                    self._tainted_sql_vars.add(name)

                if SENSITIVE_VAR_RE.search(name):
                    val = _const_str(node.value)
                    if val is not None and len(val) >= 4:
                        self._add("CS-SECRET", node.lineno)

                if name == "DEBUG" and _const_bool(node.value) is True:
                    self._add("CS-DEBUG", node.lineno)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        chain = _attr_chain(node.func)

        # CS-SQLI: Dynamic SQL passed to execute/executemany/executescript
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "execute",
            "executemany",
            "executescript",
        }:
            if node.args and _is_dynamic_sql_expr(node.args[0], self._tainted_sql_vars):
                self._add("CS-SQLI", node.lineno)

        # CS-CMDI: os.system / os.popen / subprocess(..., shell=True)
        if chain in {"os.system", "os.popen"}:
            self._add("CS-CMDI", node.lineno)
        elif chain.startswith("subprocess.") and chain.split(".", 1)[1] in {
            "run",
            "Popen",
            "call",
            "check_call",
            "check_output",
        }:
            for kw in node.keywords:
                if kw.arg == "shell" and _const_bool(kw.value) is True:
                    self._add("CS-CMDI", node.lineno)

        # CS-DESER: unsafe yaml.load / pickle / marshal
        if chain in {"pickle.load", "pickle.loads", "marshal.loads", "yaml.unsafe_load"}:
            self._add("CS-DESER", node.lineno)
        elif chain == "yaml.load":
            safe = False
            for kw in node.keywords:
                if kw.arg == "Loader" and _attr_chain(kw.value) in {
                    "yaml.SafeLoader",
                    "yaml.CSafeLoader",
                    "SafeLoader",
                    "CSafeLoader",
                }:
                    safe = True
            if not safe:
                self._add("CS-DESER", node.lineno)

        # CS-JWT: jwt.decode with verify_signature=False or missing/none algorithms
        if chain == "jwt.decode":
            unsafe_jwt = False
            has_algorithms = False
            for kw in node.keywords:
                if kw.arg == "options" and _dict_has_false_verify(kw.value):
                    unsafe_jwt = True
                if kw.arg == "algorithms":
                    has_algorithms = True
                    if isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if (_const_str(elt) or "").lower() == "none":
                                unsafe_jwt = True
            if unsafe_jwt or not has_algorithms:
                self._add("CS-JWT", node.lineno)

        # CS-EVAL: eval / exec
        if chain in {"eval", "exec"}:
            self._add("CS-EVAL", node.lineno)

        # CS-HASH: MD5 / SHA-1
        if chain in {"hashlib.md5", "hashlib.sha1"}:
            used_for_sec = True
            for kw in node.keywords:
                if kw.arg == "usedforsecurity" and _const_bool(kw.value) is False:
                    used_for_sec = False
            if used_for_sec:
                self._add("CS-HASH", node.lineno)
        elif chain == "hashlib.new" and node.args:
            algo = (_const_str(node.args[0]) or "").lower()
            if algo in {"md5", "sha1"}:
                self._add("CS-HASH", node.lineno)

        # CS-XSS: jinja2.Template(...) or Environment(autoescape=False)
        if chain in {"jinja2.Template", "Template"}:
            has_autoescape_true = any(
                kw.arg == "autoescape" and _const_bool(kw.value) is True
                for kw in node.keywords
            )
            if not has_autoescape_true:
                self._add("CS-XSS", node.lineno)
        elif chain in {"jinja2.Environment", "Environment"}:
            for kw in node.keywords:
                if kw.arg == "autoescape" and _const_bool(kw.value) is False:
                    self._add("CS-XSS", node.lineno)

        # CS-PATH tracking inside functions
        if chain == "os.path.join":
            self._join_lines.append(node.lineno)
        if chain == "open":
            self._has_open_in_fn = True
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "is_relative_to",
            "resolve",
        }:
            self._has_path_containment = True
        if chain in {"os.path.commonpath", "os.path.basename"}:
            self._has_path_containment = True

        # CS-DEBUG: traceback returned to client
        if chain == "traceback.format_exc":
            self._add("CS-DEBUG", node.lineno)

        self.generic_visit(node)


def scan_file(file_path: Path, root_dir: Path | None = None) -> list[Finding]:
    """Run static security analysis on a single Python file."""
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))
    rel = str(file_path.relative_to(root_dir)) if root_dir else str(file_path)
    visitor = _FileSecurityVisitor(rel, source.splitlines())
    visitor.visit(tree)
    return visitor.findings


def iter_python_files(target: Path) -> Iterable[Path]:
    """Yield Python files under target, skipping virtualenvs and caches."""
    if target.is_file():
        if target.suffix == ".py":
            yield target
        return

    skip_dirs = {".git", "__pycache__", "venv", ".venv", ".pytest_cache"}
    for path in sorted(target.rglob("*.py")):
        if any(part in skip_dirs for part in path.parts):
            continue
        yield path


def scan_target(target: Path) -> list[Finding]:
    """Scan a Python file or directory and return findings sorted by severity and location."""
    resolved = target.resolve()
    root = resolved if resolved.is_dir() else resolved.parent
    findings: list[Finding] = []
    for py_file in iter_python_files(resolved):
        findings.extend(scan_file(py_file, root_dir=root))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file, f.line))
    return findings
