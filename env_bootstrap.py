"""Automatic virtual environment and dependency bootstrapper for CodeSentinel.

Runs before third-party imports in `codesentinel.py`:
  1. If all packages in `requirements.txt` are already importable in the active
     interpreter (or in `.venv`), continues immediately (or switches to `.venv`).
  2. Otherwise creates `.venv`, installs `requirements.txt` via pip, records a
     SHA-256 marker, and re-execs `codesentinel.py` inside `.venv`.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
VENV_DIR = ROOT_DIR / ".venv"
REQ_FILE = ROOT_DIR / "requirements.txt"
MARKER_FILE = VENV_DIR / ".requirements.sha256"

_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)")


def get_venv_python(venv_dir: Path = VENV_DIR) -> Path:
    """Return the Python executable path inside `venv_dir`."""
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def parse_requirement_names(req_file: Path) -> list[str]:
    """Extract top-level distribution names from requirements.txt."""
    if not req_file.is_file():
        return []
    names: list[str] = []
    for raw_line in req_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_NAME_RE.match(line)
        if match:
            names.append(match.group(1))
    return names


def packages_present_in_current_python(names: list[str]) -> bool:
    """Return True if all distributions in `names` are installed in the active Python."""
    for name in names:
        try:
            importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            return False
    return True


def _packages_present_in_venv(venv_python: Path, names: list[str]) -> bool:
    if not names:
        return True
    check_script = (
        "import importlib.metadata, sys; "
        "[importlib.metadata.distribution(n) for n in sys.argv[1:]]"
    )
    proc = subprocess.run(
        [str(venv_python), "-c", check_script, *names],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return proc.returncode == 0


def ensure_environment(script_path: Path | None = None) -> None:
    """Ensure all dependencies are available, creating `.venv` and installing if needed.

    Set `CODESENTINEL_NO_AUTO_VENV=1` to bypass automatic bootstrapping.
    """
    if os.environ.get("CODESENTINEL_NO_AUTO_VENV") == "1":
        return
    if os.environ.get("CODESENTINEL_BOOTSTRAPPED") == "1":
        return

    names = parse_requirement_names(REQ_FILE)
    if not names:
        return

    venv_python = get_venv_python(VENV_DIR)
    in_project_venv = Path(sys.prefix).resolve() == VENV_DIR.resolve()

    # Fast path: if the active interpreter already has all dependencies,
    # run immediately without creating extra environments or touching the network.
    if packages_present_in_current_python(names):
        return

    # If .venv already has everything installed, re-exec into it immediately.
    if venv_python.exists() and _packages_present_in_venv(venv_python, names):
        _reexec_in_venv(venv_python, script_path)
        return

    if not venv_python.exists():
        print(f"[CodeSentinel] Creating virtual environment at {VENV_DIR}...", file=sys.stderr)
        proc = subprocess.run([sys.executable, "-m", "venv", str(VENV_DIR)], check=False)
        if proc.returncode != 0 or not venv_python.exists():
            print(
                "[CodeSentinel] Unable to create .venv (missing python3-venv); "
                "attempting user-site pip install...",
                file=sys.stderr,
            )
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "--user", "-r", str(REQ_FILE)],
                check=False,
            )
            return

    req_hash = hashlib.sha256(REQ_FILE.read_bytes()).hexdigest()
    recorded_hash = (
        MARKER_FILE.read_text(encoding="utf-8").strip() if MARKER_FILE.is_file() else ""
    )
    if recorded_hash != req_hash or not _packages_present_in_venv(venv_python, names):
        print(f"[CodeSentinel] Installing dependencies from {REQ_FILE.name}...", file=sys.stderr)
        pip_proc = subprocess.run(
            [str(venv_python), "-m", "pip", "install", "-r", str(REQ_FILE)],
            check=False,
        )
        if pip_proc.returncode == 0:
            try:
                MARKER_FILE.write_text(req_hash + "\n", encoding="utf-8")
            except OSError:
                pass
        else:
            print(
                "[CodeSentinel] Warning: Dependency installation failed. "
                "Verify network access or install packages manually from requirements.txt.",
                file=sys.stderr,
            )
            return

    if not in_project_venv and venv_python.exists():
        _reexec_in_venv(venv_python, script_path)


def _reexec_in_venv(venv_python: Path, script_path: Path | None) -> None:
    target_script = str((script_path or (ROOT_DIR / "codesentinel.py")).resolve())
    os.environ["CODESENTINEL_BOOTSTRAPPED"] = "1"
    os.execv(str(venv_python), [str(venv_python), target_script, *sys.argv[1:]])
