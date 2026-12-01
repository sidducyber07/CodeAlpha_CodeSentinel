# CodeSentinel (`CodeAlpha_CodeSentinel`)

**CodeSentinel** is a **Secure Coding Review** project for **CodeAlpha Task 3**. It audits a realistic Python 3 web API (**TaskVault**) using both an AST-based Static Application Security Testing (SAST) analyzer and manual code inspection, documents all discovered vulnerabilities with CWE/OWASP Top 10 mappings, provides secure coding guidelines, and delivers a fully remediated application verified by automated exploit-regression tests.

---

## Project Architecture

```text
CodeAlpha_CodeSentinel/
├── vulnerable_app/              # TaskVault v1.0 (Pre-Audit target with 10 vulnerability classes)
│   ├── app.py                   # ThreadingHTTPServer entrypoint
│   ├── config.py                # Hardcoded secrets & DEBUG=True
│   ├── auth.py                  # Unsalted MD5 hashing & disabled JWT signature verification
│   ├── database.py              # SQL Injection via f-string query construction
│   └── routes.py                # Command Injection, Path Traversal, YAML RCE, XSS, IDOR, Headers
├── remediated_app/              # TaskVault v1.1 (Hardened & Remediated release)
│   ├── app.py                   # Hardened server entrypoint
│   ├── config.py                # Env-based secrets + CSPRNG fallbacks, DEBUG=False
│   ├── auth.py                  # bcrypt password hashing, constant-time compare, strict HS256 JWT
│   ├── database.py              # Parameterized SQL queries & ownership-scoped operations
│   └── routes.py                # Allowlisted inputs, shell=False, safe_load, autoescape, RBAC, headers
├── scanner/                     # CodeSentinel Python AST SAST Engine
│   ├── rules.py                 # Security rules mapped to CWE & OWASP Top 10 (2021)
│   ├── analyzer.py              # AST visitor with intra-function taint tracking
│   └── cli.py                   # CLI scanner exporting console tables, JSON, and Markdown reports
├── docs/
│   ├── AUDIT_REPORT.md          # Complete vulnerability findings, PoCs, and remediation steps
│   └── SECURE_CODING_GUIDE.md   # Actionable Python secure coding best practices & checklist
├── reports/
│   ├── vulnerable_app_scan.md   # SAST report (15 findings)
│   ├── vulnerable_app_scan.json # Structured JSON SAST output
│   ├── remediated_app_scan.md   # Post-remediation SAST report (0 findings)
│   └── remediated_app_scan.json # Post-remediation JSON SAST output
└── tests/
    ├── test_scanner.py          # Unit tests for CodeSentinel SAST rules
    └── test_security_audit.py   # End-to-end exploit vs remediation verification tests
```

---

## Audited Vulnerabilities Overview

| ID | Vulnerability | Severity | CWE | OWASP 2021 | Detection |
|---|---|---|---|---|---|
| `VULN-01` | SQL Injection (Login & Search) | Critical | CWE-89 | A03 Injection | SAST (`CS-SQLI`) + Manual |
| `VULN-02` | OS Command Injection (`shell=True`) | Critical | CWE-78 | A03 Injection | SAST (`CS-CMDI`) + Manual |
| `VULN-03` | Insecure YAML Deserialization (`yaml.Loader`) | Critical | CWE-502 | A08 Software & Data Integrity | SAST (`CS-DESER`) + Manual |
| `VULN-04` | Disabled JWT Signature Verification | Critical | CWE-347 | A07 Identification & Auth | SAST (`CS-JWT`) + Manual |
| `VULN-05` | Hardcoded Secrets & Default Password | High | CWE-798 | A07 Identification & Auth | SAST (`CS-SECRET`) + Manual |
| `VULN-06` | Unsalted MD5 Hashing & Timing Comparison | High | CWE-328 | A02 Cryptographic Failures | SAST (`CS-HASH`) + Manual |
| `VULN-07` | Path Traversal in File Download | High | CWE-22 | A01 Broken Access Control | SAST (`CS-PATH`) + Manual |
| `VULN-08` | Stored XSS (`jinja2.Template` unescaped) | High | CWE-79 | A03 Injection | SAST (`CS-XSS`) + Manual |
| `VULN-09` | Broken Access Control (IDOR & Missing RBAC) | High | CWE-639 / CWE-862 | A01 Broken Access Control | Manual Code Review |
| `VULN-10` | Debug Stack Trace Leak & Missing Headers | Medium | CWE-209 / CWE-693 | A05 Security Misconfiguration | SAST (`CS-DEBUG`) + Manual |

---

## Quick Start (Single Application)

Run everything from one unified entrypoint — [`codesentinel.py`](codesentinel.py):

### Interactive Control Center (Recommended)
```bash
python3 codesentinel.py
```
This opens a single interactive menu where you can run the full audit pipeline, scan custom Python files/directories, run the live exploit vs. remediation comparison, execute tests, launch both servers, or view the audit report.

### One-Command Full Audit Pipeline
```bash
python3 codesentinel.py audit
```
Runs SAST scans on `vulnerable_app` and `remediated_app`, exports JSON & Markdown reports to [`reports/`](reports/), runs the live HTTP exploit comparison table, and executes all 19 verification tests.

### Direct Subcommands
```bash
python3 codesentinel.py scan vulnerable_app            # Run SAST scan on any file/folder
python3 codesentinel.py demo                           # Live Exploit vs. Remediation comparison
python3 codesentinel.py test                           # Run all 19 automated tests
python3 codesentinel.py serve --mode both              # Launch :8080 (v1.0) & :8443 (v1.1)
```

**Zero-Setup Dependency Resolution:** On startup, [`codesentinel.py`](codesentinel.py) runs [`env_bootstrap.py`](env_bootstrap.py) to verify all packages in [`requirements.txt`](requirements.txt). If any package is missing, it automatically creates `.venv/`, installs dependencies, and relaunches itself inside `.venv/` with no extra commands required *(set `CODESENTINEL_NO_AUTO_VENV=1` to skip)*.

### Audit Documentation
- [Audit Report (`docs/AUDIT_REPORT.md`)](docs/AUDIT_REPORT.md)
- [Secure Coding Guide (`docs/SECURE_CODING_GUIDE.md`)](docs/SECURE_CODING_GUIDE.md)
- [Pre-Audit Scan Report (`reports/vulnerable_app_scan.md`)](reports/vulnerable_app_scan.md)
- [Post-Audit Scan Report (`reports/remediated_app_scan.md`)](reports/remediated_app_scan.md)