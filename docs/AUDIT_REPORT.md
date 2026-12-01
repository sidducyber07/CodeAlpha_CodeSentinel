# Secure Coding Review & Vulnerability Audit Report

**Project:** `CodeAlpha_CodeSentinel` — TaskVault Web API Audit  
**Target Application:** TaskVault v1.0 (`vulnerable_app/`, Python 3)  
**Remediated Release:** TaskVault v1.1 (`remediated_app/`, Python 3)  
**Review Methods:** Automated Static Application Security Testing (`scanner/cli.py`) + Manual Source Code Inspection + Dynamic Exploit Verification (`tests/test_security_audit.py`)

---

## 1. Executive Summary

A comprehensive secure coding review was performed on **TaskVault v1.0** (`vulnerable_app/`), a Python HTTP/SQLite task and attachment management service. Using a combination of **CodeSentinel's AST-based static analyzer** and **manual line-by-line code review**, **10 distinct vulnerability classes** (15 automated SAST findings plus 2 manual business-logic/configuration findings) were identified across authentication, data access, file handling, command execution, deserialization, template rendering, and HTTP configuration.

All identified vulnerabilities were reproduced via automated security tests, remediated in **`remediated_app/` (TaskVault v1.1)**, and verified with **0 remaining SAST findings** and **100% passing exploit-mitigation tests**.

### Findings Summary Matrix

| ID | Vulnerability | Severity | CWE | OWASP Top 10 (2021) | Detection Method | Status |
|---|---|---|---|---|---|---|
| **VULN-01** | SQL Injection in login & task search | **Critical** | CWE-89 | A03:2021 Injection | SAST (`CS-SQLI`) + Manual | Remediated |
| **VULN-02** | OS Command Injection in admin diagnostics | **Critical** | CWE-78 | A03:2021 Injection | SAST (`CS-CMDI`) + Manual | Remediated |
| **VULN-03** | Insecure YAML Deserialization (`yaml.Loader`) | **Critical** | CWE-502 | A08:2021 Software & Data Integrity | SAST (`CS-DESER`) + Manual | Remediated |
| **VULN-04** | Disabled JWT Signature Verification | **Critical** | CWE-347 | A07:2021 Identification & Auth Failures | SAST (`CS-JWT`) + Manual | Remediated |
| **VULN-05** | Hardcoded Cryptographic Secrets & Default Password | **High** | CWE-798 | A07:2021 Identification & Auth Failures | SAST (`CS-SECRET`) + Manual | Remediated |
| **VULN-06** | Weak Unsalted MD5 Hashing & Timing-Unsafe Check | **High** | CWE-328 / CWE-208 | A02:2021 Cryptographic Failures | SAST (`CS-HASH`) + Manual | Remediated |
| **VULN-07** | Path Traversal in File Download Endpoint | **High** | CWE-22 | A01:2021 Broken Access Control | SAST (`CS-PATH`) + Manual | Remediated |
| **VULN-08** | Stored Cross-Site Scripting (XSS) in Dashboard | **High** | CWE-79 | A03:2021 Injection | SAST (`CS-XSS`) + Manual | Remediated |
| **VULN-09** | Broken Access Control (IDOR & Missing Admin RBAC) | **High** | CWE-639 / CWE-862 | A01:2021 Broken Access Control | **Manual Review** | Remediated |
| **VULN-10** | Debug Stack Trace Disclosure & Missing Security Headers | **Medium** | CWE-209 / CWE-693 | A05:2021 Security Misconfiguration | SAST (`CS-DEBUG`) + Manual | Remediated |

---

## 2. Scope & Methodology

1. **Automated Static Analysis (SAST):**
   - Executed `python3 -m scanner.cli vulnerable_app` using CodeSentinel's Python `ast` visitor with intra-procedural taint tracking (`scanner/analyzer.py`), producing `reports/vulnerable_app_scan.json` and `reports/vulnerable_app_scan.md`.
2. **Manual Code Inspection:**
   - Audited authentication flows, authorization checks on resource IDs and privileged endpoints, HTTP response headers, and error handling paths that static pattern scanners typically miss.
3. **Exploitability & Regression Verification:**
   - Verified every vulnerability with automated HTTP exploit tests in `tests/test_security_audit.py` against `vulnerable_app/`, then re-ran the same test vectors and SAST scan against `remediated_app/`.

---

## 3. Detailed Findings & Remediation

### VULN-01: SQL Injection (`CS-SQLI` | CWE-89 | Critical)
- **Location:** `vulnerable_app/database.py` (lines 71 and 95)
- **Vulnerable Code:**
  ```python
  query = f"SELECT id, username, password_hash, role FROM users WHERE username = '{username}'"
  row = conn.execute(query).fetchone()
  ```
  ```python
  sql = (
      "SELECT id, owner_id, title, notes, is_private FROM tasks "
      f"WHERE owner_id = {owner_id} AND title LIKE '%{keyword}%'"
  )
  rows = conn.execute(sql).fetchall()
  ```
- **Risk & Impact:** Searching with `keyword = "%' OR 1=1 -- "` bypasses `owner_id` filtering and dumps all users' private tasks. Login queries can also be manipulated to authenticate as arbitrary users.
- **Remediation (`remediated_app/database.py`):** Replaced f-strings with parameterized `?` placeholders and escaped SQL `LIKE` wildcards (`%`, `_`, `\`).

### VULN-02: OS Command Injection (`CS-CMDI` | CWE-78 | Critical)
- **Location:** `vulnerable_app/routes.py` (line 171)
- **Vulnerable Code:**
  ```python
  output = subprocess.check_output(
      f"getent hosts {host}",
      shell=True,
      stderr=subprocess.STDOUT,
      text=True,
  )
  ```
- **Risk & Impact:** Passing `host=localhost; <command>` executes arbitrary shell commands on the server.
- **Remediation (`remediated_app/routes.py`):** Validated `host` via `is_valid_host()` (`ipaddress.ip_address` or strict RFC-1123 regex) and invoked `subprocess.run(["getent", "hosts", host], shell=False, capture_output=True, text=True, timeout=5)`.

### VULN-03: Insecure YAML Deserialization (`CS-DESER` | CWE-502 | Critical)
- **Location:** `vulnerable_app/routes.py` (line 222)
- **Vulnerable Code:**
  ```python
  imported = yaml.load(raw_yaml, Loader=yaml.Loader)
  ```
- **Risk & Impact:** `yaml.Loader` supports Python object tags such as `!!python/object/apply:builtins.eval`, enabling Remote Code Execution (RCE) on untrusted YAML uploads.
- **Remediation (`remediated_app/routes.py`):** Switched to `yaml.safe_load(raw_yaml)` and enforced strict dictionary/string schema validation with length bounds.

### VULN-04: Improper JWT Signature Verification (`CS-JWT` | CWE-347 | Critical)
- **Location:** `vulnerable_app/auth.py` (line 47)
- **Vulnerable Code:**
  ```python
  return jwt.decode(
      token,
      JWT_SECRET,
      algorithms=["HS256"],
      options={"verify_signature": False},
  )
  ```
- **Risk & Impact:** Any client can forge an arbitrary JWT payload claiming `role: "admin"` and `sub: "1"` without knowing `JWT_SECRET`.
- **Remediation (`remediated_app/auth.py`):** Enabled signature verification (`verify_signature: True`), restricted `algorithms=["HS256"]`, and required `exp` and `sub` claims.

### VULN-05: Hardcoded Secrets & Default Credentials (`CS-SECRET` | CWE-798 | High)
- **Location:** `vulnerable_app/config.py` (lines 10–12)
- **Vulnerable Code:**
  ```python
  SECRET_KEY = "taskvault-super-secret-dev-key-12345"
  JWT_SECRET = "hardcoded-jwt-signing-secret-2026"
  DEFAULT_ADMIN_PASSWORD = "Admin@123!"
  ```
- **Risk & Impact:** Anyone with read access to the source repository (or via VULN-07 Path Traversal) obtains signing keys and admin credentials.
- **Remediation (`remediated_app/config.py`):** Secrets are loaded from `os.environ` (`TASKVAULT_SECRET_KEY`, `TASKVAULT_JWT_SECRET`, `TASKVAULT_ADMIN_PASSWORD`) with CSPRNG `secrets.token_urlsafe()` fallbacks.

### VULN-06: Weak Unsalted MD5 Password Hashing (`CS-HASH` | CWE-328 / CWE-208 | High)
- **Location:** `vulnerable_app/auth.py` (lines 19 and 27)
- **Vulnerable Code:**
  ```python
  return hashlib.md5(password.encode("utf-8")).hexdigest()
  ```
- **Risk & Impact:** Unsalted MD5 is trivially reversed via rainbow tables and modern GPU cracking, and `==` exposes non-constant-time comparison.
- **Remediation (`remediated_app/auth.py`):** Replaced MD5 with salted adaptive `bcrypt` (`rounds=12`) and provided `hmac.compare_digest` for constant-time string comparisons.

### VULN-07: Path Traversal in Attachment Download (`CS-PATH` | CWE-22 | High)
- **Location:** `vulnerable_app/routes.py` (line 125)
- **Vulnerable Code:**
  ```python
  target_path = os.path.join(str(upload_dir), filename)
  with open(target_path, "r", encoding="utf-8", errors="replace") as f:
  ```
- **Risk & Impact:** Requesting `/api/files?name=../config.py` reads arbitrary files outside `upload_dir`, exposing source code and secrets.
- **Remediation (`remediated_app/routes.py`):** Enforced `SAFE_FILENAME_RE` (`^[A-Za-z0-9._-]{1,128}$`) and canonical containment check via `candidate.resolve().is_relative_to(base_dir.resolve())`.

### VULN-08: Stored Cross-Site Scripting (XSS) (`CS-XSS` | CWE-79 | High)
- **Location:** `vulnerable_app/routes.py` (line 159)
- **Vulnerable Code:**
  ```python
  template = jinja2.Template(DASHBOARD_HTML)
  rendered = template.render(username=user.get("username", "user"), tasks=tasks)
  ```
- **Risk & Impact:** `jinja2.Template()` has `autoescape=False` by default, so `<script>alert('xss')</script>` in a task title executes in the victim's browser.
- **Remediation (`remediated_app/routes.py`):** Configured `jinja2.Environment(autoescape=jinja2.select_autoescape(enabled_extensions=("html", "xml"), default=True))` alongside a restrictive `Content-Security-Policy` header.

### VULN-09: Broken Access Control — IDOR & Missing Admin RBAC (CWE-639 / CWE-862 | High)
- **Location:** `vulnerable_app/routes.py` (lines 147–154, 165–177, 239–245) — *Identified via Manual Inspection*
- **Risk & Impact:** Any authenticated user can read (`GET /api/tasks/<id>`) or delete (`DELETE /api/tasks/<id>`) another user's private tasks, and non-admin users can invoke `/api/admin/diagnostics`.
- **Remediation (`remediated_app/routes.py` & `remediated_app/database.py`):** Enforced ownership checks (`task["owner_id"] == user_id` or `role == "admin"`), scoped `delete_task(task_id, owner_id)` in SQL, and required `user.get("role") == "admin"` on `/api/admin/diagnostics`.

### VULN-10: Debug Stack Trace Disclosure & Missing Security Headers (`CS-DEBUG` | CWE-209 / CWE-693 | Medium)
- **Location:** `vulnerable_app/config.py` (line 15) and `vulnerable_app/routes.py` (lines 45–59, 80–112)
- **Risk & Impact:** Returning `traceback.format_exc()` exposes internal file paths and stack internals; omitting defensive headers weakens clickjacking, MIME-sniffing, and script-injection protections.
- **Remediation (`remediated_app/config.py` & `remediated_app/routes.py`):** Set `DEBUG` to `False` by default, logged exceptions server-side while returning generic error messages, and added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `Referrer-Policy`, and `Cache-Control: no-store`.

---

## 4. Post-Remediation Verification Summary

| Check | Pre-Audit (`vulnerable_app/`) | Post-Audit (`remediated_app/`) |
|---|---|---|
| CodeSentinel SAST (`python3 -m scanner.cli`) | **15 findings** (5 Critical, 6 High, 4 Medium) | **0 findings** |
| Automated Exploit Suite (`tests/test_security_audit.py`) | **8/8 exploits succeed** | **8/8 exploits blocked** |
