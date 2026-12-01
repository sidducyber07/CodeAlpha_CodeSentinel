# CodeSentinel SAST Scan Report — `vulnerable_app`

- **Target**: `/home/siddu/project/github/code alpha/CodeAlpha_CodeSentinel/vulnerable_app`
- **Total Findings**: **15**
- **Severity Breakdown**: Critical=5, High=6, Medium=4, Low=0

| Severity | Rule | CWE | OWASP 2021 | Location | Description |
|---|---|---|---|---|---|
| CRITICAL | `CS-JWT` | CWE-347 | A07:2021 Identification and Authentication Failures | `auth.py:47` | Improper JWT Signature Verification |
| CRITICAL | `CS-SQLI` | CWE-89 | A03:2021 Injection | `database.py:71` | SQL Injection via Dynamic Query Construction |
| CRITICAL | `CS-SQLI` | CWE-89 | A03:2021 Injection | `database.py:95` | SQL Injection via Dynamic Query Construction |
| CRITICAL | `CS-CMDI` | CWE-78 | A03:2021 Injection | `routes.py:171` | OS Command Injection |
| CRITICAL | `CS-DESER` | CWE-502 | A08:2021 Software and Data Integrity Failures | `routes.py:222` | Insecure Deserialization |
| HIGH | `CS-HASH` | CWE-328 | A02:2021 Cryptographic Failures | `auth.py:19` | Weak Cryptographic Hash Function (MD5/SHA-1) |
| HIGH | `CS-SECRET` | CWE-798 | A07:2021 Identification and Authentication Failures | `config.py:10` | Hardcoded Secret or Credential |
| HIGH | `CS-SECRET` | CWE-798 | A07:2021 Identification and Authentication Failures | `config.py:11` | Hardcoded Secret or Credential |
| HIGH | `CS-SECRET` | CWE-798 | A07:2021 Identification and Authentication Failures | `config.py:12` | Hardcoded Secret or Credential |
| HIGH | `CS-PATH` | CWE-22 | A01:2021 Broken Access Control | `routes.py:125` | Potential Path Traversal in File Access |
| HIGH | `CS-XSS` | CWE-79 | A03:2021 Injection | `routes.py:159` | Cross-Site Scripting (XSS) via Unescaped Template |
| MEDIUM | `CS-DEBUG` | CWE-209 | A05:2021 Security Misconfiguration | `config.py:15` | Debug Mode or Stack Trace Disclosure |
| MEDIUM | `CS-DEBUG` | CWE-209 | A05:2021 Security Misconfiguration | `routes.py:84` | Debug Mode or Stack Trace Disclosure |
| MEDIUM | `CS-DEBUG` | CWE-209 | A05:2021 Security Misconfiguration | `routes.py:96` | Debug Mode or Stack Trace Disclosure |
| MEDIUM | `CS-DEBUG` | CWE-209 | A05:2021 Security Misconfiguration | `routes.py:108` | Debug Mode or Stack Trace Disclosure |

## Detailed Findings & Remediation

### 1. [CRITICAL] Improper JWT Signature Verification (`CS-JWT` / CWE-347)
- **File**: `auth.py:47`
- **OWASP Category**: A07:2021 Identification and Authentication Failures
- **Code Snippet**: `return jwt.decode(`
- **Risk**: JWT verification disables signature checking or permits insecure algorithms.
- **Remediation**: Enforce verify_signature=True, specify an explicit algorithms allowlist (e.g. ['HS256']), and require 'exp'/'sub'.

### 2. [CRITICAL] SQL Injection via Dynamic Query Construction (`CS-SQLI` / CWE-89)
- **File**: `database.py:71`
- **OWASP Category**: A03:2021 Injection
- **Code Snippet**: `row = conn.execute(query).fetchone()`
- **Risk**: Dynamic string formatting or concatenation is passed to SQL execution.
- **Remediation**: Use parameterized queries with placeholders (?, %s) and bind parameters separately.

### 3. [CRITICAL] SQL Injection via Dynamic Query Construction (`CS-SQLI` / CWE-89)
- **File**: `database.py:95`
- **OWASP Category**: A03:2021 Injection
- **Code Snippet**: `rows = conn.execute(sql).fetchall()`
- **Risk**: Dynamic string formatting or concatenation is passed to SQL execution.
- **Remediation**: Use parameterized queries with placeholders (?, %s) and bind parameters separately.

### 4. [CRITICAL] OS Command Injection (`CS-CMDI` / CWE-78)
- **File**: `routes.py:171`
- **OWASP Category**: A03:2021 Injection
- **Code Snippet**: `output = subprocess.check_output(`
- **Risk**: Command execution uses shell=True or os.system/os.popen, enabling shell metacharacter injection.
- **Remediation**: Use subprocess.run([...], shell=False) with an argument list and strict input allowlisting.

### 5. [CRITICAL] Insecure Deserialization (`CS-DESER` / CWE-502)
- **File**: `routes.py:222`
- **OWASP Category**: A08:2021 Software and Data Integrity Failures
- **Code Snippet**: `imported = yaml.load(raw_yaml, Loader=yaml.Loader)`
- **Risk**: Unsafe deserialization (yaml.load with unsafe Loader, pickle, marshal) can execute arbitrary code.
- **Remediation**: Use yaml.safe_load() or JSON, and validate parsed types and schemas.

### 6. [HIGH] Weak Cryptographic Hash Function (MD5/SHA-1) (`CS-HASH` / CWE-328)
- **File**: `auth.py:19`
- **OWASP Category**: A02:2021 Cryptographic Failures
- **Code Snippet**: `return hashlib.md5(password.encode("utf-8")).hexdigest()`
- **Risk**: Unsalted MD5/SHA-1 is cryptographically broken and unsuitable for passwords or integrity tokens.
- **Remediation**: Use bcrypt/Argon2id for passwords and SHA-256/SHA-512 with HMAC for message integrity.

### 7. [HIGH] Hardcoded Secret or Credential (`CS-SECRET` / CWE-798)
- **File**: `config.py:10`
- **OWASP Category**: A07:2021 Identification and Authentication Failures
- **Code Snippet**: `SECRET_KEY = "taskvault-super-secret-dev-key-12345"`
- **Risk**: A cryptographic key, token, or password literal is hardcoded in source code.
- **Remediation**: Load secrets from environment variables or a dedicated secrets manager with secure runtime generation.

### 8. [HIGH] Hardcoded Secret or Credential (`CS-SECRET` / CWE-798)
- **File**: `config.py:11`
- **OWASP Category**: A07:2021 Identification and Authentication Failures
- **Code Snippet**: `JWT_SECRET = "hardcoded-jwt-signing-secret-2026"`
- **Risk**: A cryptographic key, token, or password literal is hardcoded in source code.
- **Remediation**: Load secrets from environment variables or a dedicated secrets manager with secure runtime generation.

### 9. [HIGH] Hardcoded Secret or Credential (`CS-SECRET` / CWE-798)
- **File**: `config.py:12`
- **OWASP Category**: A07:2021 Identification and Authentication Failures
- **Code Snippet**: `DEFAULT_ADMIN_PASSWORD = "Admin@123!"`
- **Risk**: A cryptographic key, token, or password literal is hardcoded in source code.
- **Remediation**: Load secrets from environment variables or a dedicated secrets manager with secure runtime generation.

### 10. [HIGH] Potential Path Traversal in File Access (`CS-PATH` / CWE-22)
- **File**: `routes.py:125`
- **OWASP Category**: A01:2021 Broken Access Control
- **Code Snippet**: `target_path = os.path.join(str(upload_dir), filename)`
- **Risk**: os.path.join() output is opened without canonical path containment verification.
- **Remediation**: Validate filenames against an allowlist regex and verify resolved_path.is_relative_to(base_dir.resolve()).

### 11. [HIGH] Cross-Site Scripting (XSS) via Unescaped Template (`CS-XSS` / CWE-79)
- **File**: `routes.py:159`
- **OWASP Category**: A03:2021 Injection
- **Code Snippet**: `template = jinja2.Template(DASHBOARD_HTML)`
- **Risk**: jinja2.Template() disables autoescaping by default, allowing unescaped HTML/script rendering.
- **Remediation**: Use jinja2.Environment(autoescape=select_autoescape(['html', 'xml'])) for HTML rendering.

### 12. [MEDIUM] Debug Mode or Stack Trace Disclosure (`CS-DEBUG` / CWE-209)
- **File**: `config.py:15`
- **OWASP Category**: A05:2021 Security Misconfiguration
- **Code Snippet**: `DEBUG = True`
- **Risk**: Debug mode is enabled statically or traceback.format_exc() may expose stack traces to clients.
- **Remediation**: Disable DEBUG by default, log exceptions server-side, and return generic error responses.

### 13. [MEDIUM] Debug Mode or Stack Trace Disclosure (`CS-DEBUG` / CWE-209)
- **File**: `routes.py:84`
- **OWASP Category**: A05:2021 Security Misconfiguration
- **Code Snippet**: `{"error": str(exc), "traceback": traceback.format_exc()},`
- **Risk**: Debug mode is enabled statically or traceback.format_exc() may expose stack traces to clients.
- **Remediation**: Disable DEBUG by default, log exceptions server-side, and return generic error responses.

### 14. [MEDIUM] Debug Mode or Stack Trace Disclosure (`CS-DEBUG` / CWE-209)
- **File**: `routes.py:96`
- **OWASP Category**: A05:2021 Security Misconfiguration
- **Code Snippet**: `{"error": str(exc), "traceback": traceback.format_exc()},`
- **Risk**: Debug mode is enabled statically or traceback.format_exc() may expose stack traces to clients.
- **Remediation**: Disable DEBUG by default, log exceptions server-side, and return generic error responses.

### 15. [MEDIUM] Debug Mode or Stack Trace Disclosure (`CS-DEBUG` / CWE-209)
- **File**: `routes.py:108`
- **OWASP Category**: A05:2021 Security Misconfiguration
- **Code Snippet**: `{"error": str(exc), "traceback": traceback.format_exc()},`
- **Risk**: Debug mode is enabled statically or traceback.format_exc() may expose stack traces to clients.
- **Remediation**: Disable DEBUG by default, log exceptions server-side, and return generic error responses.
