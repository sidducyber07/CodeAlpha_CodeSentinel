# Secure Coding Best Practices & Developer Checklist (Python)

This guide summarizes the secure coding standards applied during the **CodeAlpha_CodeSentinel** remediation phase and serves as a practical checklist for Python web services.

---

## 1. Injection Prevention (SQL, OS Commands, Templates)
- **SQL Queries (CWE-89):** Always use parameterized queries (`cursor.execute("... WHERE id = ?", (item_id,))`). Never construct SQL with f-strings, `%`, `+`, or `.format()`. Escape `LIKE` wildcards (`%`, `_`, `\`) when filtering user search terms.
- **OS Commands (CWE-78):** Avoid spawning shells altogether where native Python libraries exist. When external binaries are unavoidable, use `subprocess.run([...], shell=False, timeout=...)` with an argument list and validate inputs against a strict allowlist (e.g., `ipaddress.ip_address` or RFC-1123 hostname regex).
- **Template Rendering / XSS (CWE-79):** Never use `jinja2.Template(...)` directly for HTML output because `autoescape` defaults to `False`. Use `jinja2.Environment(autoescape=select_autoescape(["html", "xml"], default=True))`.

## 2. Authentication, Cryptography & Secrets Management
- **Password Storage (CWE-328 / CWE-916):** Never use MD5, SHA-1, or unsalted SHA-256 for passwords. Use adaptive, salted password hashing (`bcrypt`, `argon2-cffi`, or `scrypt`).
- **JWT Validation (CWE-347):** Always verify signatures (`verify_signature: True`), pin an explicit `algorithms` allowlist (never `"none"`), and require claims such as `exp` and `sub`.
- **Constant-Time Comparisons (CWE-208):** Use `hmac.compare_digest()` when comparing API keys, HMACs, or reset tokens.
- **Secrets Management (CWE-798):** Never commit API keys, signing secrets, or default admin passwords to source control. Load secrets from environment variables or a secret manager (`os.environ.get(...)`) with CSPRNG (`secrets.token_urlsafe`) fallbacks in local development.

## 3. Access Control & File Handling
- **Authorization & IDOR Prevention (CWE-639 / CWE-862):** Every endpoint accepting a resource identifier must verify ownership (`resource.owner_id == current_user.id`) or role authorization (`role == "admin"`), enforced both in route handlers and in database `WHERE` clauses.
- **Path Traversal Prevention (CWE-22):** Validate user-supplied filenames against a strict allowlist regex, resolve canonical paths (`Path.resolve()`), and verify `candidate.is_relative_to(base_dir.resolve())` before opening files.

## 4. Safe Deserialization & Input Validation
- **YAML / Pickle (CWE-502):** Never pass untrusted data to `pickle.loads()`, `marshal.loads()`, or `yaml.load(..., Loader=yaml.Loader)`. Always use `yaml.safe_load()` or JSON, enforce payload size limits, and validate expected types and field lengths.

## 5. Error Handling & Security Configuration
- **Fail Closed & Hide Internals (CWE-209):** Keep `DEBUG = False` in production. Log full stack traces to secure server-side logs while returning generic error messages to clients.
- **HTTP Security Headers (CWE-693):** Set defensive headers uniformly on responses:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Content-Security-Policy: default-src 'self'; script-src 'none'; object-src 'none'`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store`

## 6. Continuous Verification
- Run automated static analysis (`python3 -m scanner.cli <target> --fail-on-findings` and `bandit -r <target>`) in CI/CD before merging.
- Maintain regression unit tests for every security fix so vulnerabilities cannot be silently reintroduced.
