"""Security rule definitions mapped to CWE and OWASP Top 10 (2021)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SecurityRule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    description: str
    remediation: str


RULES: dict[str, SecurityRule] = {
    "CS-SQLI": SecurityRule(
        rule_id="CS-SQLI",
        title="SQL Injection via Dynamic Query Construction",
        severity="CRITICAL",
        cwe="CWE-89",
        owasp="A03:2021 Injection",
        description="Dynamic string formatting or concatenation is passed to SQL execution.",
        remediation="Use parameterized queries with placeholders (?, %s) and bind parameters separately.",
    ),
    "CS-CMDI": SecurityRule(
        rule_id="CS-CMDI",
        title="OS Command Injection",
        severity="CRITICAL",
        cwe="CWE-78",
        owasp="A03:2021 Injection",
        description="Command execution uses shell=True or os.system/os.popen, enabling shell metacharacter injection.",
        remediation="Use subprocess.run([...], shell=False) with an argument list and strict input allowlisting.",
    ),
    "CS-DESER": SecurityRule(
        rule_id="CS-DESER",
        title="Insecure Deserialization",
        severity="CRITICAL",
        cwe="CWE-502",
        owasp="A08:2021 Software and Data Integrity Failures",
        description="Unsafe deserialization (yaml.load with unsafe Loader, pickle, marshal) can execute arbitrary code.",
        remediation="Use yaml.safe_load() or JSON, and validate parsed types and schemas.",
    ),
    "CS-JWT": SecurityRule(
        rule_id="CS-JWT",
        title="Improper JWT Signature Verification",
        severity="CRITICAL",
        cwe="CWE-347",
        owasp="A07:2021 Identification and Authentication Failures",
        description="JWT verification disables signature checking or permits insecure algorithms.",
        remediation="Enforce verify_signature=True, specify an explicit algorithms allowlist (e.g. ['HS256']), and require 'exp'/'sub'.",
    ),
    "CS-EVAL": SecurityRule(
        rule_id="CS-EVAL",
        title="Arbitrary Code Execution via eval/exec",
        severity="CRITICAL",
        cwe="CWE-94",
        owasp="A03:2021 Injection",
        description="Calling eval() or exec() on untrusted input allows arbitrary Python code execution.",
        remediation="Remove eval/exec; use ast.literal_eval() for literals or structured parsers.",
    ),
    "CS-SECRET": SecurityRule(
        rule_id="CS-SECRET",
        title="Hardcoded Secret or Credential",
        severity="HIGH",
        cwe="CWE-798",
        owasp="A07:2021 Identification and Authentication Failures",
        description="A cryptographic key, token, or password literal is hardcoded in source code.",
        remediation="Load secrets from environment variables or a dedicated secrets manager with secure runtime generation.",
    ),
    "CS-HASH": SecurityRule(
        rule_id="CS-HASH",
        title="Weak Cryptographic Hash Function (MD5/SHA-1)",
        severity="HIGH",
        cwe="CWE-328",
        owasp="A02:2021 Cryptographic Failures",
        description="Unsalted MD5/SHA-1 is cryptographically broken and unsuitable for passwords or integrity tokens.",
        remediation="Use bcrypt/Argon2id for passwords and SHA-256/SHA-512 with HMAC for message integrity.",
    ),
    "CS-PATH": SecurityRule(
        rule_id="CS-PATH",
        title="Potential Path Traversal in File Access",
        severity="HIGH",
        cwe="CWE-22",
        owasp="A01:2021 Broken Access Control",
        description="os.path.join() output is opened without canonical path containment verification.",
        remediation="Validate filenames against an allowlist regex and verify resolved_path.is_relative_to(base_dir.resolve()).",
    ),
    "CS-XSS": SecurityRule(
        rule_id="CS-XSS",
        title="Cross-Site Scripting (XSS) via Unescaped Template",
        severity="HIGH",
        cwe="CWE-79",
        owasp="A03:2021 Injection",
        description="jinja2.Template() disables autoescaping by default, allowing unescaped HTML/script rendering.",
        remediation="Use jinja2.Environment(autoescape=select_autoescape(['html', 'xml'])) for HTML rendering.",
    ),
    "CS-DEBUG": SecurityRule(
        rule_id="CS-DEBUG",
        title="Debug Mode or Stack Trace Disclosure",
        severity="MEDIUM",
        cwe="CWE-209",
        owasp="A05:2021 Security Misconfiguration",
        description="Debug mode is enabled statically or traceback.format_exc() may expose stack traces to clients.",
        remediation="Disable DEBUG by default, log exceptions server-side, and return generic error responses.",
    ),
}
