"""Unit tests for the CodeSentinel AST static security analyzer."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scanner.analyzer import scan_file, scan_target

REPO_ROOT = Path(__file__).resolve().parent.parent


class ScannerTests(unittest.TestCase):
    def test_vulnerable_app_triggers_expected_rules(self) -> None:
        findings = scan_target(REPO_ROOT / "vulnerable_app")
        rule_ids = {f.rule_id for f in findings}
        expected = {
            "CS-SQLI",
            "CS-CMDI",
            "CS-DESER",
            "CS-JWT",
            "CS-SECRET",
            "CS-HASH",
            "CS-PATH",
            "CS-XSS",
            "CS-DEBUG",
        }
        self.assertTrue(expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}")
        self.assertEqual(len(findings), 15)

    def test_remediated_app_has_zero_findings(self) -> None:
        findings = scan_target(REPO_ROOT / "remediated_app")
        self.assertEqual(findings, [])

    def test_additional_sast_patterns_and_safe_exceptions(self) -> None:
        sample = """
import hashlib
import pickle
import yaml

def unsafe_ops(raw, data):
    eval(raw)
    pickle.loads(data)
    return hashlib.sha1(data).hexdigest()

def safe_ops(raw_yaml, data):
    parsed = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    checksum = hashlib.md5(data, usedforsecurity=False).hexdigest()
    return parsed, checksum
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.py"
            p.write_text(sample, encoding="utf-8")
            findings = scan_file(p, root_dir=Path(tmp))
            found_rules = [f.rule_id for f in findings]
            self.assertEqual(sorted(found_rules), ["CS-DESER", "CS-EVAL", "CS-HASH"])

    def test_env_bootstrap_parses_and_verifies_requirements(self) -> None:
        from env_bootstrap import packages_present_in_current_python, parse_requirement_names

        names = parse_requirement_names(REPO_ROOT / "requirements.txt")
        self.assertEqual(names, ["PyYAML", "Jinja2", "PyJWT", "bcrypt", "rich"])
        self.assertTrue(packages_present_in_current_python(names))
        self.assertFalse(packages_present_in_current_python(["nonexistent-pkg-xyz-999"]))


if __name__ == "__main__":
    unittest.main()
