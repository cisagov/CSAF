"""Validation results must include the standalone CWE check."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cisareqcheck


class ValidationResultTests(unittest.TestCase):
    def validate(self, version, cwe_id, minimum_ok=True):
        vulnerability = {"cve": "CVE-2026-0001"}
        cwe = {"id": cwe_id, "name": "Example weakness"}
        vulnerability.update({"cwe": cwe} if version == "2.0" else {"cwes": [cwe]})
        document = {
            "document": {"csaf_version": version, "tracking": {"id": "TEST-001"}},
            "vulnerabilities": [vulnerability],
        }
        minimum_errors = [] if minimum_ok else ["Missing required field."]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "example.json"
            source.write_text(json.dumps(document), encoding="utf-8")
            output = io.StringIO()
            with (
                patch.object(cisareqcheck, "workingdir", directory),
                patch.object(
                    cisareqcheck,
                    "__meets_minimum_requirements",
                    return_value=(minimum_ok, minimum_errors),
                ),
                patch.object(
                    cisareqcheck,
                    "meets_suggested_recommendations",
                    return_value=(True, []),
                ),
                contextlib.redirect_stdout(output),
            ):
                cisareqcheck.validateJson(str(source))
            failure_file = Path(directory) / "csaf_fail_list.txt"
            failures = failure_file.read_text() if failure_file.exists() else None
        return output.getvalue(), failures

    def assert_allowed(self, version):
        output, failures = self.validate(version, "CWE-79")
        self.assertIn("validated against CISA additional CSAF requirements", output)
        self.assertIsNone(failures)

    def assert_rejected(self, version, cwe_id):
        output, failures = self.validate(version, cwe_id)
        self.assertNotIn("validated against CISA additional CSAF requirements", output)
        self.assertIn("failed with errors", output)
        self.assertIsNotNone(failures)
        self.assertIn("TEST-001: has discouraged or prohibited CWEs.", failures)

    def test_allowed_csaf20(self):
        self.assert_allowed("2.0")

    def test_allowed_csaf21(self):
        self.assert_allowed("2.1")

    def test_discouraged_csaf20(self):
        self.assert_rejected("2.0", "CWE-200")

    def test_discouraged_csaf21(self):
        self.assert_rejected("2.1", "CWE-200")

    def test_prohibited_csaf20(self):
        self.assert_rejected("2.0", "CWE-1041")

    def test_prohibited_csaf21(self):
        self.assert_rejected("2.1", "CWE-1041")

    def test_minimum_requirement_failure(self):
        output, failures = self.validate("2.0", "CWE-79", minimum_ok=False)
        self.assertNotIn("validated against CISA additional CSAF requirements", output)
        self.assertIn("does not meet minimum data requirements", failures)
        self.assertIn("Missing required field.", failures)
        self.assertNotIn("has discouraged or prohibited CWEs", failures)

    def test_both_failures_are_recorded(self):
        output, failures = self.validate("2.0", "CWE-200", minimum_ok=False)
        self.assertNotIn("validated against CISA additional CSAF requirements", output)
        self.assertIn("does not meet minimum data requirements", failures)
        self.assertIn("has discouraged or prohibited CWEs", failures)
        self.assertIn("Missing required field.", failures)


if __name__ == "__main__":
    unittest.main()
