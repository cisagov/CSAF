"""A missing mandatory CVSSv3 score must fail the requirements check."""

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
from lib.requirements import __meets_minimum_requirements as check_requirements


def advisory(version="2.0", include_v3=True):
    score = {
        "version": "3.1",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "baseScore": 9.8,
        "baseSeverity": "CRITICAL",
    }
    other_score = {
        "version": "4.0",
        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "baseScore": 9.3,
        "baseSeverity": "CRITICAL",
    }
    if version == "2.0":
        other_rating = {"cvss_v2": {
            "version": "2.0",
            "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
            "baseScore": 10.0,
        }}
    else:
        other_rating = {"cvss_v4": other_score}
    rating = {"cvss_v3": score} if include_v3 else other_rating
    weakness = {"id": "CWE-79", "name": "Cross-site Scripting"}
    vulnerability = {
        "cve": "CVE-2026-0001",
        "notes": [
            {"category": "summary", "text": "Example vulnerability."},
            {"category": "details", "title": "SSVC", "text": "SSVCv2/E:N/A:N/2026-12-10T00:00:00Z/"},
        ],
        "remediations": [{"category": "vendor_fix", "details": "Install the fixed release."}],
        "product_status": {"known_affected": ["PRODUCT-1"]},
    }
    if version == "2.0":
        vulnerability["cwe"] = weakness
        vulnerability["scores"] = [{"products": ["PRODUCT-1"], **rating}]
    else:
        vulnerability["cwes"] = [weakness]
        vulnerability["metrics"] = [{"products": ["PRODUCT-1"], "content": rating}]
    return {
        "document": {
            "csaf_version": version,
            "title": "Example advisory",
            "lang": "en-US",
            "publisher": {"name": "Example vendor"},
            "tracking": {"id": "TEST-CVSS-001", "revision_history": [{"number": "1"}]},
            "acknowledgments": [{"names": ["Example researcher"], "summary": "Reported the issue."}],
            "references": [{"category": "self", "url": "https://example.com/advisory"}],
            "notes": [
                {"title": "Advisory Summary", "category": "summary", "text": "Example impact."},
                {"title": "Countries/areas deployed", "category": "other", "text": "Worldwide"},
                {"title": "Company headquarters location", "category": "other", "text": "United States"},
                {"title": "Critical infrastructure sectors", "category": "other", "text": "Energy"},
            ],
        },
        "product_tree": {"branches": [{
            "category": "vendor", "name": "Example vendor", "branches": [{
                "category": "product_name", "name": "Example product", "branches": [{
                    "category": "product_version", "name": "1.0",
                    "product": {"product_id": "PRODUCT-1", "name": "Example product 1.0"},
                }],
            }],
        }]},
        "vulnerabilities": [vulnerability],
    }


class CVSSRequirementTests(unittest.TestCase):
    def test_cvss3_control_passes(self):
        for version in ("2.0", "2.1"):
            for validation in (False, True):
                with self.subTest(version=version, validation=validation):
                    self.assertEqual(check_requirements(advisory(version), validation), (True, []))

    def test_missing_cvss3_fails(self):
        for version in ("2.0", "2.1"):
            for validation in (False, True):
                with self.subTest(version=version, validation=validation):
                    valid, errors = check_requirements(advisory(version, False), validation)
                    self.assertFalse(valid)
                    self.assertEqual(errors, ['"vulnerabilities"[0]: Missing CVSSv3 score.'])

    def test_later_vulnerability_cannot_hide_missing_cvss3(self):
        for version in ("2.0", "2.1"):
            with self.subTest(version=version):
                document = advisory(version)
                document["vulnerabilities"].append(advisory(version, False)["vulnerabilities"][0])
                valid, errors = check_requirements(document, True)
                self.assertFalse(valid)
                self.assertEqual(errors, ['"vulnerabilities"[1]: Missing CVSSv3 score.'])

    def test_csaf21_extra_metrics_do_not_replace_or_hide_cvss3(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                document = advisory("2.1")
                document["vulnerabilities"][0]["metrics"].extend(
                    advisory("2.1", False)["vulnerabilities"][0]["metrics"]
                )
                if reverse:
                    document["vulnerabilities"][0]["metrics"].reverse()
                self.assertEqual(check_requirements(document, True), (True, []))

    def test_standalone_checker_records_missing_score(self):
        for version in ("2.0", "2.1"):
            for include_v3 in (False, True):
                with self.subTest(version=version, include_v3=include_v3):
                    with tempfile.TemporaryDirectory() as directory:
                        source = Path(directory) / "advisory.json"
                        source.write_text(json.dumps(advisory(version, include_v3)), encoding="utf-8")
                        output = io.StringIO()
                        with patch.object(cisareqcheck, "workingdir", directory), contextlib.redirect_stdout(output):
                            cisareqcheck.validateJson(str(source))
                        failure_file = Path(directory) / "csaf_fail_list.txt"
                        if include_v3:
                            self.assertIn("validated against CISA additional CSAF requirements", output.getvalue())
                            self.assertFalse(failure_file.exists())
                        else:
                            self.assertNotIn("validated against CISA additional CSAF requirements", output.getvalue())
                            self.assertTrue(failure_file.exists())
                            self.assertIn("Missing CVSSv3 score.", failure_file.read_text())


if __name__ == "__main__":
    unittest.main()
