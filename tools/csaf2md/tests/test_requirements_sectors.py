"""Sector names containing commas must remain a single allowed value."""

import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lib.requirements import __meets_minimum_requirements as check_requirements


DOCUMENT = {
    "document": {
        "csaf_version": "2.0",
        "title": "Sector validation example",
        "lang": "en",
        "publisher": {"name": "Example vendor"},
        "tracking": {"id": "TEST-001", "revision_history": [{"number": "1"}]},
        "acknowledgments": [{"names": ["Example researcher"], "summary": "Reported the issue."}],
        "notes": [
            {"title": "Advisory Summary", "category": "summary", "text": "Example."},
            {"title": "Countries/areas deployed", "category": "other", "text": "Worldwide"},
            {"title": "Company headquarters location", "category": "other", "text": "United States"},
            {"title": "Critical infrastructure sectors", "category": "other", "text": "Energy"},
        ],
    },
    "product_tree": {
        "branches": [{
            "category": "vendor", "name": "Example vendor", "branches": [{
                "category": "product_name", "name": "Example product", "branches": [{
                    "category": "product_version", "name": "1.0",
                    "product": {"product_id": "P1", "name": "Example product 1.0"},
                }],
            }],
        }],
    },
    "vulnerabilities": [{
        "cve": "CVE-2026-0001",
        "cwe": {"id": "CWE-79", "name": "Cross-site Scripting"},
        "scores": [{"products": ["P1"], "cvss_v3": {
            "version": "3.1", "baseScore": 9.8,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }}],
        "notes": [
            {"category": "description", "text": "Example description."},
            {"title": "SSVC", "category": "details", "text": "SSVCv2/E:N/A:N/2026-12-08T00:00:00Z/"},
        ],
        "remediations": [{"category": "vendor_fix", "details": "Update the product.", "product_ids": ["P1"]}],
        "product_status": {"known_affected": ["P1"]},
    }],
}

NUCLEAR = "Nuclear Reactors, Materials, and Waste"


class SectorValidationTests(unittest.TestCase):
    def check_sector_text(self, text, expected):
        document = copy.deepcopy(DOCUMENT)
        document["document"]["notes"][-1]["text"] = text
        valid, errors = check_requirements(document, validation=True)
        self.assertEqual(valid, expected, errors)
        if expected:
            self.assertEqual(errors, [])
        else:
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("sector list", errors[0])

    def test_nuclear_sector(self):
        self.check_sector_text(NUCLEAR, True)

    def test_nuclear_with_other_sectors(self):
        for text in [f"Energy, {NUCLEAR}", f"{NUCLEAR}, Energy", f"Energy, {NUCLEAR}, Communications"]:
            with self.subTest(text=text):
                self.check_sector_text(text, True)

    def test_whitespace_around_separators(self):
        self.check_sector_text(f" \t{NUCLEAR} \t,  Energy \n", True)

    def test_noncomma_sector_names(self):
        for text in ["Energy", "Energy, Communications", "Energy, Energy"]:
            with self.subTest(text=text):
                self.check_sector_text(text, True)

    def test_unknown_sector_names(self):
        for text in ["Unknown", "EnergyX", "energy", f"Energy, {NUCLEAR}, Unknown", NUCLEAR + "ful"]:
            with self.subTest(text=text):
                self.check_sector_text(text, False)

    def test_empty_items(self):
        for text in ["", ",Energy", "Energy,", "Energy,,Communications", "   "]:
            with self.subTest(text=text):
                self.check_sector_text(text, False)


if __name__ == "__main__":
    unittest.main()
