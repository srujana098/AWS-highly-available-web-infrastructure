import copy
import unittest

from checkov_gate import APPROVED, validate


class GateTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "check_type": "terraform",
            "summary": {
                "checkov_version": "3.4.16", "passed": 163, "failed": 9,
                "skipped": 0, "parsing_errors": 0, "resource_count": 64,
            },
            "results": {
                "passed_checks": [{}] * 163,
                "failed_checks": [
                    {"check_id": c, "resource": r, "file_path": "/" + p}
                    for c, r, p in sorted(APPROVED)
                ],
                "skipped_checks": [], "parsing_errors": [],
            },
        }

    def test_exact_approved(self):
        self.assertEqual(validate(self.report, 1)["failed"], 9)
        self.assertEqual(validate([self.report], 1)["failed"], 9)

    def test_new_or_changed_finding(self):
        for field in ("check_id", "resource", "file_path"):
            with self.subTest(field=field):
                report = copy.deepcopy(self.report)
                report["results"]["failed_checks"][0][field] = "unexpected"
                with self.assertRaises(ValueError):
                    validate(report, 1)

    def test_missing_finding(self):
        self.report["results"]["failed_checks"].pop()
        self.report["summary"]["failed"] -= 1
        with self.assertRaises(ValueError):
            validate(self.report, 1)

    def test_duplicate_finding(self):
        self.report["results"]["failed_checks"][0] = self.report["results"]["failed_checks"][1]
        with self.assertRaises(ValueError):
            validate(self.report, 1)

    def test_bad_summary(self):
        for key, value in (
            ("resource_count", 0), ("parsing_errors", 1), ("skipped", 1),
            ("checkov_version", "0.0.0"), ("passed", 0), ("failed", 8),
        ):
            with self.subTest(key=key):
                report = copy.deepcopy(self.report)
                report["summary"][key] = value
                with self.assertRaises(ValueError):
                    validate(report, 1)

    def test_bad_exit(self):
        for code in (0, 2, 125, 137):
            with self.subTest(code=code), self.assertRaises(ValueError):
                validate(self.report, code)

    def test_bad_framework(self):
        self.report["check_type"] = "dockerfile"
        with self.assertRaises(ValueError):
            validate(self.report, 1)

    def test_empty_report(self):
        with self.assertRaises(ValueError):
            validate([], 1)


if __name__ == "__main__":
    unittest.main()
