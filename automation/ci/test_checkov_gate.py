import copy
import unittest
import tempfile
from pathlib import Path

from checkov_gate import APPROVED, RELEASE_IAM_SOURCE, validate, verify_immutable_trust_source


class GateTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "check_type": "terraform",
            "summary": {
                "checkov_version": "3.4.16", "passed": 163, "failed": len(APPROVED),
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
        self.assertEqual(validate(self.report, 1)["failed"], len(APPROVED))
        self.assertEqual(validate([self.report], 1)["failed"], len(APPROVED))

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
            ("checkov_version", "0.0.0"), ("passed", 0), ("failed", len(APPROVED) - 1),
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

    def test_reviewed_immutable_trust_source(self):
        verify_immutable_trust_source()

    def test_changed_trust_is_blocked(self):
        original = RELEASE_IAM_SOURCE.read_text()
        variants = [
            original.replace("StringEquals =", "StringLike =", 1),
            original.replace("environment:project1-release", "environment:*"),
            original.replace("sts.amazonaws.com", "other.example"),
            original.replace("local.github_provider_arn", '"*"'),
            original + "\n# unreviewed edit\n",
        ]
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "release-iam.tf"
            for variant in variants:
                self.assertNotEqual(original, variant)
                candidate.write_text(variant)
                with self.assertRaises(ValueError):
                    verify_immutable_trust_source(candidate)

    def test_empty_report(self):
        with self.assertRaises(ValueError):
            validate([], 1)


if __name__ == "__main__":
    unittest.main()
