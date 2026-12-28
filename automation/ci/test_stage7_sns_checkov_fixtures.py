"""No Docker/AWS required for these fixture and strict report-parser tests."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("fixture_review",
    Path(__file__).parents[1] / "verify/stage7-sns-checkov-fixtures.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def sample():
    def row(n):
        return {"resource": "aws_sns_topic_policy." + n, "check_id": m.CHECK}
    return {"check_type": "terraform", "summary": {"checkov_version": m.scan.VERSION,
        "passed": 1, "failed": 5, "skipped": 0, "parsing_errors": 0},
        "results": {"passed_checks": [row("owner_only")],
            "failed_checks": [row(n) for n in m.NAMES if n != "owner_only"],
            "skipped_checks": [], "parsing_errors": []}}


class FixtureTests(unittest.TestCase):
    def test_fixture_scope(self):
        text = m.build_fixtures().decode()
        self.assertEqual(text.count('resource "aws_sns_topic_policy"'), 6)
        self.assertEqual(text.count("aws:SourceAccount"), 2)
        self.assertEqual(text.count("aws:SourceArn"), 2)
        self.assertEqual(text.count(m.OTHER), 1)
        self.assertEqual(text.count("arn = aws_sns_topic.fixture.arn"), 1)
        self.assertTrue(all(n in text for n in m.NAMES))

    def test_condition_fixture_exact_changes(self):
        def policies(src):
            rows = {}
            for line in src.decode().splitlines():
                if line.startswith('resource "aws_sns_topic_policy"'):
                    name = line.split('"')[3]
                if line.startswith("  policy = "):
                    rows[name] = json.loads(json.loads(line.split(" = ", 1)[1]))["Statement"]
            return rows
        original = policies(m.build_fixtures())
        revised = policies(m.build_fixtures(True))
        self.assertEqual(set(revised), set(m.CONDITION_EXPECTED))
        self.assertEqual(revised["revised_scoped_reference"], revised["revised_scoped_literal"])
        owner, cloudwatch = copy.deepcopy(revised["revised_scoped_reference"])
        self.assertEqual(owner.pop("Condition"), {"StringEquals": {"aws:PrincipalAccount": m.ACCOUNT}})
        self.assertEqual([owner, cloudwatch], original["scoped_reference"])
        for key in ("isolated_other_account", "isolated_conditioned_other_account",
                    "isolated_wildcard", "isolated_unscoped_service"):
            self.assertEqual(len(revised[key]), 1)
        self.assertEqual(revised["isolated_conditioned_other_account"][0]["Principal"],
                         {"AWS": f"arn:aws:iam::{m.OTHER}:root"})

    def test_condition_result_counts(self):
        r = sample()
        for status, key in (("PASS", "passed_checks"), ("FAIL", "failed_checks")):
            r["results"][key] = [{"resource": "aws_sns_topic_policy." + n, "check_id": m.CHECK}
                                 for n, v in m.CONDITION_EXPECTED.items() if v == status]
            r["summary"][key.split("_")[0]] = len(r["results"][key])
        self.assertEqual(m.parse(r, 1, tuple(m.CONDITION_EXPECTED)), m.CONDITION_EXPECTED)
        with self.assertRaises(ValueError):
            m.parse(r, 1)

    def test_complete_report(self):
        result = m.parse([sample()], 1)
        self.assertEqual(set(result), set(m.NAMES))
        self.assertEqual(result["owner_only"], "PASS")
        self.assertEqual(result["other_account"], "FAIL")

    def test_wrong_exit_or_version(self):
        with self.assertRaises(ValueError):
            m.parse(sample(), 0)
        report = sample()
        report["summary"]["checkov_version"] = "0.0"
        with self.assertRaises(ValueError):
            m.parse(report, 1)

    def test_missing_and_duplicate(self):
        report = sample()
        report["results"]["failed_checks"].pop()
        report["summary"]["failed"] -= 1
        with self.assertRaises(ValueError):
            m.parse(report, 1)
        report = sample()
        report["results"]["failed_checks"][0] = copy.deepcopy(report["results"]["passed_checks"][0])
        with self.assertRaises(ValueError):
            m.parse(report, 1)

    def test_unknown_and_skips(self):
        report = sample()
        report["results"]["failed_checks"][0]["check_id"] = "CKV_AWS_999"
        with self.assertRaises(ValueError):
            m.parse(report, 1)
        report = sample()
        report["summary"]["skipped"] = 1
        with self.assertRaises(ValueError):
            m.parse(report, 1)

    def test_no_assumed_scanner_success(self):
        report = sample()
        report["results"]["failed_checks"].extend(report["results"]["passed_checks"])
        report["results"]["passed_checks"] = []
        report["summary"]["passed"] = 0
        report["summary"]["failed"] = 6
        result = m.parse(report, 1)
        self.assertEqual(result["owner_only"], "FAIL")


if __name__ == "__main__":
    unittest.main()
