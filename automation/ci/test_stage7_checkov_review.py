import copy
import importlib.util
import json
from pathlib import Path
import unittest

from test_stage7_monitoring import baseline
from test_stage7_cloudtrail_scope import ARN, LOGS

spec = importlib.util.spec_from_file_location("review",
    Path(__file__).resolve().parents[1] / "verify/stage7-checkov-review.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def report():
    return {"check_type": "terraform",
        "summary": {"checkov_version": "3.4.16", "resource_count": 20, "passed": 21,
                    "failed": 14, "skipped": 0, "parsing_errors": 0},
        "results": {"passed_checks": [{"check_id": "CKV_AWS_36", "resource": addr}
                     for addr in sorted(m.scan.EXPECTED)] + [{"check_id": "CKV_AWS_41", "resource": "aws"}],
                    "failed_checks": [{"check_id": cid, "resource": rid} for cid, rid in m.FINDINGS],
                    "skipped_checks": [], "parsing_errors": []}}


class ReviewTests(unittest.TestCase):
    def test_exact_observed_findings_and_diagnostics(self):
        r = m.report_review(report())
        self.assertEqual(r, [{"check": "CKV_AWS_41", "address": "aws", "resource_allowed": False,
                              "id_format_allowed": True}])
        self.assertEqual(sum(v == "draft_disabled" for v in m.FINDINGS.values()), 4)
        self.assertEqual(sum(v == "policy_review" for v in m.FINDINGS.values()), 1)

    def test_bad_report_rejected(self):
        for edit in (lambda r: r["summary"].update(passed=20),
                     lambda r: r["summary"].update(parsing_errors=1),
                     lambda r: r["results"]["failed_checks"][0].update(check_id="CKV_AWS_1"),
                     lambda r: r["results"]["failed_checks"].pop()):
            r = report()
            edit(r)
            with self.assertRaises(ValueError):
                m.report_review(r)

    def test_unknown_address_redacted(self):
        r = report()
        r["results"]["passed_checks"][-1]["resource"] = "arn:aws:s3:::private-example"
        value = m.report_review(r)[0]["address"]
        self.assertTrue(value.startswith("[unrecognized address SHA256="))
        self.assertNotIn("private-example", value)

    def test_unknown_check_id_redacted(self):
        r = report()
        r["results"]["passed_checks"][-1].update(resource="provider.aws", check_id="untrusted")
        reject = m.report_review(r)[0]
        self.assertEqual(reject["check"], "[unexpected check ID format]")
        self.assertFalse(reject["id_format_allowed"])
        self.assertTrue(reject["resource_allowed"])

    def test_exact_scope(self):
        config = m.scan.combined.configuration(*baseline(), ARN, LOGS)
        self.assertTrue(m.sns_scope_review(config))

    def test_scope_rejects_broader_policy(self):
        c = m.scan.combined.configuration(*baseline(), ARN, LOGS)
        for change in (
                lambda p: p["Statement"][1]["Condition"].pop("StringEquals"),
                lambda p: p["Statement"][1].update(Principal="*"),
                lambda p: p["Statement"][1].update(Resource="*"),
                lambda p: p["Statement"][1]["Condition"]["ArnEquals"].update({"aws:SourceArn": ["*"]}),
                lambda p: p["Statement"][0]["Action"].append("sns:*"),
                lambda p: p["Statement"].append(copy.deepcopy(p["Statement"][1]))):
            config = copy.deepcopy(c)
            row = config["resource"]["aws_sns_topic_policy"]["stage7_alerts"]
            p = json.loads(row["policy"])
            change(p)
            row["policy"] = json.dumps(p)
            with self.assertRaises(ValueError):
                m.sns_scope_review(config)


if __name__ == "__main__":
    unittest.main()
