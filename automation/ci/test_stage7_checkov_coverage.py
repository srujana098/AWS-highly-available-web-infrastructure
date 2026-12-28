import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from test_stage7_monitoring import baseline
from test_stage7_cloudtrail_scope import ARN, LOGS

spec = importlib.util.spec_from_file_location("coverage",
    Path(__file__).resolve().parents[1] / "verify/stage7-checkov-coverage.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.c = m.scan.combined.configuration(*baseline(), ARN, LOGS)
        self.draft_sha = m.sha((json.dumps(self.c, indent=2) + "\n").encode())

    def test_exact_eight_source_reviews(self):
        res = m.review_unchecked(self.c)
        self.assertEqual(len(res), 8)
        self.assertIn("KMS finding remains OPEN", res["bucket_encryption"])

    def test_reject_changes_to_each_uncovered_address(self):
        for kind, name, field, bad in (
            ("aws_budgets_budget", "stage7_project_before_credit", "limit_amount", "999"),
            ("aws_cloudwatch_dashboard", "stage7_project", "dashboard_body", '{"widgets":[]}'),
            ("aws_cloudwatch_event_rule", "stage7_deployment_failed", "state", "ENABLED"),
            ("aws_cloudwatch_event_target", "stage7_deployment_failures", "arn", "other"),
            ("aws_cloudwatch_log_resource_policy", "stage7_deployment_failures", "policy_document", "{}"),
            ("aws_s3_bucket_server_side_encryption_configuration", "stage7_cloudtrail", "rule", {}),
            ("aws_s3_bucket_versioning", "stage7_cloudtrail", "versioning_configuration", {"status": "Suspended"}),
            ("aws_sns_topic_subscription", "stage7_email", "endpoint", "unapproved"),
        ):
            c = copy.deepcopy(self.c)
            c["resource"][kind][name][field] = bad
            with self.assertRaises(ValueError):
                m.review_unchecked(c)

    def test_unapproved_defaults_block(self):
        for name in ("stage7_budget_limit_usd", "stage7_budget_email", "stage7_event_logs_kms_key_arn", "stage7_alert_email"):
            c = copy.deepcopy(self.c)
            c["variable"][name]["default"] = "unexpected"
            with self.assertRaises(ValueError):
                m.review_unchecked(c)

    def write_report(self, folder):
        checked = sorted(m.scan.EXPECTED - m.UNCHECKED)
        passed = [{"check_id": f"CKV_AWS_{i + 1000}", "resource": checked[i % len(checked)]} for i in range(20)]
        passed.append({"check_id": "CKV_AWS_41", "resource": "aws.default"})
        raw = {"check_type": "terraform",
            "summary": {"checkov_version": m.scan.VERSION, "resource_count": 20, "passed": 21,
                        "failed": 14, "skipped": 0, "parsing_errors": 0},
            "results": {"passed_checks": passed,
                        "failed_checks": [{"check_id": cid, "resource": rid} for cid, rid in m.review.FINDINGS],
                        "skipped_checks": [], "parsing_errors": []}}
        meta = {"scanner_exit_code": 1, "draft_sha256": self.draft_sha, "scanner_input_sha256": m.sha(m.scan.render_hcl(self.c)),
            "image": m.scan.IMAGE, "source_representation": "generated_HCL", "docker_network": "none",
            "image_pull": False, "real_plan": False, "aws_mutations": False, "formal_acceptance": False}
        parsed = m.scan.scan_report(raw, 1)
        parsed.update(draft_sha256=self.draft_sha, scanner_input_sha256=meta["scanner_input_sha256"],
            checkov_version=m.scan.VERSION, image=m.scan.IMAGE, source_representation="generated_HCL",
            docker_network="none", image_pull=False, real_plan=False)
        for name, data in (("checkov.json", raw), ("scan-metadata.json", meta), ("results.json", parsed)):
            (folder / name).write_text(json.dumps(data))
        (folder / "checkov-stderr.txt").write_bytes(b"")
        self.manifest(folder)

    @staticmethod
    def manifest(folder):
        (folder / "checksums.txt").write_text("".join(m.sha((folder / p).read_bytes()) + "  " + p + "\n" for p in sorted(m.FILES)))

    def test_exact_fresh_archive_replay(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.write_report(p)
            r = m.checked_scan(p, self.c, self.draft_sha)
            self.assertEqual(r["resources_with_checks"], 12)
            self.assertEqual(r["failed"], 14)
            self.assertFalse(r["security_gate_pass"])

    def test_tamper_and_wrong_metadata_block(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.write_report(p)
            (p / "checkov-stderr.txt").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                m.checked_scan(p, self.c, self.draft_sha)
            self.write_report(p)
            meta = json.loads((p / "scan-metadata.json").read_text())
            meta["scanner_exit_code"] = 0
            (p / "scan-metadata.json").write_text(json.dumps(meta))
            self.manifest(p)
            with self.assertRaises(ValueError):
                m.checked_scan(p, self.c, self.draft_sha)

    def test_result_and_coverage_tamper_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.write_report(p)
            result = json.loads((p / "results.json").read_text())
            result["security_gate_pass"] = True
            (p / "results.json").write_text(json.dumps(result))
            self.manifest(p)
            with self.assertRaises(ValueError):
                m.checked_scan(p, self.c, self.draft_sha)


if __name__ == "__main__":
    unittest.main()
