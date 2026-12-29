import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
from unittest.mock import patch
import unittest

from test_stage7_monitoring import baseline
from test_stage7_cloudtrail_scope import ARN, LOGS

spec = importlib.util.spec_from_file_location("draft_checkov",
    Path(__file__).resolve().parents[1] / "verify/stage7-draft-checkov.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class DraftCheckovTests(unittest.TestCase):
    def setUp(self):
        self.c = m.combined.configuration(*baseline(), ARN, LOGS)
        self.raw = (json.dumps(self.c, indent=2) + "\n").encode()

    def test_render_exact_resources_and_blocks(self):
        text = m.render_hcl(self.c).decode()
        self.assertEqual(text.count('\nresource "'), 20)
        self.assertIn('type = number', text)
        self.assertIn('advanced_event_selector {', text)
        self.assertIn('field_selector {', text)
        self.assertIn('cost_filter {', text)
        self.assertIn('notification {', text)
        self.assertIn('rule = aws_cloudwatch_event_rule.stage7_deployment_failed.name', text)
        self.assertIn('depends_on = [aws_cloudwatch_log_resource_policy.stage7_deployment_failures]', text)
        self.assertIn('enable_logging = false', text)
        self.assertIn('actions_enabled = false', text)
        self.assertIn('state = "DISABLED"', text)
        self.assertNotIn('default =', text)
        self.assertEqual(text.count('notification {'), 4)

    def test_no_hidden_resource_or_root_block(self):
        c = copy.deepcopy(self.c)
        c["resource"]["aws_iam_role"] = {"extra": {}}
        with self.assertRaises(ValueError):
            m.render_hcl(c)
        c = copy.deepcopy(self.c)
        c["data"] = {}
        with self.assertRaises(ValueError):
            m.render_hcl(c)

    def test_schema_checksum_exact(self):
        report = {"draft_sha256": hashlib.sha256(self.raw).hexdigest(), "provider_version": "6.75.0",
            "terraform_version": "1.17.2", "candidate_resources": 20, "required_inputs": 7,
            "groups": {k: len(v) for k, v in m.combined.rehearsal.GROUPS.items()},
            "valid": True, "warning_count": 0}
        report.update({k: False for k in ("actions_enabled", "rule_enabled", "trail_logging_enabled",
                                          "real_plan", "aws_mutations", "formal_acceptance")})
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "results.json").write_text(json.dumps(report))
            (d / "validate.stdout").write_text(json.dumps({"valid": True, "error_count": 0, "warning_count": 0}))
            (d / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in sorted(d.iterdir())))
            self.assertEqual(m.schema_evidence(d, self.c), report["draft_sha256"])
            changed = copy.deepcopy(self.c)
            changed["resource"]["aws_cloudtrail"]["stage7_object_audit"]["enable_logging"] = True
            with self.assertRaises(ValueError):
                m.schema_evidence(d, changed)
            (d / "results.json").write_text("{}")
            with self.assertRaises(ValueError):
                m.schema_evidence(d, self.c)

    def report(self):
        return {"check_type": "terraform", "summary": {"checkov_version": m.VERSION, "passed": 2, "failed": 1,
                 "skipped": 0, "parsing_errors": 0, "resource_count": 3},
                "results": {"passed_checks": [
                    {"check_id": "CKV_AWS_41", "resource": "provider.aws"},
                    {"check_id": "CKV_AWS_21", "resource": "aws_s3_bucket.stage7_cloudtrail"}],
                    "failed_checks": [{"check_id": "CKV_AWS_145", "resource": "aws_s3_bucket.stage7_cloudtrail"}],
                    "skipped_checks": [], "parsing_errors": []}}

    def test_findings_and_missing_coverage_visible(self):
        parsed = m.scan_report(self.report(), 1)
        self.assertEqual(parsed["failed"], 1)
        self.assertEqual(parsed["resources_with_checks"], 1)
        self.assertEqual(len(parsed["no_check_addresses"]), 19)
        self.assertEqual(parsed["extra_addresses_checked"], ["provider.aws"])
        self.assertFalse(parsed["security_gate_pass"])

    def test_observed_default_provider_alias(self):
        r = self.report()
        r["results"]["passed_checks"][0]["resource"] = "aws.default"
        parsed = m.scan_report(r, 1)
        self.assertEqual(parsed["default_provider_alias_count"], 1)
        self.assertEqual(parsed["extra_addresses_checked"], ["provider.aws"])
        self.assertEqual(parsed["resources_with_checks"], 1)
        self.assertEqual(parsed["failed"], 1)
        self.assertFalse(parsed["security_gate_pass"])

    def test_failed_provider_alias_not_suppressed(self):
        r = self.report()
        r["results"]["failed_checks"].append({"check_id": "CKV_AWS_41", "resource": "aws.default"})
        r["results"]["passed_checks"].pop(0)
        r["summary"].update(passed=1, failed=2)
        parsed = m.scan_report(r, 1)
        self.assertIn({"check_id": "CKV_AWS_41", "resource": "aws.default"}, parsed["findings"])
        self.assertEqual(parsed["resources_with_checks"], 1)
        self.assertFalse(parsed["security_gate_pass"])

    def test_alias_cannot_for_other_check_or_provider(self):
        for check, address in (("CKV_AWS_42", "aws.default"), ("CKV_AWS_41", "aws.other"),
                               ("CKV_AWS_41", "aws.default.other")):
            r = self.report()
            r["results"]["passed_checks"][0].update(check_id=check, resource=address)
            with self.assertRaises(ValueError):
                m.scan_report(r, 1)

    def test_duplicate_alias_blocked(self):
        for address in ("aws.default", "provider.aws"):
            r = self.report()
            r["results"]["passed_checks"][0]["resource"] = "aws.default"
            r["results"]["passed_checks"].append({"check_id": "CKV_AWS_41", "resource": address})
            r["summary"]["passed"] = 3
            with self.assertRaises(ValueError):
                m.scan_report(r, 1)

    def test_clean_scan_not_security_gate(self):
        r = self.report()
        r["summary"]["failed"] = 0
        r["results"]["failed_checks"] = []
        self.assertFalse(m.scan_report(r, 0)["security_gate_pass"])

    def test_reject_invalid_scan_reports(self):
        for edit in (
            lambda r: r["summary"].update(skipped=1),
            lambda r: r["summary"].update(parsing_errors=1),
            lambda r: r["summary"].update(checkov_version="3.4.15"),
            lambda r: r["summary"].update(passed=0),
            lambda r: r["results"]["failed_checks"][0].update(resource="aws_s3_bucket.other"),
            lambda r: r["summary"].update(resource_count=100),
        ):
            r = self.report()
            edit(r)
            with self.assertRaises(ValueError):
                m.scan_report(r, 1)
        with self.assertRaises(ValueError):
            m.scan_report(self.report(), 0)


    def test_local_scanner_reports_daemon_missing_without_raw_stderr(self):
        raw = b"failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; private path"
        p = subprocess.CompletedProcess([], 1, b"", raw)
        with patch.object(m.shutil, "which", return_value="docker"), patch.object(m.subprocess, "run", return_value=p) as run:
            with self.assertRaisesRegex(m.ScannerPreflightError, "Local Docker engine unavailable"):
                m.local_scanner()
            self.assertEqual(run.call_count, 1)
            args = run.call_args.args[0]
            self.assertEqual(args[:4], ["docker", "image", "inspect", m.IMAGE])
            self.assertNotIn("pull", args)

    def test_local_scanner_missing_image_stops_without_pull(self):
        p = subprocess.CompletedProcess([], 1, b"", b"Error: No such image: private")
        with patch.object(m.shutil, "which", return_value="docker"), patch.object(m.subprocess, "run", return_value=p):
            with self.assertRaisesRegex(m.ScannerPreflightError, "not present in local cache"):
                m.local_scanner()

    def test_local_scanner_exact_digest_checks(self):
        for raw in (b"not-json", b"null", b'["unexpected"]'):
            p = subprocess.CompletedProcess([], 0, raw, b"")
            with patch.object(m.shutil, "which", return_value="docker"), patch.object(m.subprocess, "run", return_value=p):
                with self.assertRaises(m.ScannerPreflightError):
                    m.local_scanner()
        for name in (m.IMAGE, "docker.io/"+m.IMAGE):
            p = subprocess.CompletedProcess([], 0, json.dumps([name]).encode(), b"")
            with patch.object(m.shutil, "which", return_value="docker"), patch.object(m.subprocess, "run", return_value=p):
                self.assertEqual(m.local_scanner(), "docker")

    def test_no_docker_client_never_calls_subprocess(self):
        with patch.object(m.shutil, "which", return_value=None), patch.object(m.subprocess, "run") as run:
            with self.assertRaisesRegex(m.ScannerPreflightError, "Docker client unavailable"):
                m.local_scanner()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
