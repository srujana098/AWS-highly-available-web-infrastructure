"""Credential-free archive and plan guards for final Stage 6 review."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[1] / "verify" / "stage6-final-audit.py"
spec = importlib.util.spec_from_file_location("final_audit", PATH)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
ACCOUNT = "123456789012"
DEFINITION = f"arn:aws:ecs:us-east-1:{ACCOUNT}:task-definition/project1-secure-apache:6"
ARN = f"arn:aws:ecs:us-east-1:{ACCOUNT}:task/project1-container-cluster/" + "a"*32
TOKEN = "s6iam-" + "b"*24
DIGEST = "sha256:" + "c"*64


class FinalAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def save(self, filename, data):
        (self.folder / filename).write_text(json.dumps(data))

    def write_manifest(self):
        records = []
        for name in sorted(audit.MANIFEST_FILES):
            content = name.encode()
            (self.folder / name).write_bytes(content)
            records.append(hashlib.sha256(content).hexdigest() + "  " + name)
        (self.folder / "checksums.txt").write_text("\n".join(records) + "\n")

    def test_manifest(self):
        self.write_manifest()
        audit.manifest(self.folder)

    def test_manifest_tampered(self):
        self.write_manifest()
        (self.folder / "prowler.csv").write_text("changed")
        with self.assertRaises(ValueError):
            audit.manifest(self.folder)

    def archive(self):
        task = {"taskArn": ARN, "clusterArn": f"arn:aws:ecs:us-east-1:{ACCOUNT}:cluster/project1-container-cluster",
                "startedBy": TOKEN, "taskDefinitionArn": DEFINITION, "group": "family:project1-secure-apache"}
        (self.folder / "apply.log").write_text("Resources: 0 added, 1 changed, 0 destroyed")
        (self.folder / "test-token.txt").write_text(TOKEN)
        (self.folder / "test-task-arn.txt").write_text(ARN)
        self.save("001-aws-run-task.stdout", {"tasks": [task], "failures": []})
        self.save("002-aws-describe-tasks.stdout", {"tasks": [dict(task, lastStatus="RUNNING",
            containers=[{"name": "apache", "lastStatus": "RUNNING", "imageDigest": DIGEST}])]})
        self.save("003-aws-describe-tasks.stdout", {"tasks": [dict(task, lastStatus="STOPPED")]})
        self.save("004-aws-get-log-events.stdout", {"events": [{"message": TOKEN}]})
        (self.folder / "005-terraform-plan.stdout").write_text("No changes.")
        (self.folder / "state-after.tfstate").write_text("{}")

    def test_apply_archive_pass(self):
        self.archive()
        audit.verify_apply_archive(self.folder, ACCOUNT, DEFINITION, DIGEST)

    def test_no_stopped_task_proof(self):
        self.archive()
        (self.folder / "003-aws-describe-tasks.stdout").unlink()
        with self.assertRaises(ValueError):
            audit.verify_apply_archive(self.folder, ACCOUNT, DEFINITION, DIGEST)

    def test_wrong_digest(self):
        self.archive()
        with self.assertRaises(ValueError):
            audit.verify_apply_archive(self.folder, ACCOUNT, DEFINITION, "wrong")

    def test_missing_log(self):
        self.archive()
        self.save("004-aws-get-log-events.stdout", {"events": []})
        with self.assertRaises(ValueError):
            audit.verify_apply_archive(self.folder, ACCOUNT, DEFINITION, DIGEST)

    def test_waf_archive(self):
        record = {"action": "BLOCK", "terminatingRuleId": audit.waf.RULE,
                  "httpRequest": {"uri": "/stage6-waf-" + "f"*32, "args": "REDACTED"}}
        self.save("waf-01.json", {"events": [{"message": json.dumps(record)}]})
        audit.verify_waf_archive(self.folder)

    def test_no_waf_archive(self):
        with self.assertRaises(ValueError):
            audit.verify_waf_archive(self.folder)

    def test_terraform_plan_noop_only(self):
        data = {"variables": {"expected_account_id": {"value": ACCOUNT}},
                "resource_changes": [{"mode": "managed", "address": "aws_iam_role.execution",
                    "change": {"actions": ["no-op"], "after": {
                        "assume_role_policy": json.dumps(audit.gate.hardened_trust(ACCOUNT))}}}]}
        with patch.object(audit.gate, "verify_release_drift"):
            self.assertEqual(audit.verify_final_plan(data, {}, ACCOUNT, DEFINITION), (1, 0))
            data["resource_changes"][0]["change"]["actions"] = ["update"]
            with self.assertRaises(ValueError):
                audit.verify_final_plan(data, {}, ACCOUNT, DEFINITION)


if __name__ == "__main__":
    unittest.main()
