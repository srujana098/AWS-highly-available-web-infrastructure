import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("keyapply", Path(__file__).resolve().parents[1] / "verify/stage6-s3-state-key-apply.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
ACCOUNT = "123456789012"
OWNER = f"arn:aws:iam::{ACCOUNT}:user/project-owner"
BUCKET = "project1-example-state"
ID = "12345678-1234-1234-1234-123456789abc"
ARN = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/{ID}"
TAGS = {"Name": "project1-terraform-state-key", "Purpose": "TerraformState",
        "Project": a.m.PROJECT, "ManagedBy": "Terraform"}


def fixture():
    old = {"lineage": "lineage", "serial": 1, "resources": []}
    plan = {"resource_changes": []}
    for i in range(8):
        v = {"id": f"id-{i}"}
        old["resources"].append({"mode": "managed", "type": "aws_example", "name": f"item{i}",
                                 "instances": [{"attributes": v}]})
        plan["resource_changes"].append({"mode": "managed", "address": f"aws_example.item{i}",
                                         "change": {"actions": ["no-op"], "after": v}})
    new = copy.deepcopy(old)
    new["serial"] = 2
    config = {"description": "Project 1 Terraform state encryption only", "customer_master_key_spec": "SYMMETRIC_DEFAULT",
              "key_usage": "ENCRYPT_DECRYPT", "is_enabled": True, "enable_key_rotation": True, "multi_region": False,
              "tags": {"Name": TAGS["Name"], "Purpose": TAGS["Purpose"]}, "tags_all": TAGS,
              "policy": a.m.key_policy(ACCOUNT, BUCKET, OWNER)}
    new["resources"].append({"mode": "managed", "type": "aws_kms_key", "name": "project1_state",
                             "instances": [{"index_key": 0, "attributes": dict(config, arn=ARN, key_id=ID)}]})
    plan["resource_changes"].append({"mode": "managed", "address": a.m.KEY,
                                     "change": {"actions": ["create"], "after": config}})
    return old, new, plan


class KeyApplyTests(unittest.TestCase):
    def test_budget_guard(self):
        self.assertEqual(str(a.budget_guard("1450.00")), "1450.00")
        self.assertEqual(str(a.budget_guard("1250")), "1250")
        for invalid in ("UNKNOWN", "1450.01", "-1", "NaN", "1e2", "", "1500", "10.001"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                a.budget_guard(invalid)

    def test_post_state_exact_create(self):
        old, new, plan = fixture()
        self.assertEqual(a.post_state(old, new, plan, ACCOUNT), ARN)

    def test_post_state_wrong_existing_value(self):
        old, new, plan = fixture()
        new["resources"][0]["instances"][0]["attributes"]["id"] = "other"
        with self.assertRaises(ValueError):
            a.post_state(old, new, plan, ACCOUNT)

    def test_post_state_reject_extra(self):
        old, new, plan = fixture()
        new["resources"].append(copy.deepcopy(new["resources"][0]))
        with self.assertRaises(ValueError):
            a.post_state(old, new, plan, ACCOUNT)

    def test_post_state_reject_other_account(self):
        old, new, plan = fixture()
        new["resources"][-1]["instances"][0]["attributes"]["arn"] = ARN.replace(ACCOUNT, "999999999999")
        with self.assertRaises(ValueError):
            a.post_state(old, new, plan, ACCOUNT)

    def test_post_state_reject_tainted(self):
        old, new, plan = fixture()
        new["resources"][-1]["instances"][0]["status"] = "tainted"
        with self.assertRaises(ValueError):
            a.post_state(old, new, plan, ACCOUNT)

    def test_live_key_checks(self):
        data = {
            "describe-key": {"KeyMetadata": {"Arn": ARN, "AWSAccountId": ACCOUNT, "Enabled": True,
                            "KeyState": "Enabled", "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT",
                            "KeyUsage": "ENCRYPT_DECRYPT", "MultiRegion": False}},
            "get-key-rotation-status": {"KeyRotationEnabled": True},
            "get-key-policy": {"Policy": json.dumps(a.m.key_policy(ACCOUNT, BUCKET, OWNER))},
            "list-resource-tags": {"Tags": [{"TagKey": k, "TagValue": v} for k, v in TAGS.items()]}}
        def call(service, op, *args):
            self.assertEqual(service, "kms")
            self.assertEqual(args[:2], ("--key-id", ARN))
            return data[op]
        a.verify_live_key(call, ARN, ACCOUNT, BUCKET, OWNER)
        data["get-key-rotation-status"]["KeyRotationEnabled"] = False
        with self.assertRaises(ValueError):
            a.verify_live_key(call, ARN, ACCOUNT, BUCKET, OWNER)

    def test_plan_manifest_and_age(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            report = {"apply": False}
            for name, content in {"state-key.tfplan": "example", "show.stdout": "{}", "results.json": json.dumps(report)}.items():
                (p / name).write_text(content)
            (p / "checksums.txt").write_text("".join(a.m.sha(f.read_bytes()) + "  " + f.name + "\n" for f in p.iterdir()))
            a.saved_plan_guard(p, report)
            os.utime(p / "state-key.tfplan", (time.time() - 1000, time.time() - 1000))
            with self.assertRaises(ValueError):
                a.saved_plan_guard(p, report)

if __name__ == "__main__":
    unittest.main()
