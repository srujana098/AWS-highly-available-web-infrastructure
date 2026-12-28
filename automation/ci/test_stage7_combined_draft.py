import copy
import importlib.util
import json
from pathlib import Path
import unittest
from test_stage7_monitoring import baseline, ACCOUNT
from test_stage7_cloudtrail_scope import ARN, LOGS

spec = importlib.util.spec_from_file_location(
    "combined", Path(__file__).resolve().parents[1] / "verify/stage7-combined-draft.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CombinedDraftTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.result = baseline()
        self.c = m.configuration(self.plan, self.result, ARN, LOGS)
        self.r = self.c["resource"]

    def check(self, c):
        m.check(c, self.plan, self.result, ARN, LOGS)

    def test_exact_inventory_and_required_inputs(self):
        self.check(self.c)
        self.assertEqual(sum(len(v) for v in self.r.values()), 20)
        self.assertEqual(set(self.c["variable"]), set(m.VARIABLES))
        self.assertTrue(all("default" not in v and v["nullable"] is False for v in self.c["variable"].values()))

    def test_alarm_and_sns_exact(self):
        self.assertTrue(all(a["actions_enabled"] is False and a["alarm_actions"] ==
            [m.ref("aws_sns_topic.stage7_alerts.arn")] for a in self.r["aws_cloudwatch_metric_alarm"].values()))
        policy = json.loads(self.r["aws_sns_topic_policy"]["stage7_alerts"]["policy"])
        pub = policy["Statement"][1]
        self.assertEqual(pub["Principal"], {"Service": "cloudwatch.amazonaws.com"})
        self.assertEqual(pub["Condition"]["StringEquals"]["aws:SourceAccount"], ACCOUNT)
        self.assertEqual(len(pub["Condition"]["ArnEquals"]["aws:SourceArn"]), 3)
        self.assertEqual(self.r["aws_sns_topic_subscription"]["stage7_email"]["endpoint"],
                         m.ref("var.stage7_alert_email"))

    def test_disabled_rule_exact_target_policy(self):
        rule = self.r["aws_cloudwatch_event_rule"]["stage7_deployment_failed"]
        self.assertEqual(rule["state"], "DISABLED")
        pattern = json.loads(rule["event_pattern"])
        self.assertEqual(pattern["account"], [ACCOUNT])
        self.assertEqual(m.m.alerts.fixtures(pattern), 7)
        policy = json.loads(self.r["aws_cloudwatch_log_resource_policy"]["stage7_deployment_failures"]["policy_document"])
        statement = policy["Statement"][0]
        self.assertEqual(statement["Action"], ["logs:CreateLogStream", "logs:PutLogEvents"])
        self.assertEqual(statement["Resource"], f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:{m.m.alerts.GROUP_NAME}:*")
        target = self.r["aws_cloudwatch_event_target"]["stage7_deployment_failures"]
        self.assertNotIn("role_arn", target)
        self.assertEqual(target["depends_on"], ["aws_cloudwatch_log_resource_policy.stage7_deployment_failures"])

    def test_scoped_data_only_trail_and_delivery(self):
        trail = self.r["aws_cloudtrail"]["stage7_object_audit"]
        self.assertFalse(trail["enable_logging"])
        self.assertFalse(trail["is_multi_region_trail"])
        self.assertTrue(trail["enable_log_file_validation"])
        fields = {f["field"]: f for f in trail["advanced_event_selector"][0]["field_selector"]}
        self.assertEqual(fields["eventCategory"]["equals"], ["Data"])
        self.assertEqual(fields["resources.ARN"]["starts_with"], [ARN + "/", LOGS + "/"])
        self.assertNotIn("event_selector", trail)
        bucket = self.r["aws_s3_bucket"]["stage7_cloudtrail"]
        self.assertFalse(bucket["force_destroy"])
        self.assertTrue(bucket["lifecycle"]["prevent_destroy"])
        check = self.c["variable"]["stage7_cloudtrail_delivery_bucket"]["validation"]["condition"]
        self.assertIn(ARN.split(":::")[1], check)
        self.assertIn(LOGS.split(":::")[1], check)
        statements = json.loads(self.r["aws_s3_bucket_policy"]["stage7_cloudtrail"]["policy"])["Statement"]
        self.assertEqual(statements[1]["Resource"], m.ref(m.BUCKET + ".arn") + f"/AWSLogs/{ACCOUNT}/*")
        self.assertEqual(statements[1]["Condition"]["StringEquals"]["aws:SourceArn"],
                         f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{m.TRAIL}")
        self.assertEqual(statements[2]["Effect"], "Deny")

    def test_delivery_bucket_security(self):
        p = self.r["aws_s3_bucket_public_access_block"]["stage7_cloudtrail"]
        self.assertTrue(all(p[k] for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")))
        self.assertEqual(self.r["aws_s3_bucket_ownership_controls"]["stage7_cloudtrail"]["rule"]["object_ownership"], "BucketOwnerEnforced")
        self.assertEqual(self.r["aws_s3_bucket_server_side_encryption_configuration"]["stage7_cloudtrail"]["rule"]["apply_server_side_encryption_by_default"]["sse_algorithm"], "AES256")
        self.assertEqual(self.r["aws_s3_bucket_versioning"]["stage7_cloudtrail"]["versioning_configuration"]["status"], "Enabled")

    def test_budget_exact_scope_and_no_default(self):
        b = self.r["aws_budgets_budget"]["stage7_project_before_credit"]
        self.assertEqual(b["cost_filter"], [{"name": "TagKeyValue", "values": ["user:Project$secure-container-infrastructure"]}])
        self.assertEqual(b["limit_amount"], m.ref("var.stage7_budget_limit_usd"))
        for field in ("include_credit", "include_refund", "use_blended", "use_amortized"):
            self.assertFalse(b["cost_types"][field])
        self.assertEqual([(n["threshold"], n["notification_type"]) for n in b["notification"]],
                         [(50, "ACTUAL"), (80, "ACTUAL"), (100, "ACTUAL"), (100, "FORECASTED")])
        self.assertTrue(all(n["subscriber_email_addresses"] == [m.ref("var.stage7_budget_email")] for n in b["notification"]))

    def test_reject_changed_candidate(self):
        for mutate in (
            lambda c: c["terraform"].update(backend={"s3": {}}),
            lambda c: c["variable"]["stage7_budget_limit_usd"].update(default="5"),
            lambda c: c["resource"]["aws_cloudtrail"]["stage7_object_audit"].update(enable_logging=True),
            lambda c: c["resource"]["aws_cloudwatch_event_rule"]["stage7_deployment_failed"].update(state="ENABLED"),
            lambda c: c["resource"]["aws_cloudwatch_metric_alarm"]["stage7_memory"].update(actions_enabled=True),
            lambda c: c["resource"].update(aws_iam_role={"extra": {}}),
            lambda c: c["resource"]["aws_budgets_budget"]["stage7_project_before_credit"].update(cost_filter=[]),
        ):
            c = copy.deepcopy(self.c)
            mutate(c)
            with self.assertRaises(ValueError):
                self.check(c)

    def test_no_mutation_of_input_baseline(self):
        original = copy.deepcopy(self.plan)
        m.configuration(self.plan, self.result, ARN, LOGS)
        self.assertEqual(self.plan, original)


if __name__ == "__main__":
    unittest.main()
