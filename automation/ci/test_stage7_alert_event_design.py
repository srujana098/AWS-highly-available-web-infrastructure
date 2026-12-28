import copy
import importlib.util
from pathlib import Path
import unittest
from test_stage7_monitoring import baseline, ACCOUNT

spec = importlib.util.spec_from_file_location(
    "alerts", Path(__file__).resolve().parents[1] / "verify/stage7-alert-event-design.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class AlertEventTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.result = baseline()
        self.p = m.design(self.plan, self.result)

    def test_cloudwatch_topic_policy_scope(self):
        statement = self.p["cloudwatch_publish_statement"]
        self.assertEqual(statement["Principal"], {"Service": "cloudwatch.amazonaws.com"})
        self.assertEqual(statement["Action"], "sns:Publish")
        self.assertEqual(statement["Resource"], f"arn:aws:sns:us-east-1:{ACCOUNT}:project1-monitoring-alerts")
        self.assertEqual(statement["Condition"], {
            "ArnEquals": {"aws:SourceArn": [
                f"arn:aws:cloudwatch:us-east-1:{ACCOUNT}:alarm:{n}" for n in (
                    "project1-healthy-targets-low", "project1-memory-high", "project1-target-5xx")]},
            "StringEquals": {"aws:SourceAccount": ACCOUNT}})

    def test_event_pattern_exact_scope(self):
        self.assertEqual(self.p["event_pattern"], {
            "source": ["aws.ecs"], "detail-type": ["ECS Deployment State Change"],
            "account": [ACCOUNT], "region": ["us-east-1"],
            "resources": [f"arn:aws:ecs:us-east-1:{ACCOUNT}:service/project1-container-cluster/project1-secure-apache"],
            "detail": {"eventName": ["SERVICE_DEPLOYMENT_FAILED"]}})

    def test_positive_negative_event_fixtures(self):
        self.assertEqual(m.fixtures(self.p["event_pattern"]), 7)

    def test_missing_and_invalid_event(self):
        for event in ({}, None, [], {"source": ["aws.ecs"]}):
            self.assertFalse(m.literal_pattern_matches(self.p["event_pattern"], event))

    def test_log_target_scope(self):
        arn = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/events/project1-deployment-failures"
        self.assertEqual(self.p["event_log_target_arn"], arn)
        self.assertEqual(self.p["event_log_statement"]["Resource"], arn + ":*")
        self.assertEqual(self.p["event_log_statement"]["Action"], ["logs:CreateLogStream", "logs:PutLogEvents"])
        self.assertEqual(self.p["event_log_statement"]["Principal"],
                         {"Service": ["events.amazonaws.com", "delivery.logs.amazonaws.com"]})

    def test_wrong_archive_scope(self):
        plan = copy.deepcopy(self.plan)
        plan["resource_changes"][1]["change"]["after"]["name"] = "other-service"
        with self.assertRaises(ValueError):
            m.design(plan, self.result)

    def test_wrong_baseline_result(self):
        self.result["managed_noop_count"] = 62
        with self.assertRaises(ValueError):
            m.design(self.plan, self.result)

    def test_candidate_log_group_collision(self):
        for row in self.plan["resource_changes"]:
            if row["address"] == "aws_cloudwatch_log_group.flow":
                row["change"]["after"]["name"] = m.GROUP_NAME
        with self.assertRaises(ValueError):
            m.design(self.plan, self.result)


if __name__ == "__main__":
    unittest.main()
