import copy
import importlib.util
from pathlib import Path
import unittest

from test_stage7_monitoring import baseline, ACCOUNT


spec = importlib.util.spec_from_file_location("alarm_review", Path(__file__).resolve().parents[1] / "verify/stage7-scaling-alarm-review.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
replay_spec = importlib.util.spec_from_file_location("replay", Path(__file__).resolve().parents[1] / "verify/stage7-alarm-archive-reconcile.py")
replay = importlib.util.module_from_spec(replay_spec)
replay_spec.loader.exec_module(replay)
POLICY = f"arn:aws:autoscaling:us-east-1:{ACCOUNT}:scalingPolicy:example:resource/ecs/{m.RESOURCE}:policyName/project1-cpu-target-tracking"
CREATED = ":createdBy/12345678-1234-1234-1234-123456789abc"
NAMES = ["project1-test-high", "project1-test-low"]
ARNS = {n: f"arn:aws:cloudwatch:us-east-1:{ACCOUNT}:alarm:{n}" for n in NAMES}


def records():
    return [{"AlarmName": name, "AlarmArn": ARNS[name], "Namespace": "AWS/ECS",
             "MetricName": "CPUUtilization", "Dimensions": [{"Name": k, "Value": v} for k, v in m.DIMENSIONS.items()],
             "ComparisonOperator": op, "Threshold": threshold, "StateValue": state,
             "ActionsEnabled": True, "AlarmActions": [POLICY], "EvaluationPeriods": 3, "Period": 60}
            for name, op, threshold, state in zip(NAMES, ("GreaterThanThreshold", "LessThanThreshold"), (50, 45), ("OK", "ALARM"))]


class AlarmReviewTests(unittest.TestCase):
    def setUp(self):
        self.selected = m.monitor.scope(*baseline())
        self.alarms = records()
        self.calls = []
        self.running = 2
        self.account = ACCOUNT

    def read(self, svc, op, *args):
        self.calls.append((svc, op))
        self.assertIn((svc, op), m.READS)
        if op == "get-caller-identity":
            return {"Account": self.account}
        if op == "describe-scalable-targets":
            self.assertEqual(args[-1], m.RESOURCE)
            return {"ScalableTargets": [{"ResourceId": m.RESOURCE, "MinCapacity": 2, "MaxCapacity": 4}]}
        if op == "describe-scaling-policies":
            self.assertEqual(args[-1], m.RESOURCE)
            return {"ScalingPolicies": [{"ResourceId": m.RESOURCE, "PolicyName": "project1-cpu-target-tracking",
                    "PolicyType": "TargetTrackingScaling", "PolicyARN": POLICY,
                    "TargetTrackingScalingPolicyConfiguration": {"TargetValue": 50,
                    "PredefinedMetricSpecification": {"PredefinedMetricType": "ECSServiceAverageCPUUtilization"}},
                    "Alarms": [{"AlarmName": n, "AlarmARN": a} for n, a in ARNS.items()]}]}
        if op == "describe-alarms":
            self.assertEqual(args, ("--alarm-names", *NAMES))
            return {"MetricAlarms": self.alarms}
        if op == "describe-services":
            self.assertEqual(args, ("--cluster", self.selected[1], "--services", self.selected[2]))
            return {"services": [{"serviceArn": self.selected[2], "clusterArn": self.selected[1],
                    "status": "ACTIVE", "desiredCount": self.running, "runningCount": self.running,
                    "pendingCount": 0, "deployments": [{}]}]}
        raise AssertionError(op)

    def test_low_at_minimum(self):
        result = m.review(self.read, self.selected)
        self.assertEqual(result["conclusion"], "LOW_ALARM_AT_MINIMUM")
        self.assertEqual(len(self.calls), 5)
        self.assertFalse(result["aws_mutation"])

    def test_high_alarm_requires_review(self):
        self.alarms[0]["StateValue"] = "ALARM"
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "REVIEW_REQUIRED")

    def test_low_alarm_above_minimum_requires_review(self):
        self.running = 3
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "REVIEW_REQUIRED")

    def test_insufficient_data_requires_review(self):
        self.alarms[0]["StateValue"] = "INSUFFICIENT_DATA"
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "REVIEW_REQUIRED")

    def test_both_ok(self):
        self.alarms[1]["StateValue"] = "OK"
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "BOTH_OK")

    def test_wrong_account(self):
        self.account = "000000000000"
        with self.assertRaises(ValueError):
            m.review(self.read, self.selected)
        self.assertEqual(len(self.calls), 1)

    def test_wrong_dimensions(self):
        self.alarms[0]["Dimensions"][0]["Value"] = "unrelated"
        with self.assertRaises(ValueError):
            m.classify(self.alarms, ARNS, POLICY)

    def test_unexpected_action(self):
        self.alarms[0]["AlarmActions"] = ["other"]
        result = m.review(self.read, self.selected)
        self.assertEqual(result["conclusion"], "ACTION_REVIEW_REQUIRED")
        self.assertFalse(result["alarms"]["high"]["action"]["exact_policy_only"])

    def test_disabled_action_requires_review(self):
        self.alarms[1]["ActionsEnabled"] = False
        result = m.review(self.read, self.selected)
        self.assertEqual(result["conclusion"], "ACTION_REVIEW_REQUIRED")
        self.assertFalse(result["alarms"]["low"]["action"]["enabled"])

    def test_same_resource_different_policy_id_requires_review(self):
        self.alarms[0]["AlarmActions"] = [POLICY.replace("scalingPolicy:example", "scalingPolicy:different")]
        result = m.review(self.read, self.selected)
        action = result["alarms"]["high"]["action"]["action_summaries"][0]
        self.assertTrue(action["same_project_resource_name"])
        self.assertTrue(action["same_policy_name"])
        self.assertFalse(action["exact_policy"])
        self.assertEqual(result["conclusion"], "ACTION_REVIEW_REQUIRED")

    def test_extra_action_requires_review(self):
        self.alarms[0]["AlarmActions"] = [POLICY, "extra-action"]
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "ACTION_REVIEW_REQUIRED")

    def test_exact_base_with_createdby_uuid(self):
        for a in self.alarms:
            a["AlarmActions"] = [POLICY + CREATED]
        result = m.review(self.read, self.selected)
        self.assertEqual(result["conclusion"], "LOW_ALARM_AT_MINIMUM")
        self.assertEqual(result["alarms"]["low"]["action"]["action_summaries"][0]["match_kind"],
                         "exact_base_with_createdBy_uuid")

    def test_wrong_base_with_createdby_uuid(self):
        self.alarms[0]["AlarmActions"] = [POLICY.replace("scalingPolicy:example", "scalingPolicy:other") + CREATED]
        self.assertEqual(m.review(self.read, self.selected)["conclusion"], "ACTION_REVIEW_REQUIRED")

    def test_malformed_or_extra_suffix(self):
        for suffix in (":createdBy/not-a-uuid", CREATED + ":extra/unsafe", ":other/12345678-1234-1234-1234-123456789abc"):
            self.assertEqual(m.action_match(POLICY + suffix, POLICY), "mismatch")

    def test_archived_replay(self):
        for a in self.alarms:
            a["AlarmActions"] = [POLICY + CREATED]
        result = m.review(self.read, self.selected)
        result["conclusion"] = "ACTION_REVIEW_REQUIRED"  # simulated original strict comparison
        self.assertEqual(replay.reconcile(result, ACCOUNT), {"high": "exact_base_with_createdBy_uuid",
                                                            "low": "exact_base_with_createdBy_uuid"})

    def test_archived_replay_wrong_base_not_accepted(self):
        for a in self.alarms:
            a["AlarmActions"] = [POLICY + CREATED]
        result = m.review(self.read, self.selected)
        result["conclusion"] = "ACTION_REVIEW_REQUIRED"
        result["alarms"]["high"]["action"]["private_action_arns"] = [POLICY.replace("scalingPolicy:example", "scalingPolicy:other") + CREATED]
        self.assertEqual(replay.reconcile(result, ACCOUNT)["high"], "mismatch")

    def test_duplicate_alarm_direction(self):
        self.alarms[0]["ComparisonOperator"] = self.alarms[1]["ComparisonOperator"]
        with self.assertRaises(ValueError):
            m.classify(self.alarms, ARNS, POLICY)


if __name__ == "__main__":
    unittest.main()
