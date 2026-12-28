from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from test_stage7_archive import fixture


path = Path(__file__).resolve().parents[1] / "verify/stage7-monitoring-read.py"
spec = importlib.util.spec_from_file_location("monitoring_read", path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
NOW = datetime(2026, 12, 28, 10, 30, tzinfo=timezone.utc)
ACCOUNT = "123456789012"
LB = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/project1-container-web/1111111111111111"
TG = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/project1-container-web/2222222222222222"


def baseline():
    plan, result = fixture()
    plan["resource_changes"][2]["change"]["after"]["retention_in_days"] = 365
    for i, (address, after) in enumerate((
        ("aws_lb.app", {"arn": LB}), ("aws_lb_target_group.app", {"arn": TG}),
        ("aws_cloudwatch_log_group.waf", {"name": "aws-waf-logs-project1", "retention_in_days": 365}),
        ("aws_cloudwatch_log_group.flow", {"name": "/project1/flow", "retention_in_days": 365}),
    ), start=4):
        plan["resource_changes"][i] = {"address": address, "type": address.split(".")[0], "mode": "managed",
                                        "change": {"after": after, "actions": ["no-op"]}}
    return plan, result


class Fake:
    def __init__(self, selected):
        self.account, self.cluster, self.service, self.lb, self.tg, self.groups, self.app = selected
        self.calls = []
        self.wrong_account = False
        self.no_metric = False
        self.wrong_alarm = False
        self.wrong_retention = False
        self.missing_log = False

    def __call__(self, svc, op, *args):
        self.calls.append((svc, op, args))
        assert (svc, op) in m.ALLOWED
        if op == "get-caller-identity":
            return {"Account": "000000000000" if self.wrong_account else self.account}
        if op == "describe-clusters":
            assert args == ("--clusters", self.cluster, "--include", "SETTINGS")
            return {"clusters": [{"clusterArn": self.cluster, "status": "ACTIVE",
                  "settings": [{"name": "containerInsights", "value": "enabled"}]}]}
        if op == "describe-services":
            assert args == ("--cluster", self.cluster, "--services", self.service)
            return {"services": [{"serviceArn": self.service, "clusterArn": self.cluster, "status": "ACTIVE",
                    "pendingCount": 0, "desiredCount": 2, "runningCount": 2, "deployments": [{}],
                    "loadBalancers": [{"targetGroupArn": self.tg}]}]}
        if op == "describe-target-health":
            assert args == ("--target-group-arn", self.tg)
            return {"TargetHealthDescriptions": [{"TargetHealth": {"State": "healthy"}}] * 2}
        names = ["project1-test-high", "project1-test-low"]
        arns = [f"arn:aws:cloudwatch:us-east-1:{self.account}:alarm:{name}" for name in names]
        if op == "describe-scaling-policies":
            assert args[-1] == "service/project1-container-cluster/project1-secure-apache"
            return {"ScalingPolicies": [{"ResourceId": args[-1], "PolicyType": "TargetTrackingScaling",
                    "ScalableDimension": "ecs:service:DesiredCount",
                    "Alarms": [{"AlarmName": n, "AlarmARN": a} for n, a in zip(names, arns)]}]}
        if op == "describe-alarms":
            assert args == ("--alarm-names", *names)
            if self.wrong_alarm:
                arns[0] += "wrong"
            return {"MetricAlarms": [{"AlarmName": n, "AlarmArn": a, "StateValue": "OK"}
                                     for n, a in zip(names, arns)]}
        if op == "get-metric-statistics":
            metric = args[args.index("--metric-name") + 1]
            start = args.index("--dimensions") + 1
            dims = set(args[start:args.index("--start-time")])
            expected = ({"Name=LoadBalancer,Value=" + self.lb.split(":loadbalancer/")[1],
                         "Name=TargetGroup,Value=" + self.tg.split(":")[5]} if metric == "HealthyHostCount"
                        else {"Name=ClusterName,Value=project1-container-cluster", "Name=ServiceName,Value=project1-secure-apache"})
            assert dims == expected
            return {"Label": metric, "Datapoints": [] if self.no_metric else [{"Timestamp": (NOW - timedelta(minutes=10)).isoformat(), args[-1]: 2.0}]}
        if op == "describe-log-groups":
            name = args[1]
            assert name in self.groups
            return {"logGroups": [{"logGroupName": name, "retentionInDays": 1 if self.wrong_retention else 365}]}
        if op == "describe-log-streams":
            assert args[1] == self.app
            return {"logStreams": [] if self.missing_log else [{"lastEventTimestamp": int(NOW.timestamp() * 1000)}]}
        raise AssertionError("Unexpected call")


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.result = baseline()
        self.selected = m.scope(self.plan, self.result)
        self.fake = Fake(self.selected)

    def test_success_exact_scoped_calls(self):
        report = m.review(self.fake, self.selected, NOW)
        self.assertEqual(len(self.fake.calls), m.MAX_CALLS)
        self.assertTrue(report["ready_for_review"])
        self.assertFalse(report["formal_acceptance"])
        self.assertFalse(report["new_aws_mutations"])

    def test_wrong_account_stops_before_other_reads(self):
        self.fake.wrong_account = True
        with self.assertRaises(ValueError):
            m.review(self.fake, self.selected, NOW)
        self.assertEqual(len(self.fake.calls), 1)

    def test_wrong_target_identity(self):
        self.plan["resource_changes"][5]["change"]["after"]["arn"] = TG.replace("project1-container-web", "other")
        with self.assertRaises(ValueError):
            m.scope(self.plan, self.result)

    def test_missing_metrics_is_not_pass(self):
        self.fake.no_metric = True
        result = m.review(self.fake, self.selected, NOW)
        self.assertFalse(result["ready_for_review"])
        self.assertEqual(result["metrics"]["CPUUtilization"]["samples"], 0)

    def test_unexpected_alarm_identity(self):
        self.fake.wrong_alarm = True
        with self.assertRaises(ValueError):
            m.review(self.fake, self.selected, NOW)

    def test_retention_mismatch(self):
        self.fake.wrong_retention = True
        with self.assertRaises(ValueError):
            m.review(self.fake, self.selected, NOW)

    def test_missing_recent_log_metadata(self):
        self.fake.missing_log = True
        self.assertFalse(m.review(self.fake, self.selected, NOW)["ready_for_review"])

    def test_refuses_mutation_and_excess_calls(self):
        read = m.ReadOnly()
        with patch.object(m.subprocess, "run") as proc:
            with self.assertRaises(ValueError):
                read("ecs", "update-service")
            read.calls = m.MAX_CALLS
            with self.assertRaises(ValueError):
                read("sts", "get-caller-identity")
            proc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
