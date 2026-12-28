import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_stage7_monitoring import baseline, ACCOUNT, LB, TG

spec = importlib.util.spec_from_file_location(
    "draft", Path(__file__).resolve().parents[1] / "verify/stage7-monitoring-draft.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class MonitoringDraftTests(unittest.TestCase):
    def setUp(self):
        self.config = m.configuration(*baseline())
        self.alarms = self.config["resource"]["aws_cloudwatch_metric_alarm"]
        self.widgets = json.loads(self.config["resource"]["aws_cloudwatch_dashboard"]["stage7_project"]["dashboard_body"])["widgets"]

    def test_exact_resource_inventory(self):
        m.validate_shape(self.config)
        self.assertEqual(set(self.config["resource"]), {"aws_cloudwatch_metric_alarm", "aws_cloudwatch_dashboard"})
        self.assertNotIn("backend", self.config["terraform"])
        self.assertEqual(self.config["provider"]["aws"]["allowed_account_ids"], [ACCOUNT])
        self.assertEqual(self.config["terraform"]["required_providers"]["aws"]["version"], "= 6.75.0")

    def test_thresholds(self):
        for key, values in (
            ("stage7_healthy_targets", (2, 60, 2, 3, "breaching", "LessThanThreshold")),
            ("stage7_memory", (80, 300, 3, 3, "missing", "GreaterThanOrEqualToThreshold")),
            ("stage7_target_5xx", (5, 300, 2, 3, "notBreaching", "GreaterThanOrEqualToThreshold")),
        ):
            alarm = self.alarms[key]
            self.assertEqual(tuple(alarm[k] for k in ("threshold", "period", "datapoints_to_alarm",
                             "evaluation_periods", "treat_missing_data", "comparison_operator")), values)

    def test_metric_dimensions_and_no_cpu_alarm(self):
        target = {"LoadBalancer": LB.split(":loadbalancer/")[1], "TargetGroup": TG.split(":")[5]}
        self.assertEqual(self.alarms["stage7_healthy_targets"]["dimensions"], target)
        self.assertEqual(self.alarms["stage7_target_5xx"]["dimensions"], target)
        self.assertEqual(self.alarms["stage7_memory"]["dimensions"], {
            "ClusterName": "project1-container-cluster", "ServiceName": "project1-secure-apache"})
        self.assertNotIn("CPUUtilization", {a["metric_name"] for a in self.alarms.values()})

    def test_exact_sns_candidate_actions_disabled(self):
        for alarm in self.alarms.values():
            self.assertFalse(alarm["actions_enabled"])
            self.assertEqual(alarm["alarm_actions"], [f"arn:aws:sns:us-east-1:{ACCOUNT}:project1-monitoring-alerts"])
            self.assertEqual(alarm["ok_actions"], [])
            self.assertEqual(alarm["insufficient_data_actions"], [])

    def test_dashboard_widget_dimensions(self):
        self.assertEqual(len(self.widgets), 6)
        lb_widget = self.widgets[-1]["properties"]["metrics"][0]
        self.assertEqual(lb_widget, ["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count",
                                     "LoadBalancer", LB.split(":loadbalancer/")[1]])
        target_widget = self.widgets[-2]["properties"]["metrics"][0]
        self.assertIn("TargetGroup", target_widget)
        self.assertEqual(self.widgets[2]["properties"]["metrics"][0][:2], ["ECS/ContainerInsights", "RunningTaskCount"])

    def test_reject_enabled_actions_and_other_resources(self):
        for field in ("enabled", "resource", "backend"):
            config = copy.deepcopy(self.config)
            if field == "enabled":
                config["resource"]["aws_cloudwatch_metric_alarm"]["stage7_memory"]["actions_enabled"] = True
            elif field == "resource":
                config["resource"]["aws_sns_topic"] = {"bad": {}}
            else:
                config["terraform"]["backend"] = {"s3": {}}
            with self.assertRaises(ValueError):
                m.validate_shape(config)

    def test_isolated_provider_and_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with patch.dict(os.environ, {"AWS_ACCESS_KEY_ID": "synthetic", "AWS_PROFILE": "other",
                                         "TF_CLI_ARGS_plan": "unexpected", "TF_DATA_DIR": "other"}):
                env = m.isolated_env(folder, folder / "mirror")
            for key in ("AWS_ACCESS_KEY_ID", "AWS_PROFILE", "TF_CLI_ARGS_plan", "TF_DATA_DIR"):
                self.assertNotIn(key, env)
            self.assertEqual(env["AWS_EC2_METADATA_DISABLED"], "true")
            cli = Path(env["TF_CLI_CONFIG_FILE"]).read_text()
            self.assertIn("filesystem_mirror", cli)
            self.assertNotIn("direct {", cli)

    def test_local_validate_only_three_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workload = root / "workload"
            provider = workload / ".terraform/providers/registry.terraform.io/hashicorp/aws/6.75.0/linux_amd64"
            provider.mkdir(parents=True)
            (provider / "terraform-provider-aws_v6.75.0").touch()
            (workload / ".terraform.lock.hcl").write_text('provider "registry.terraform.io/hashicorp/aws" {\n  version = "6.75.0"\n}\n')
            outputs = iter([b'{"terraform_version":"1.17.2","platform":"linux_amd64"}',
                            b"init successful", b'{"valid":true,"error_count":0,"warning_count":0}'])
            class Result:
                returncode = 0
                stderr = b""
                def __init__(self):
                    self.stdout = next(outputs)
            with patch.object(m.shutil, "which", return_value="/mock/terraform"), patch.object(
                    m.subprocess, "run", side_effect=lambda *a, **k: Result()) as run:
                report = m.local_validate(self.config, workload, root)
            self.assertTrue(report["valid"])
            self.assertFalse(report["aws_mutations"])
            self.assertEqual([c.args[0][1] for c in run.call_args_list], ["version", "init", "validate"])
            self.assertIn("-backend=false", run.call_args_list[1].args[0])
            self.assertFalse(list(root.glob("stage7-validation-scratch-*")))


if __name__ == "__main__":
    unittest.main()
