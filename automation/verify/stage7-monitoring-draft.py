"""Build real isolated Terraform JSON for four monitoring resources and validate only."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("alerts", Path(__file__).with_name("stage7-alert-event-design.py"))
alerts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(alerts)
require = alerts.require
REGION = alerts.REGION
PROVIDER_VERSION = "6.75.0"
PROJECT = "secure-container-infrastructure"


def configuration(plan, result):
    proposal = alerts.design(plan, result)
    account, _, _, lb, tg, _, _ = alerts.monitor.scope(plan, result)
    ecs = {"ClusterName": "project1-container-cluster", "ServiceName": "project1-secure-apache"}
    load = {"LoadBalancer": lb.split(":loadbalancer/")[1]}
    target = {**load, "TargetGroup": tg.split(":")[5]}
    alarms = {}
    for address, name, ns, metric, dims, stat, op, threshold, period, samples, n, missing in (
        ("stage7_healthy_targets", alerts.ALARM_NAMES[0], "AWS/ApplicationELB", "HealthyHostCount",
         target, "Minimum", "LessThanThreshold", 2, 60, 2, 3, "breaching"),
        ("stage7_memory", alerts.ALARM_NAMES[1], "AWS/ECS", "MemoryUtilization",
         ecs, "Average", "GreaterThanOrEqualToThreshold", 80, 300, 3, 3, "missing"),
        ("stage7_target_5xx", alerts.ALARM_NAMES[2], "AWS/ApplicationELB", "HTTPCode_Target_5XX_Count",
         target, "Sum", "GreaterThanOrEqualToThreshold", 5, 300, 2, 3, "notBreaching"),
    ):
        alarms[address] = {
            "alarm_name": name, "alarm_description": "Project 1 candidate operational monitoring",
            "namespace": ns, "metric_name": metric, "dimensions": dims, "statistic": stat,
            "comparison_operator": op, "threshold": threshold, "period": period,
            "datapoints_to_alarm": samples, "evaluation_periods": n, "treat_missing_data": missing,
            # Draft only: real actions require separate approval and a confirmed topic/subscription.
            "actions_enabled": False, "alarm_actions": [proposal["topic_arn"]],
            "ok_actions": [], "insufficient_data_actions": [],
            "tags": {"Project": PROJECT, "ManagedBy": "Terraform"},
        }

    widgets = []
    for i, (title, ns, metric, dims, stat) in enumerate((
        ("CPU utilization", "AWS/ECS", "CPUUtilization", ecs, "Average"),
        ("Memory utilization", "AWS/ECS", "MemoryUtilization", ecs, "Average"),
        ("Running task count", "ECS/ContainerInsights", "RunningTaskCount", ecs, "Average"),
        ("Healthy targets", "AWS/ApplicationELB", "HealthyHostCount", target, "Minimum"),
        ("Target HTTP 5xx", "AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", target, "Sum"),
        ("Load balancer HTTP 5xx", "AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", load, "Sum"),
    )):
        metric_array = [ns, metric]
        for key, value in dims.items():
            metric_array.extend([key, value])
        widgets.append({"type": "metric", "x": (i % 2) * 12, "y": (i // 2) * 6,
                        "width": 12, "height": 6, "properties": {
                            "title": title, "region": REGION, "view": "timeSeries",
                            "stat": stat, "period": 300, "metrics": [metric_array]}})
    return {
        "terraform": {"required_version": ">= 1.17.2, < 1.18.0",
                      "required_providers": {"aws": {"source": "hashicorp/aws", "version": "= " + PROVIDER_VERSION}}},
        "provider": {"aws": {"region": REGION, "allowed_account_ids": [account]}},
        "resource": {"aws_cloudwatch_metric_alarm": alarms,
                     "aws_cloudwatch_dashboard": {"stage7_project": {
                         "dashboard_name": "project1-monitoring-dashboard",
                         "dashboard_body": json.dumps({"widgets": widgets}, separators=(",", ":"))}}},
    }


def validate_shape(config):
    require(set(config) == {"terraform", "provider", "resource"}
            and "backend" not in config["terraform"], "Draft must have no configured backend")
    resources = config["resource"]
    require(set(resources) == {"aws_cloudwatch_metric_alarm", "aws_cloudwatch_dashboard"}
            and set(resources["aws_cloudwatch_metric_alarm"]) == {
                "stage7_healthy_targets", "stage7_memory", "stage7_target_5xx"}
            and set(resources["aws_cloudwatch_dashboard"]) == {"stage7_project"},
            "Unexpected monitoring resource scope")
    alarms = resources["aws_cloudwatch_metric_alarm"]
    require({a["alarm_name"] for a in alarms.values()} == set(alerts.ALARM_NAMES)
            and all(a["actions_enabled"] is False and a["metric_name"] != "CPUUtilization"
                    and len(a["alarm_actions"]) == 1 and not a["ok_actions"]
                    and not a["insufficient_data_actions"] for a in alarms.values()),
            "Unexpected or enabled alarm action")
    widgets = json.loads(resources["aws_cloudwatch_dashboard"]["stage7_project"]["dashboard_body"])["widgets"]
    require(len(widgets) == 6 and all(w["properties"]["region"] == REGION for w in widgets),
            "Unexpected dashboard widget scope")


def isolated_env(scratch, mirror):
    # Explicit filesystem mirror only; exclude inherited CLI flags, AWS credentials and config.
    cli = scratch / "terraform-cli.tfrc"
    cli.write_text("disable_checkpoint = true\nprovider_installation {\n"
                   "  filesystem_mirror {\n    path = " + json.dumps(str(mirror)) +
                   '\n    include = ["registry.terraform.io/hashicorp/aws"]\n  }\n}\n')
    empty = scratch / "empty-aws-config"
    empty.touch()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AWS_", "TF_", "TERRAFORM_", "CHECKPOINT_")) and k != "HOME"}
    env.update(HOME=str(scratch), TF_CLI_CONFIG_FILE=str(cli), TF_IN_AUTOMATION="1",
               CHECKPOINT_DISABLE="1", AWS_EC2_METADATA_DISABLED="true",
               AWS_SHARED_CREDENTIALS_FILE=str(empty), AWS_CONFIG_FILE=str(empty),
               AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION)
    return env


def local_validate(config, workload, root, *, shape_check=validate_shape,
                   evidence_prefix="stage7-monitoring-draft-", report_fields=None):
    shape_check(config)
    if report_fields is None:
        report_fields = {"alarms": 3, "dashboards": 1, "widgets": 6, "actions_enabled": False}
    lock = workload / ".terraform.lock.hcl"
    mirror = workload / ".terraform" / "providers"
    require(lock.is_file() and not lock.is_symlink() and mirror.is_dir(), "Pinned local provider/lock unavailable")
    require(re.search(r'provider "registry\.terraform\.io/hashicorp/aws"\s*\{\s*version\s*=\s*"6\.75\.0"',
                      lock.read_text()), "Expected pinned AWS provider lock not found")
    binary = shutil.which("terraform")
    require(binary is not None, "Terraform executable unavailable")
    os.umask(0o077)
    evidence = Path(tempfile.mkdtemp(prefix=evidence_prefix, dir=root))
    print("Private validation evidence directory:", evidence, flush=True)
    with tempfile.TemporaryDirectory(prefix="stage7-validation-scratch-", dir=root) as tmp:
        scratch = Path(tmp)
        raw = (json.dumps(config, indent=2) + "\n").encode()
        (scratch / "monitoring.tf.json").write_bytes(raw)
        shutil.copyfile(lock, scratch / ".terraform.lock.hcl")
        env = isolated_env(scratch, mirror.resolve())

        def run(label, args, timeout):
            require(tuple(args) in (("version", "-json"),
                    ("init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"),
                    ("validate", "-json")), "Unexpected Terraform command")
            p = subprocess.run([binary, *args], cwd=scratch, env=env, capture_output=True, timeout=timeout)
            (evidence / (label + ".stdout")).write_bytes(p.stdout)
            (evidence / (label + ".stderr")).write_bytes(p.stderr)
            require(p.returncode == 0, "Isolated Terraform " + label + " failed; keep evidence private")
            return p.stdout

        versions = json.loads(run("version", ["version", "-json"], 40))
        version, platform = versions["terraform_version"], versions["platform"]
        require(isinstance(version, str) and re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)", version)
                and isinstance(platform, str) and re.fullmatch(r"[a-z0-9]+_[a-z0-9]+", platform),
                "Unexpected Terraform version/platform")
        cached = mirror / "registry.terraform.io" / "hashicorp" / "aws" / PROVIDER_VERSION / platform
        require(cached.is_dir() and any(p.is_file() for p in cached.glob("terraform-provider-aws_v6.75.0*")),
                "Exact local AWS provider binary not found; no registry fallback")
        run("init", ["init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"], 180)
        validation = json.loads(run("validate", ["validate", "-json"], 120))
        require(validation.get("valid") is True and validation.get("error_count") == 0
                and type(validation.get("warning_count")) is int, "Terraform validation returned an invalid result")
        report = {"terraform_version": version, "provider_version": PROVIDER_VERSION,
                  "draft_sha256": hashlib.sha256(raw).hexdigest(), **report_fields, "valid": True,
                  "warning_count": validation["warning_count"], "real_plan": False, "aws_mutations": False,
                  "formal_acceptance": False}
        (evidence / "results.json").write_text(json.dumps(report, indent=2) + "\n")
        files = sorted(evidence.iterdir())
        (evidence / "checksums.txt").write_text("".join(
            hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in files))
    return report


def main():
    require(len(sys.argv) == 2, "Usage: stage7-monitoring-draft.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, n = alerts.monitor.archive.read_archive(Path(sys.argv[1]), root)
    config = configuration(plan, result)
    print(f"Archive checksums verified: {n}; exact project metric dimensions: PASS", flush=True)
    print("Isolated real Terraform draft: three operational alarms, one dashboard/six widgets; actions disabled.", flush=True)
    print("Local provider mirror only; init -backend=false and validate. No plan, apply or configured AWS credentials.", flush=True)
    workload = Path(__file__).resolve().parents[1] / "terraform" / "workload"
    report = local_validate(config, workload, root)
    print("Terraform version:", report["terraform_version"], "; AWS provider:", report["provider_version"])
    print("Real isolated Terraform schema validation: PASS; warnings:", report["warning_count"])
    print("STAGE 7.3b INDEPENDENT MONITORING DRAFT VALIDATION PASS. No active Terraform or AWS configuration changes.")
    print("Temporary draft removed; actual configuration, SNS policy/subscription, costs, real plan and deployment pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive or local validation error.",
              file=sys.stderr)
        sys.exit(1)
