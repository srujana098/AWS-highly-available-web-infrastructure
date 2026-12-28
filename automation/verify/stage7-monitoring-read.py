"""Bounded read-only Stage 7 monitoring discovery, not implementation or acceptance."""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


spec = importlib.util.spec_from_file_location("archive", Path(__file__).with_name("stage7-archive-preflight.py"))
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)
require = archive.require
REGION = "us-east-1"
MAX_CALLS = 14
ALLOWED = {("sts", "get-caller-identity"), ("ecs", "describe-clusters"),
           ("ecs", "describe-services"), ("elbv2", "describe-target-health"),
           ("application-autoscaling", "describe-scaling-policies"),
           ("cloudwatch", "describe-alarms"), ("cloudwatch", "get-metric-statistics"),
           ("logs", "describe-log-groups"), ("logs", "describe-log-streams")}


def scope(plan, result):
    archive.inspect(plan, result)
    rows = [r for r in plan["resource_changes"] if r["mode"] == "managed"]
    values = {r["address"]: r["change"]["after"] for r in rows}
    account = plan["variables"]["expected_account_id"]["value"]
    cluster = values["aws_ecs_cluster.app"]["arn"]
    service = f"arn:aws:ecs:{REGION}:{account}:service/project1-container-cluster/project1-secure-apache"
    prefix = f"arn:aws:elasticloadbalancing:{REGION}:{account}:"
    lb, tg = values["aws_lb.app"]["arn"], values["aws_lb_target_group.app"]["arn"]
    require(re.fullmatch(re.escape(prefix) + r"loadbalancer/app/project1-container-web/[0-9a-f]+", lb)
            and re.fullmatch(re.escape(prefix) + r"targetgroup/project1-container-web/[0-9a-f]+", tg),
            "Archived load balancer or target group identity differs")
    groups = {r["change"]["after"]["name"]: r["change"]["after"] for r in rows
              if r["type"] == "aws_cloudwatch_log_group"}
    require(len(groups) == 3 and all("project1" in n and re.fullmatch(r"[A-Za-z0-9_./#-]+", n)
                                    for n in groups), "Unexpected archived log groups")
    app = values["aws_cloudwatch_log_group.app"]["name"]
    require(app in groups, "Archived app log group missing")
    return account, cluster, service, lb, tg, groups, app


class ReadOnly:
    def __init__(self):
        self.calls = 0
        self.env = dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION,
                        AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="1",
                        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")

    def __call__(self, service, op, *args):
        require((service, op) in ALLOWED and self.calls < MAX_CALLS, "Read-only API allowlist or limit")
        self.calls += 1
        command = ["aws", service, op, *args, "--region", REGION, "--output", "json",
                   "--no-cli-pager", "--no-paginate", "--cli-connect-timeout", "10", "--cli-read-timeout", "20"]
        p = subprocess.run(command, env=self.env, capture_output=True, timeout=45)
        require(p.returncode == 0, f"AWS read failed ({service} {op}); no configuration changes made")
        value = json.loads(p.stdout)
        require(isinstance(value, dict), "Unexpected API response")
        return value


def metric(read, namespace, name, dimensions, end, statistic):
    start = end - timedelta(hours=1)
    response = read("cloudwatch", "get-metric-statistics", "--namespace", namespace, "--metric-name", name,
                    "--dimensions", *[f"Name={k},Value={v}" for k, v in dimensions.items()],
                    "--start-time", start.isoformat(), "--end-time", end.isoformat(), "--period", "300",
                    "--statistics", statistic)
    require(response.get("Label") == name, "Unexpected metric label")
    points = response.get("Datapoints", [])
    require(len(points) <= 13, "Unexpected metric result size")
    samples = []
    timestamps = set()
    for obj in points:
        stamp = datetime.fromisoformat(obj["Timestamp"].replace("Z", "+00:00"))
        value = obj[statistic]
        require(start <= stamp < end and stamp not in timestamps and type(value) in (int, float)
                and math.isfinite(value) and value >= 0, "Unexpected metric timestamp or value")
        timestamps.add(stamp)
        samples.append(value)
    recent = bool(timestamps and max(timestamps) >= end - timedelta(minutes=15))
    return {"samples": len(samples), "recent": recent, "minimum": min(samples) if samples else None,
            "maximum": max(samples) if samples else None}


def review(read, selected, now):
    account, cluster, service, lb, tg, groups, app = selected
    require(read("sts", "get-caller-identity").get("Account") == account, "AWS account mismatch")
    clusters = read("ecs", "describe-clusters", "--clusters", cluster, "--include", "SETTINGS")
    require(not clusters.get("failures") and len(clusters.get("clusters", [])) == 1, "Cluster lookup")
    c = clusters["clusters"][0]
    require(c.get("clusterArn") == cluster and c.get("status") == "ACTIVE"
            and any(s.get("name") == "containerInsights" and s.get("value") in {"enabled", "enhanced"}
                    for s in c.get("settings", [])), "Current project cluster/Container Insights differs")
    response = read("ecs", "describe-services", "--cluster", cluster, "--services", service)
    require(not response.get("failures") and len(response.get("services", [])) == 1, "Service lookup")
    s = response["services"][0]
    require(s.get("serviceArn") == service and s.get("clusterArn") == cluster
            and s.get("status") == "ACTIVE" and s.get("pendingCount") == 0
            and s.get("desiredCount") == s.get("runningCount") and s.get("runningCount") in (2, 3, 4)
            and len(s.get("deployments", [])) == 1
            and {item.get("targetGroupArn") for item in s.get("loadBalancers", [])} == {tg},
            "Service not in expected stable project scope")
    targets = read("elbv2", "describe-target-health", "--target-group-arn", tg)["TargetHealthDescriptions"]
    require(len(targets) == s["runningCount"] and all(t["TargetHealth"]["State"] == "healthy" for t in targets),
            "Target count or health differs")
    resource = "service/project1-container-cluster/project1-secure-apache"
    pol = read("application-autoscaling", "describe-scaling-policies", "--service-namespace", "ecs",
               "--scalable-dimension", "ecs:service:DesiredCount", "--resource-id", resource)
    require(not pol.get("NextToken") and len(pol.get("ScalingPolicies", [])) == 1, "Scaling policy scope")
    policy = pol["ScalingPolicies"][0]
    require(policy.get("ResourceId") == resource and policy.get("PolicyType") == "TargetTrackingScaling"
            and policy.get("ScalableDimension") == "ecs:service:DesiredCount", "Scaling policy identity differs")
    alarm_map = {a["AlarmName"]: a["AlarmARN"] for a in policy.get("Alarms", [])}
    alarm_prefix = f"arn:aws:cloudwatch:{REGION}:{account}:alarm:"
    require(len(alarm_map) == 2 and all(arn == alarm_prefix + name and len(name) <= 255 for name, arn in alarm_map.items()),
            "Expected exactly two project target-tracking alarm identities")
    alarms = read("cloudwatch", "describe-alarms", "--alarm-names", *sorted(alarm_map))
    records = alarms.get("MetricAlarms", [])
    require(not alarms.get("NextToken") and not alarms.get("CompositeAlarms") and len(records) == 2
            and {a["AlarmName"]: a["AlarmArn"] for a in records} == alarm_map,
            "Generated alarm lookup mismatch")
    alarm_states = sorted(a["StateValue"] for a in records)
    require(all(state in {"OK", "ALARM", "INSUFFICIENT_DATA"} for state in alarm_states), "Unknown alarm state")
    end = (now - timedelta(minutes=5)).replace(second=0, microsecond=0)
    end -= timedelta(minutes=end.minute % 5)
    ecs = {"ClusterName": "project1-container-cluster", "ServiceName": "project1-secure-apache"}
    elb = {"LoadBalancer": lb.split(":loadbalancer/")[1], "TargetGroup": tg.split(":")[5]}
    metrics = {name: metric(read, ns, name, dims, end, stat) for ns, name, dims, stat in (
        ("AWS/ECS", "CPUUtilization", ecs, "Average"), ("AWS/ECS", "MemoryUtilization", ecs, "Average"),
        ("ECS/ContainerInsights", "RunningTaskCount", ecs, "Average"),
        ("AWS/ApplicationELB", "HealthyHostCount", elb, "Minimum"))}
    logs = []
    for name, archived in sorted(groups.items()):
        response = read("logs", "describe-log-groups", "--log-group-name-prefix", name, "--limit", "2")
        matching = [g for g in response.get("logGroups", []) if g.get("logGroupName") == name]
        require(not response.get("nextToken") and len(matching) == 1, "Exact log group lookup incomplete")
        g = matching[0]
        require(g.get("retentionInDays") == archived.get("retention_in_days"), "Project log retention differs")
        logs.append({"name": name, "retention_days": g.get("retentionInDays")})
    streams = read("logs", "describe-log-streams", "--log-group-name", app, "--order-by", "LastEventTime",
                   "--descending", "--limit", "5").get("logStreams", [])
    recent_log = any(isinstance(v.get("lastEventTimestamp"), int)
                     and (now - timedelta(hours=24)).timestamp() * 1000 <= v["lastEventTimestamp"] <= now.timestamp() * 1000
                     for v in streams)
    return {"live_service_healthy": True, "tasks": s["runningCount"], "generated_alarm_states": alarm_states,
            "metrics": metrics, "log_groups": logs, "recent_application_log_metadata": recent_log,
            "ready_for_review": all(v["recent"] for v in metrics.values()) and recent_log,
            "new_aws_mutations": False, "formal_acceptance": False}


def main():
    require(len(sys.argv) == 2, "Usage: stage7-monitoring-read.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, _ = archive.read_archive(Path(sys.argv[1]), root)
    selected = scope(plan, result)
    print("Archive and exact Project 1 monitoring scope: PASS")
    print("Up to 14 single-attempt AWS API reads, including four GetMetricStatistics calls.")
    print("AWS API usage may be metered. No new resources, notifications, log contents, Cost Explorer or Terraform calls.")
    require(input("Type READ-STAGE7 to approve this bounded read-only check: ").strip() == "READ-STAGE7",
            "Owner did not approve AWS reads")
    reader = ReadOnly()
    report = review(reader, selected, datetime.now(timezone.utc))
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage7-monitoring-read-", dir=root))
    report["api_reads"] = reader.calls
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Private evidence directory:", out)
    print(f"Current ECS service and healthy targets: {report['tasks']}; Container Insights enabled: PASS")
    print("Generated scaling alarm states:", ", ".join(report["generated_alarm_states"]))
    for name, result in report["metrics"].items():
        print(f"{name}: {result['samples']} samples; recent={'yes' if result['recent'] else 'no'}")
    print(f"Exact project log groups: {len(report['log_groups'])}; recent app-log metadata: {report['recent_application_log_metadata']}")
    print(f"AWS reads: {reader.calls}; AWS changes: none")
    if not report["ready_for_review"]:
        raise ValueError("Missing recent metric or log metadata; review needed, not a pass")
    print("STAGE 7.2 BOUNDED MONITORING DISCOVERY PASS. No live implementation or formal acceptance.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Read or evidence error; keep details private.",
              file=sys.stderr)
        sys.exit(1)
