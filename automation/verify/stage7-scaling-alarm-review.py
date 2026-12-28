"""Classify existing Project 1 target-tracking alarms; never edit their state."""
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
import tempfile


spec = importlib.util.spec_from_file_location("monitor", Path(__file__).with_name("stage7-monitoring-read.py"))
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)
require = monitor.require
RESOURCE = "service/project1-container-cluster/project1-secure-apache"
DIMENSIONS = {"ClusterName": "project1-container-cluster", "ServiceName": "project1-secure-apache"}
READS = {("sts", "get-caller-identity"), ("ecs", "describe-services"),
         ("application-autoscaling", "describe-scalable-targets"),
         ("application-autoscaling", "describe-scaling-policies"), ("cloudwatch", "describe-alarms")}


def classify(records, alarm_map, policy_arn):
    require(len(records) == 2 and {a["AlarmName"]: a["AlarmArn"] for a in records} == alarm_map,
            "Expected two exact generated alarm records")
    result = {}
    for a in records:
        op = a.get("ComparisonOperator")
        kind = {"GreaterThanThreshold": "high", "GreaterThanOrEqualToThreshold": "high",
                "LessThanThreshold": "low", "LessThanOrEqualToThreshold": "low"}.get(op)
        require(kind and kind not in result, "Expected one high and one low alarm")
        require(a.get("Namespace") == "AWS/ECS" and a.get("MetricName") == "CPUUtilization"
                and {d["Name"]: d["Value"] for d in a.get("Dimensions", [])} == DIMENSIONS,
                "Generated alarm metric identity differs; review required")
        require(a.get("ActionsEnabled") is True and policy_arn in a.get("AlarmActions", []),
                "Generated alarm action differs or disabled")
        threshold = a.get("Threshold")
        state = a.get("StateValue")
        require(type(threshold) in (int, float) and math.isfinite(threshold) and threshold >= 0
                and state in {"OK", "ALARM", "INSUFFICIENT_DATA"}, "Unexpected alarm state/threshold")
        result[kind] = {"name": a["AlarmName"], "state": state, "threshold": threshold,
                        "comparison": op, "evaluation_periods": a.get("EvaluationPeriods"),
                        "period_seconds": a.get("Period")}
    return result


def review(read, selected):
    account, cluster, service, *_ = selected
    require(read("sts", "get-caller-identity").get("Account") == account, "AWS account mismatch")
    args = ("--service-namespace", "ecs", "--scalable-dimension", "ecs:service:DesiredCount")
    t = read("application-autoscaling", "describe-scalable-targets", *args, "--resource-ids", RESOURCE)
    require(not t.get("NextToken") and len(t.get("ScalableTargets", [])) == 1, "Scaling target lookup mismatch")
    target = t["ScalableTargets"][0]
    require(target.get("ResourceId") == RESOURCE and target.get("MinCapacity") == 2
            and target.get("MaxCapacity") == 4, "Live capacity range differs")
    p = read("application-autoscaling", "describe-scaling-policies", *args, "--resource-id", RESOURCE)
    require(not p.get("NextToken") and len(p.get("ScalingPolicies", [])) == 1, "Scaling policy lookup mismatch")
    policy = p["ScalingPolicies"][0]
    config = policy["TargetTrackingScalingPolicyConfiguration"]
    require(policy.get("ResourceId") == RESOURCE and policy.get("PolicyName") == "project1-cpu-target-tracking"
            and policy.get("PolicyType") == "TargetTrackingScaling" and config.get("TargetValue") == 50
            and config.get("PredefinedMetricSpecification", {}).get("PredefinedMetricType") == "ECSServiceAverageCPUUtilization"
            and not config.get("DisableScaleIn", False), "CPU target-tracking policy differs")
    policy_arn = policy["PolicyARN"]
    require(policy_arn.startswith(f"arn:aws:autoscaling:us-east-1:{account}:scalingPolicy:")
            and f":resource/ecs/{RESOURCE}:policyName/project1-cpu-target-tracking" in policy_arn,
            "Scaling policy ARN differs")
    alarm_map = {a["AlarmName"]: a["AlarmARN"] for a in policy.get("Alarms", [])}
    require(len(alarm_map) == 2 and all(arn == f"arn:aws:cloudwatch:us-east-1:{account}:alarm:{name}"
                                      for name, arn in alarm_map.items()), "Alarm scope differs")
    a = read("cloudwatch", "describe-alarms", "--alarm-names", *sorted(alarm_map))
    require(not a.get("NextToken") and not a.get("CompositeAlarms"), "Unexpected extra alarm results")
    alarms = classify(a["MetricAlarms"], alarm_map, policy_arn)
    response = read("ecs", "describe-services", "--cluster", cluster, "--services", service)
    require(not response.get("failures") and len(response.get("services", [])) == 1, "Service lookup failed")
    s = response["services"][0]
    require(s.get("serviceArn") == service and s.get("clusterArn") == cluster and s.get("status") == "ACTIVE"
            and s.get("desiredCount") == s.get("runningCount") and s.get("pendingCount") == 0
            and len(s.get("deployments", [])) == 1 and s.get("runningCount") in (2, 3, 4), "Service not stable")
    low_at_minimum = (alarms["low"]["state"] == "ALARM" and alarms["high"]["state"] == "OK"
                     and s["desiredCount"] == target["MinCapacity"])
    no_active_alarm = all(x["state"] == "OK" for x in alarms.values())
    conclusion = ("LOW_ALARM_AT_MINIMUM" if low_at_minimum else "BOTH_OK" if no_active_alarm else "REVIEW_REQUIRED")
    return {"alarms": alarms, "desired": s["desiredCount"], "running": s["runningCount"],
            "capacity_min": 2, "capacity_max": 4, "cpu_target_percent": 50,
            "conclusion": conclusion, "aws_mutation": False, "formal_acceptance": False}


def main():
    require(len(sys.argv) == 2, "Usage: stage7-scaling-alarm-review.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, _ = monitor.archive.read_archive(Path(sys.argv[1]), root)
    selected = monitor.scope(plan, result)
    print("Existing project scaling alarm review; at most five read-only AWS API calls, may be metered.")
    require(input("Type REVIEW-STAGE7-ALARMS to approve: ").strip() == "REVIEW-STAGE7-ALARMS", "Owner did not approve")
    reader = monitor.ReadOnly()
    # Extend this local helper's allowed reads only for the exact scaling target lookup.
    monitor.ALLOWED = READS
    monitor.MAX_CALLS = 5
    result = review(reader, selected)
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage7-scaling-alarms-", dir=root))
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Private evidence directory:", out)
    for kind in ("high", "low"):
        a = result["alarms"][kind]
        print(f"Generated CPU {kind} alarm: {a['state']}; threshold={a['threshold']}%")
    print(f"Desired/running: {result['desired']}/{result['running']}; minimum=2, maximum=4; CPU target=50%")
    print("Classification:", result["conclusion"])
    print(f"AWS reads: {reader.calls}; AWS modifications: none")
    require(result["conclusion"] != "REVIEW_REQUIRED", "Alarm state needs further review; do not edit AWS-managed alarms")
    print("STAGE 7.3 EXISTING SCALING ALARM REVIEW PASS. New monitoring design and approval pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, EOFError, monitor.subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Read/evidence error; keep details private.", file=sys.stderr)
        sys.exit(1)
