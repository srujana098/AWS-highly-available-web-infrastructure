"""Offline Stage 7.4/7.5 candidate scope and synthetic event checks only."""
import copy
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("monitor", Path(__file__).with_name("stage7-monitoring-read.py"))
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)
require = monitor.require
REGION = monitor.REGION
ALARM_NAMES = ("project1-healthy-targets-low", "project1-memory-high", "project1-target-5xx")
TOPIC_NAME = "project1-monitoring-alerts"
GROUP_NAME = "/aws/events/project1-deployment-failures"


def design(plan, result):
    account, _, service, _, _, groups, _ = monitor.scope(plan, result)
    require(GROUP_NAME not in groups, "Candidate log group already in saved scope")
    topic_arn = f"arn:aws:sns:{REGION}:{account}:{TOPIC_NAME}"
    alarm_arns = [f"arn:aws:cloudwatch:{REGION}:{account}:alarm:{name}" for name in ALARM_NAMES]
    group_arn = f"arn:aws:logs:{REGION}:{account}:log-group:{GROUP_NAME}"
    return {
        "topic_arn": topic_arn,
        "cloudwatch_publish_statement": {
            "Sid": "Project1AlarmPublish",
            "Effect": "Allow",
            "Principal": {"Service": "cloudwatch.amazonaws.com"},
            "Action": "sns:Publish",
            "Resource": topic_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": alarm_arns},
                          "StringEquals": {"aws:SourceAccount": account}},
        },
        "event_pattern": {
            "source": ["aws.ecs"],
            "detail-type": ["ECS Deployment State Change"],
            "account": [account],
            "region": [REGION],
            "resources": [service],
            "detail": {"eventName": ["SERVICE_DEPLOYMENT_FAILED"]},
        },
        "event_log_target_arn": group_arn,
        "event_log_statement": {
            "Sid": "Project1DeploymentEventWrite",
            "Effect": "Allow",
            "Principal": {"Service": ["events.amazonaws.com", "delivery.logs.amazonaws.com"]},
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": group_arn + ":*",
        },
    }


def literal_pattern_matches(pattern, event):
    """Only the nested object and literal-list subset used in this candidate.
    Not a general EventBridge implementation or a native AWS API test.
    """
    if not isinstance(pattern, dict) or not isinstance(event, dict):
        return False
    for key, expected in pattern.items():
        if key not in event:
            return False
        value = event[key]
        if isinstance(expected, dict):
            if not literal_pattern_matches(expected, value):
                return False
        elif isinstance(expected, list):
            actual = value if isinstance(value, list) else [value]
            if not any(type(a) is str and a in expected for a in actual):
                return False
        else:
            return False
    return True


def fixtures(pattern):
    event = {
        "source": "aws.ecs", "detail-type": "ECS Deployment State Change",
        "account": pattern["account"][0], "region": REGION,
        "resources": list(pattern["resources"]),
        "detail": {"eventName": "SERVICE_DEPLOYMENT_FAILED"},
    }
    require(literal_pattern_matches(pattern, event), "Expected project failure fixture rejected")
    variants = (
        ("source", "aws.ec2"), ("detail-type", "ECS Task State Change"),
        ("account", "000000000000" if event["account"] != "000000000000" else "111111111111"),
        ("region", "ap-south-1"), ("resources", [event["resources"][0] + "-other"]),
        ("detail", {"eventName": "SERVICE_DEPLOYMENT_COMPLETED"}),
        ("detail", {}),
    )
    for key, value in variants:
        other = copy.deepcopy(event)
        other[key] = value
        require(not literal_pattern_matches(pattern, other), "Unexpected synthetic event match")
    return len(variants)


def main():
    require(len(sys.argv) == 2, "Usage: stage7-alert-event-design.py STAGE6_FINAL_AUDIT_DIR")
    plan, result, checksums = monitor.archive.read_archive(
        Path(sys.argv[1]), Path.home() / ".local/share/project1-security")
    proposal = design(plan, result)
    rejected = fixtures(proposal["event_pattern"])
    print(f"Private Stage 6 archive checksums verified: {checksums}")
    print("SNS candidate: one exact topic, CloudWatch only, three exact alarm source ARNs and source account")
    print("EventBridge candidate: exact account, region, project ECS service and deployment-failed event")
    print(f"Offline literal-pattern fixtures: 1 expected match, {rejected} expected rejections: PASS")
    print("Log target candidate: one exact project log group; stream write only")
    print("STAGE 7.4/7.5 OFFLINE DESIGN CHECK PASS. No AWS API calls, notifications, writes or resources.")
    print("Real policies, encryption, cost, recipient, native event match and delivery tests remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive/structure error.",
              file=sys.stderr)
        sys.exit(1)
