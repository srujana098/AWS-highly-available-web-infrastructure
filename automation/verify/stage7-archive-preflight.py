"""Stage 7 offline scope preparation using the archived Stage 6 final audit.

No AWS CLI, Terraform, network requests, writes, or live acceptance.
"""
import hashlib
import json
from pathlib import Path
import re
import sys


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_archive(folder, root):
    root = root.resolve(strict=True)
    require(folder.is_dir() and not folder.is_symlink(), "Invalid evidence directory")
    folder = folder.resolve(strict=True)
    require(folder.parent == root and folder.name.startswith("stage6-final-audit-"),
            "Expected a private Stage 6 final-audit directory")
    entries = list(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in entries),
            "Unexpected evidence file type")
    manifest = folder / "checksums.txt"
    require(manifest.is_file(), "Missing checksum manifest")
    listed = set()
    for line in manifest.read_text().splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", digest)
                and re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                and name not in {".", "..", "checksums.txt"} and name not in listed,
                "Invalid or duplicate checksum entry")
        path = folder / name
        require(path.is_file() and not path.is_symlink(), "Missing evidence file")
        with path.open("rb") as handle:
            actual = hashlib.file_digest(handle, "sha256").hexdigest()
        require(actual == digest, "Evidence checksum mismatch")
        listed.add(name)
    require(listed == {p.name for p in entries} - {"checksums.txt"}
            and {"final-plan.json", "results.json"} <= listed,
            "Incomplete or unexpected archive contents")
    return (json.loads((folder / "final-plan.json").read_text()),
            json.loads((folder / "results.json").read_text()), len(listed))


GROUPS = {
    "CloudWatch log groups": {"aws_cloudwatch_log_group"},
    "CloudWatch alarms": {"aws_cloudwatch_metric_alarm", "aws_cloudwatch_composite_alarm"},
    "CloudWatch dashboards": {"aws_cloudwatch_dashboard"},
    "Autoscaling targets/policies": {"aws_appautoscaling_target", "aws_appautoscaling_policy"},
    "EventBridge rules/targets": {"aws_cloudwatch_event_rule", "aws_cloudwatch_event_target"},
    "SNS topics/subscriptions": {"aws_sns_topic", "aws_sns_topic_subscription"},
    "CloudTrail trails": {"aws_cloudtrail"},
    "AWS Budgets": {"aws_budgets_budget"},
}


def inspect(plan, result):
    require(all(result.get(k) is True for k in ("archived_iam_waf", "live_iam_waf",
                                                   "live_service_https_scaling"))
            and result.get("new_mutations") is False
            and result.get("formal_acceptance") is False
            and result.get("gross_project_cost_verified") is False
            and result.get("managed_noop_count") == 63
            and result.get("reviewed_drift_count") == 0,
            "Stage 6 archived summary is not the expected pending-acceptance baseline")
    require(result.get("prowler_findings") == {name: "PASS" for name in (
        "ecr_repositories_lifecycle_policy_enabled", "ecr_repositories_not_publicly_accessible",
        "ecr_repositories_scan_images_on_push_enabled", "ecr_repositories_tag_immutability")},
        "Archived scoped Prowler summary differs")
    require(not plan.get("errored", False) and plan.get("complete", True)
            and not plan.get("resource_drift", []), "Archived plan was incomplete or drifted")
    account = plan["variables"]["expected_account_id"]["value"]
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account),
            "Plan account format differs")
    managed = [r for r in plan["resource_changes"] if r["mode"] == "managed"]
    require(len(managed) == 63 and len({r["address"] for r in managed}) == 63
            and all(r["change"]["actions"] == ["no-op"] for r in managed),
            "Expected 63 unique managed no-op resources")
    resources = {r["address"]: r["change"]["after"] for r in managed}
    cluster = resources["aws_ecs_cluster.app"]
    service = resources["aws_ecs_service.app"]
    require(cluster["name"] == "project1-container-cluster"
            and cluster["arn"] == f"arn:aws:ecs:us-east-1:{account}:cluster/project1-container-cluster"
            and service["name"] == "project1-secure-apache"
            and service["cluster"] == cluster["arn"], "Archived project identity differs")
    require(any(s.get("name") == "containerInsights" and s.get("value") in {"enabled", "enhanced"}
                for s in cluster["setting"]), "Archived Container Insights setting not enabled")
    require(resources["aws_cloudwatch_log_group.app"]["name"], "Missing archived application log group")
    counts = {name: sum(r["type"] in types for r in managed) for name, types in GROUPS.items()}
    return counts


def main():
    require(len(sys.argv) == 2, "Usage: stage7-archive-preflight.py STAGE6_FINAL_AUDIT_DIR")
    plan, result, count = read_archive(Path(sys.argv[1]), Path.home() / ".local/share/project1-security")
    counts = inspect(plan, result)
    print(f"Archive checksums verified: {count}")
    print("Archived 63 managed no-op resources and 0 drift: PASS")
    print("Archived Project 1 ECS identity, Container Insights and application log group: PASS")
    print("=== MONITORING RESOURCE COUNTS IN ARCHIVED WORKLOAD PLAN ===")
    for name, number in counts.items():
        print(f"{name}: {number}")
    print("Zero means not in this saved workload plan, NOT absent from the AWS account.")
    print("STAGE 7 OFFLINE BASELINE PREPARATION PASSED. No AWS calls or changes.")
    print("Live metrics, alerts, CloudTrail, budgets and Stage 6/7 formal acceptance remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else
              "Archive read/structure error; keep raw evidence private.", file=sys.stderr)
        sys.exit(1)
