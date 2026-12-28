"""Replay the specific previously blocked alarm review using private saved evidence only."""
import importlib.util
import json
from pathlib import Path
import sys


spec = importlib.util.spec_from_file_location("alarm", Path(__file__).with_name("stage7-scaling-alarm-review.py"))
alarm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(alarm)
require = alarm.require


def reconcile(report, account):
    require(report.get("aws_mutation") is False and report.get("formal_acceptance") is False
            and report.get("conclusion") == "ACTION_REVIEW_REQUIRED"
            and report.get("desired") == report.get("running") == report.get("capacity_min") == 2
            and report.get("capacity_max") == 4 and report.get("cpu_target_percent") == 50,
            "Unexpected archived diagnostic context")
    policy = report["private_policy_arn"]
    require(policy.startswith(f"arn:aws:autoscaling:us-east-1:{account}:scalingPolicy:")
            and policy.endswith(f":resource/ecs/{alarm.RESOURCE}:policyName/project1-cpu-target-tracking"),
            "Archived scaling policy identity differs")
    records = report["alarms"]
    require(set(records) == {"high", "low"} and records["high"]["name"] != records["low"]["name"],
            "Unexpected archived alarm identities")
    require(records["high"]["state"] == "OK" and records["high"]["threshold"] == 50
            and records["high"]["comparison"] in {"GreaterThanThreshold", "GreaterThanOrEqualToThreshold"}
            and records["low"]["state"] == "ALARM" and records["low"]["threshold"] == 45
            and records["low"]["comparison"] in {"LessThanThreshold", "LessThanOrEqualToThreshold"},
            "Archived alarm state differs from the observed sample")
    results = {}
    for kind, value in records.items():
        saved = value["action"]
        require(saved.get("enabled") is True and saved.get("count") == 1,
                "Disabled or missing/extra action in archived diagnostic")
        rebuilt = alarm.action_metadata({"ActionsEnabled": saved["enabled"], "AlarmActions": saved["private_action_arns"]}, policy)
        require(rebuilt["count"] == 1, "Archived action length mismatch")
        results[kind] = rebuilt["action_summaries"][0]["match_kind"]
    return results


def main():
    require(len(sys.argv) == 3, "Usage: stage7-alarm-archive-reconcile.py STAGE6_FINAL_AUDIT_DIR STAGE7_ALARM_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, stage6, _ = alarm.monitor.archive.read_archive(Path(sys.argv[1]), root)
    account, *_ = alarm.monitor.scope(plan, stage6)
    folder = Path(sys.argv[2])
    require(folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == root.resolve()
            and folder.name.startswith("stage7-scaling-alarms-"), "Expected private Stage 7 alarm evidence folder")
    path = folder / "results.json"
    require(path.is_file() and not path.is_symlink(), "Missing archived alarm result")
    result = reconcile(json.loads(path.read_text()), account)
    for kind in ("high", "low"):
        print(f"Archived CPU {kind} action match: {result[kind]}")
    require(all(v in {"exact", "exact_base_with_createdBy_uuid"} for v in result.values()),
            "Exact policy ARN base does not match; no action waived")
    print("Both enabled single actions point to the exact policy ARN base: PASS")
    print("Archived high=OK; low=ALARM at the minimum of 2/2 tasks: PASS (sampled state)")
    print("STAGE 7.3 ARCHIVED ALARM ACTION RECONCILIATION PASS. No AWS calls or changes.")
    print("Existing live read is historical evidence; new monitoring design/cost approval and formal signoff remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Archive read or structure error; keep evidence private.",
              file=sys.stderr)
        sys.exit(1)
