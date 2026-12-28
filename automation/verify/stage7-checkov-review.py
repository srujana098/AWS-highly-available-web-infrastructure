"""Review owner's blocked raw scan offline; never override its security gate."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location("scan", Path(__file__).with_name("stage7-draft-checkov.py"))
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
require = scan.require
FINDINGS = {
    ("CKV_AWS_319", "aws_cloudwatch_metric_alarm." + name): "draft_disabled"
    for name in ("stage7_healthy_targets", "stage7_memory", "stage7_target_5xx")
}
FINDINGS.update({
    ("CKV_AWS_251", "aws_cloudtrail.stage7_object_audit"): "draft_disabled",
    ("CKV_AWS_385", "aws_sns_topic_policy.stage7_alerts"): "policy_review",
    ("CKV_AWS_338", "aws_cloudwatch_log_group.stage7_deployment_failures"): "retention_cost",
    ("CKV_AWS_252", "aws_cloudtrail.stage7_object_audit"): "delivery_scope_cost",
    ("CKV_AWS_35", "aws_cloudtrail.stage7_object_audit"): "kms_policy_cost",
    ("CKV_AWS_67", "aws_cloudtrail.stage7_object_audit"): "regional_scope_cost",
    ("CKV2_AWS_10", "aws_cloudtrail.stage7_object_audit"): "delivery_scope_cost",
    ("CKV_AWS_144", "aws_s3_bucket.stage7_cloudtrail"): "regional_scope_cost",
    ("CKV2_AWS_62", "aws_s3_bucket.stage7_cloudtrail"): "delivery_scope_cost",
    ("CKV_AWS_18", "aws_s3_bucket.stage7_cloudtrail"): "delivery_scope_cost",
    ("CKV_AWS_145", "aws_s3_bucket.stage7_cloudtrail"): "kms_policy_cost",
})

# Only scanner IDs and known project source-address vocabulary may appear in
# user-facing diagnostics. Never print code_block, policy, ARN, or file path.
TOKENS = set(re.findall(r"[A-Za-z0-9_]+", " ".join(sorted(scan.EXPECTED | scan.EXTRA))))
TOKENS |= {"resource", "var", "default", "terraform", "required_providers", "aws", "provider", "variable"}


def safe_address(value):
    if isinstance(value, str):
        if (len(value) <= 200 and re.fullmatch(r'[A-Za-z0-9_.\[\]"-]+', value)
                and all(t in TOKENS or t.isdigit() and len(t) <= 2
                        for t in re.findall(r"[A-Za-z0-9_]+", value))):
            return value
        return "[unrecognized address SHA256=" + hashlib.sha256(value.encode()).hexdigest()[:16] + "]"
    return "[missing or non-string resource]"


def safe_id(value):
    return value if isinstance(value, str) and re.fullmatch(r"CKV[0-9]*_[A-Z0-9_]+", value) else "[unexpected check ID format]"


def report_review(raw):
    report = raw[0] if isinstance(raw, list) and len(raw) == 1 else raw
    require(isinstance(report, dict) and report["check_type"] == "terraform", "Unexpected report structure")
    s, r = report["summary"], report["results"]
    require(s["checkov_version"] == scan.VERSION and s["resource_count"] == 20
            and s["passed"] == len(r["passed_checks"]) == 21 and s["failed"] == len(r["failed_checks"]) == 14
            and s["skipped"] == s["parsing_errors"] == 0
            and not r.get("skipped_checks") and not r.get("parsing_errors"), "Archived report totals differ")
    failures = [(f["check_id"], f["resource"]) for f in r["failed_checks"]]
    require(len(set(failures)) == 14 and set(failures) == set(FINDINGS), "Archived findings differ from observed set")
    rejected = []
    for row in r["passed_checks"]:
        aid, rid = row.get("check_id"), row.get("resource")
        resource_ok = isinstance(rid, str) and rid in scan.EXPECTED | scan.EXTRA
        id_ok = isinstance(aid, str) and re.fullmatch(r"CKV[0-9]*_[A-Z0-9_]+", aid) is not None
        if not (resource_ok and id_ok):
            rejected.append({"check": safe_id(aid), "address": safe_address(rid),
                "resource_allowed": resource_ok, "id_format_allowed": id_ok})
    return rejected


def sns_scope_review(config):
    """Exact literal statement checks; not an IAM simulator or effective-permission proof."""
    account = config["provider"]["aws"]["allowed_account_ids"][0]
    require(re.fullmatch(r"[0-9]{12}", account) is not None, "Unexpected account format")
    region = scan.combined.REGION
    topic = f"arn:aws:sns:{region}:{account}:project1-monitoring-alerts"
    alarms = [f"arn:aws:cloudwatch:{region}:{account}:alarm:{n}" for n in scan.combined.m.alerts.ALARM_NAMES]
    policy = json.loads(config["resource"]["aws_sns_topic_policy"]["stage7_alerts"]["policy"])
    rows = policy.get("Statement", [])
    require(policy.get("Version") == "2012-10-17" and len(rows) == 2, "Unexpected SNS statement count")
    owner, publish = rows
    require(owner == {"Sid": "OwnerManagement", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": ["sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:Subscribe",
                   "sns:ListSubscriptionsByTopic", "sns:DeleteTopic", "sns:TagResource",
                   "sns:UntagResource", "sns:ListTagsForResource"], "Resource": topic},
        "Unexpected SNS owner management statement")
    require(publish == {"Sid": "Project1AlarmPublish", "Effect": "Allow",
        "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish",
        "Resource": topic, "Condition": {"ArnEquals": {"aws:SourceArn": alarms},
            "StringEquals": {"aws:SourceAccount": account}}}, "Unexpected SNS alarm publish statement")
    return True


def main():
    require(len(sys.argv) == 7, "Usage: stage7-checkov-review.py STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR SCHEMA_DIR SCAN_DIR")
    root = Path.home() / ".local/share/project1-security"
    config, _, n = scan.combined.archived_config(root, *sys.argv[1:5])
    folder = scan.combined.scope.checked_folder(Path(sys.argv[5]), root, "stage7-combined-draft-")
    scan.schema_evidence(folder, config)
    source = scan.combined.scope.checked_folder(Path(sys.argv[6]), root, "stage7-draft-checkov-")
    raw_path, error_path = source / "checkov.json", source / "checkov-stderr.txt"
    require(all(p.is_file() and not p.is_symlink() for p in (raw_path, error_path)), "Missing raw scan files")
    raw = raw_path.read_bytes()
    rejected = report_review(json.loads(raw))
    require(error_path.stat().st_size == 0, "Scanner stderr changed from observed result")
    require(sns_scope_review(config), "SNS literal scope review failed")
    print(f"Stage 6 archive: {n} checksums; exact candidate schema SHA256: PASS")
    print("Raw Checkov report SHA256 (current read, no original manifest):", hashlib.sha256(raw).hexdigest())
    print("Archived scan: 21 passed, 14 exact findings, 0 skipped/parsing errors, 20 reported resources")
    print("Original scanner exit code and input hash NOT independently archived: no security-gate claim")
    print("Literal SNS policy review: exact owner management, one service, three alarm ARNs, same source account: PASS")
    print("Not effective IAM/KMS permission evaluation; CKV_AWS_385 remains open")
    for pair, category in sorted(FINDINGS.items()):
        print("REVIEW", *pair, category)
    print("Passed-check rows rejected by original verifier:", len(rejected))
    for row in rejected:
        print("REJECTED", row["check"], row["address"],
              "resource_allowed=" + str(row["resource_allowed"]), "id_format_allowed=" + str(row["id_format_allowed"]))
    print("ARCHIVED FINDING INVENTORY REVIEWED; scanner gate and all finding dispositions pending.")
    print("No new scan, AWS calls, file writes or mutations.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError):
        print("BLOCKED: archive integrity, report or literal policy differs; keep raw evidence private.", file=sys.stderr)
        sys.exit(1)
