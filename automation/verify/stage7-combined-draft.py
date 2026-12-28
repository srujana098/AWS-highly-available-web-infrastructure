"""Validate the conditional 20-object Stage 7 candidate in a disposable local root only."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load("stage7-monitoring-draft")
rehearsal = load("stage7-plan-rehearsal")
scope = rehearsal.scope
require = m.require
REGION = m.REGION
PROJECT = m.PROJECT
BUCKET = "aws_s3_bucket.stage7_cloudtrail"
TRAIL = "project1-object-audit"
RULE = "project1-deployment-failed"
TAG = "user:Project$" + PROJECT
VARIABLES = {
    "stage7_sns_kms_key_arn": "string",
    "stage7_alert_email": "string",
    "stage7_event_logs_kms_key_arn": "string",
    "stage7_cloudtrail_delivery_bucket": "string",
    "stage7_cloudtrail_retention_days": "number",
    "stage7_budget_limit_usd": "string",
    "stage7_budget_email": "string",
}


def ref(expression):
    return "${" + expression + "}"


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": statements}, separators=(",", ":"))


def configuration(plan, result, state_arn, log_arn):
    config = m.configuration(plan, result)
    proposal = m.alerts.design(plan, result)
    account = config["provider"]["aws"]["allowed_account_ids"][0]
    tags = {"Project": PROJECT, "ManagedBy": "Terraform"}
    candidate = scope.selector(state_arn, log_arn)
    variables = {k: {"type": v, "nullable": False, "description": "Owner approval required before any actual plan"}
                 for k, v in VARIABLES.items()}
    for k in ("stage7_alert_email", "stage7_budget_email"):
        variables[k]["sensitive"] = True
    for k in ("stage7_sns_kms_key_arn", "stage7_event_logs_kms_key_arn"):
        variables[k]["validation"] = {
            "condition": ref(f"startswith(var.{k}, " + json.dumps(f"arn:aws:kms:{REGION}:{account}:key/") + ")"),
            "error_message": "Choose an approved customer-managed key in the exact project account/region."}
    v = "var.stage7_cloudtrail_delivery_bucket"
    variables["stage7_cloudtrail_delivery_bucket"]["validation"] = {
        "condition": ref(f"{v} != {json.dumps(state_arn.split(':::')[1])} && {v} != {json.dumps(log_arn.split(':::')[1])}"),
        "error_message": "Delivery bucket must be different from both audited buckets."}
    variables["stage7_cloudtrail_retention_days"]["validation"] = {
        "condition": ref("var.stage7_cloudtrail_retention_days >= 1 && floor(var.stage7_cloudtrail_retention_days) == var.stage7_cloudtrail_retention_days"),
        "error_message": "Approve a positive whole number of retention days."}
    variables["stage7_budget_limit_usd"]["validation"] = {
        "condition": ref("try(tonumber(var.stage7_budget_limit_usd) > 0, false)"),
        "error_message": "Approve a positive USD budget limit."}
    config["variable"] = variables
    r = config["resource"]

    def add(kind, name, values):
        require(name not in r.get(kind, {}), "Duplicate draft address")
        r.setdefault(kind, {})[name] = values

    topic = "aws_sns_topic.stage7_alerts"
    topic_policy = "aws_sns_topic_policy.stage7_alerts"
    owner = {"Sid": "OwnerManagement", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": ["sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:Subscribe",
                        "sns:ListSubscriptionsByTopic", "sns:DeleteTopic", "sns:TagResource",
                        "sns:UntagResource", "sns:ListTagsForResource"],
             "Resource": proposal["topic_arn"]}
    add("aws_sns_topic", "stage7_alerts", {"name": m.alerts.TOPIC_NAME,
        "kms_master_key_id": ref("var.stage7_sns_kms_key_arn"), "tags": tags})
    add("aws_sns_topic_policy", "stage7_alerts", {"arn": ref(topic + ".arn"),
        "policy": policy(owner, proposal["cloudwatch_publish_statement"])})
    add("aws_sns_topic_subscription", "stage7_email", {"topic_arn": ref(topic + ".arn"),
        "protocol": "email", "endpoint": ref("var.stage7_alert_email"),
        "depends_on": [topic_policy]})
    for alarm in r["aws_cloudwatch_metric_alarm"].values():
        alarm["alarm_actions"] = [ref(topic + ".arn")]

    group = "aws_cloudwatch_log_group.stage7_deployment_failures"
    rule = "aws_cloudwatch_event_rule.stage7_deployment_failed"
    log_policy = "aws_cloudwatch_log_resource_policy.stage7_deployment_failures"
    add("aws_cloudwatch_event_rule", "stage7_deployment_failed", {"name": RULE,
        "event_pattern": json.dumps(proposal["event_pattern"]), "state": "DISABLED", "tags": tags})
    add("aws_cloudwatch_log_group", "stage7_deployment_failures", {"name": m.alerts.GROUP_NAME,
        "retention_in_days": 7, "kms_key_id": ref("var.stage7_event_logs_kms_key_arn"), "tags": tags})
    add("aws_cloudwatch_log_resource_policy", "stage7_deployment_failures", {
        "policy_name": "project1-stage7-deployment-events",
        "policy_document": policy(proposal["event_log_statement"]), "depends_on": [group]})
    add("aws_cloudwatch_event_target", "stage7_deployment_failures", {"rule": ref(rule + ".name"),
        "arn": ref(group + ".arn"), "target_id": "Project1DeploymentFailureLogs", "depends_on": [log_policy]})

    arn = ref(BUCKET + ".arn")
    bucket = ref(BUCKET + ".id")
    trail_arn = f"arn:aws:cloudtrail:{REGION}:{account}:trail/{TRAIL}"
    principal = {"Service": "cloudtrail.amazonaws.com"}
    delivery_policy = policy(
        {"Sid": "CloudTrailGetBucketAcl", "Effect": "Allow", "Principal": principal,
         "Action": "s3:GetBucketAcl", "Resource": arn,
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
        {"Sid": "CloudTrailWrite", "Effect": "Allow", "Principal": principal,
         "Action": "s3:PutObject", "Resource": arn + f"/AWSLogs/{account}/*",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn, "s3:x-amz-acl": "bucket-owner-full-control"}}},
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": [arn, arn + "/*"], "Condition": {"Bool": {
             "aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}})
    add("aws_s3_bucket", "stage7_cloudtrail", {
        "bucket": ref("var.stage7_cloudtrail_delivery_bucket"), "force_destroy": False,
        "tags": tags, "lifecycle": {"prevent_destroy": True}})
    add("aws_s3_bucket_public_access_block", "stage7_cloudtrail", {
        "bucket": bucket, "block_public_acls": True, "block_public_policy": True,
        "ignore_public_acls": True, "restrict_public_buckets": True})
    add("aws_s3_bucket_ownership_controls", "stage7_cloudtrail", {
        "bucket": bucket, "rule": {"object_ownership": "BucketOwnerEnforced"}})
    add("aws_s3_bucket_server_side_encryption_configuration", "stage7_cloudtrail", {"bucket": bucket,
        "rule": {"apply_server_side_encryption_by_default": {"sse_algorithm": "AES256"}}})
    add("aws_s3_bucket_versioning", "stage7_cloudtrail", {
        "bucket": bucket, "versioning_configuration": {"status": "Enabled"}})
    days = ref("var.stage7_cloudtrail_retention_days")
    add("aws_s3_bucket_lifecycle_configuration", "stage7_cloudtrail", {"bucket": bucket,
        "depends_on": ["aws_s3_bucket_versioning.stage7_cloudtrail"], "rule": [{
            "id": "approved-retention", "status": "Enabled", "filter": {},
            "expiration": {"days": days}, "noncurrent_version_expiration": {"noncurrent_days": days},
            "abort_incomplete_multipart_upload": {"days_after_initiation": 7}}]})
    add("aws_s3_bucket_policy", "stage7_cloudtrail", {"bucket": bucket, "policy": delivery_policy,
        "depends_on": ["aws_s3_bucket_public_access_block.stage7_cloudtrail",
                       "aws_s3_bucket_ownership_controls.stage7_cloudtrail"]})
    add("aws_cloudtrail", "stage7_object_audit", {"name": TRAIL, "s3_bucket_name": bucket,
        "enable_logging": False, "enable_log_file_validation": True, "is_multi_region_trail": False,
        "include_global_service_events": False, "is_organization_trail": False, "tags": tags,
        "depends_on": [f"{t}.stage7_cloudtrail" for t in (
            "aws_s3_bucket_policy", "aws_s3_bucket_server_side_encryption_configuration",
            "aws_s3_bucket_versioning", "aws_s3_bucket_lifecycle_configuration")],
        "advanced_event_selector": [{"name": candidate["Name"], "field_selector": [
            {"field": f["Field"], **({"equals": f["Equals"]} if "Equals" in f
                else {"starts_with": f["StartsWith"]})} for f in candidate["FieldSelectors"]]}]})
    add("aws_budgets_budget", "stage7_project_before_credit", {"account_id": account,
        "name": "project1-before-credit-monthly", "budget_type": "COST", "time_unit": "MONTHLY",
        "limit_amount": ref("var.stage7_budget_limit_usd"), "limit_unit": "USD",
        "cost_filter": [{"name": "TagKeyValue", "values": [TAG]}],
        "cost_types": {"include_credit": False, "include_refund": False, "use_blended": False,
                       "use_amortized": False, "include_tax": True, "include_discount": True,
                       "include_other_subscription": True, "include_recurring": True,
                       "include_subscription": True, "include_support": True, "include_upfront": True},
        "notification": [{"comparison_operator": "GREATER_THAN", "threshold": n,
            "threshold_type": "PERCENTAGE", "notification_type": mode,
            "subscriber_email_addresses": [ref("var.stage7_budget_email")]} for n, mode in (
            (50, "ACTUAL"), (80, "ACTUAL"), (100, "ACTUAL"), (100, "FORECASTED"))]})
    return config


def check(config, plan, result, state_arn, log_arn):
    # Regenerate from checked evidence: reject any difference, including added blocks.
    require(config == configuration(plan, result, state_arn, log_arn), "Draft differs from exact candidate")
    r = config["resource"]
    require({f"{kind}.{name}" for kind, rows in r.items() for name in rows} == rehearsal.NEW,
            "Draft resource inventory differs")
    require(set(config) == {"terraform", "provider", "resource", "variable"}
            and "backend" not in config["terraform"] and set(config["variable"]) == set(VARIABLES)
            and all("default" not in v for v in config["variable"].values()), "Unapproved defaults or root block")
    require(all(a["actions_enabled"] is False for a in r["aws_cloudwatch_metric_alarm"].values())
            and r["aws_cloudwatch_event_rule"]["stage7_deployment_failed"]["state"] == "DISABLED"
            and r["aws_cloudtrail"]["stage7_object_audit"]["enable_logging"] is False,
            "Draft actions or logging enabled")


def archived_config(root, stage6, drift, trail_folder, budget_folder):
    plan, result, n = rehearsal.archive.read_archive(Path(stage6), root)
    rehearsal.archive.inspect(plan, result)
    require(len(rehearsal.managed(plan)) == 63 and not (set(rehearsal.managed(plan)) & rehearsal.NEW),
            "Archived workload candidate collision")
    _, log = scope.discovery.candidate(plan, result)
    log_arn = log["FieldSelectors"][2]["StartsWith"][0].removesuffix("/")
    folder = scope.checked_folder(Path(drift), root, "final-drift-")
    state_bucket, state_arn = scope.state_identity(scope.digest_entry(folder, "bootstrap-before.tfstate", "state-checksums.txt"))
    workload = Path(__file__).resolve().parents[1] / "terraform/workload"
    backend = workload / ".terraform/terraform.tfstate"
    require(backend.is_file() and not backend.is_symlink(), "Missing private backend metadata")
    scope.backend_identity(json.loads(backend.read_text()), state_bucket)
    trail = scope.checked_folder(Path(trail_folder), root, "stage7-cloudtrail-discovery-")
    scope.discovery_evidence(scope.digest_entry(trail, "results.json", "checksums.txt"))
    budgets = scope.checked_folder(Path(budget_folder), root, "stage7-budget-discovery-")
    rehearsal.budget_evidence(scope.digest_entry(budgets, "results.json", "checksums.txt"))
    config = configuration(plan, result, state_arn, log_arn)
    check(config, plan, result, state_arn, log_arn)
    return config, workload, n


def main():
    require(len(sys.argv) == 5, "Usage: stage7-combined-draft.py STAGE6_FINAL_AUDIT_DIR STAGE3_DRIFT_DIR STAGE7_TRAIL_DIR STAGE7_BUDGET_DIR")
    root = Path.home() / ".local/share/project1-security"
    config, workload, n = archived_config(root, *sys.argv[1:5])
    print(f"Stage 6 archive checksums: {n}; exact historical state/log bucket and budget scopes: PASS", flush=True)
    print("20 conditional resources: 7 monitoring/SNS, 4 event capture, 8 object audit, 1 budget.", flush=True)
    print("Seven required owner inputs unset; alarms, event rule and trail logging disabled in draft.", flush=True)
    print("Disposable root; local provider only; no AWS calls, plan, apply or active configuration change.", flush=True)
    validated_input = json.dumps(config, indent=2)
    report = m.local_validate(config, workload, root,
        shape_check=lambda c: require(json.dumps(c, indent=2) == validated_input, "Draft changed before validation"),
        evidence_prefix="stage7-combined-draft-",
        report_fields={"candidate_resources": 20, "required_inputs": len(VARIABLES),
                       "groups": {k: len(v) for k, v in rehearsal.GROUPS.items()},
                       "actions_enabled": False, "rule_enabled": False, "trail_logging_enabled": False})
    print("Real isolated Terraform schema validation: PASS; warnings:", report["warning_count"])
    print("STAGE 7.8a COMBINED LOCAL DRAFT VALIDATED. No active configuration or AWS changes.")
    print("Actual inputs, KMS/policies, costs, Checkov, name collisions, actual plan/apply and live testing remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("BLOCKED: private archive, exact draft scope or local provider validation error. Keep raw evidence private.", file=sys.stderr)
        sys.exit(1)
