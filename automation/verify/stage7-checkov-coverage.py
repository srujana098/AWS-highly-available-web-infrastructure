"""Reconcile fresh scan provenance and explicitly review eight unchecked draft addresses."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location("review", Path(__file__).with_name("stage7-checkov-review.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
scan = review.scan
require = scan.require
UNCHECKED = {
    "aws_budgets_budget.stage7_project_before_credit",
    "aws_cloudwatch_dashboard.stage7_project",
    "aws_cloudwatch_event_rule.stage7_deployment_failed",
    "aws_cloudwatch_event_target.stage7_deployment_failures",
    "aws_cloudwatch_log_resource_policy.stage7_deployment_failures",
    "aws_s3_bucket_server_side_encryption_configuration.stage7_cloudtrail",
    "aws_s3_bucket_versioning.stage7_cloudtrail",
    "aws_sns_topic_subscription.stage7_email",
}
FILES = {"checkov.json", "checkov-stderr.txt", "scan-metadata.json", "results.json"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_scan(folder, config, draft_sha, *, sns_revised=False):
    manifest = folder / "checksums.txt"
    require(manifest.is_file() and not manifest.is_symlink(), "Missing scan checksum manifest")
    require({p.name for p in folder.iterdir()} == FILES | {"checksums.txt"}, "Unexpected scan evidence inventory")
    observed = {}
    for line in manifest.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9.-]+)", line)
        require(match is not None and match[2] in FILES and match[2] not in observed, "Invalid scan manifest row")
        p = folder / match[2]
        require(p.is_file() and not p.is_symlink(), "Invalid scan evidence file")
        raw = p.read_bytes()
        require(sha(raw) == match[1], "Scan evidence checksum mismatch")
        observed[match[2]] = raw
    require(set(observed) == FILES, "Incomplete scan manifest")
    metadata = json.loads(observed["scan-metadata.json"])
    hcl_digest = sha(scan.render_hcl(config))
    require(metadata == {"scanner_exit_code": 1, "draft_sha256": draft_sha,
        "scanner_input_sha256": hcl_digest, "image": scan.IMAGE,
        "source_representation": "generated_HCL", "docker_network": "none",
        "image_pull": False, "real_plan": False, "aws_mutations": False,
        "formal_acceptance": False}, "Fresh scan provenance differs")
    parsed = scan.scan_report(json.loads(observed["checkov.json"]), metadata["scanner_exit_code"])
    parsed.update(draft_sha256=draft_sha, scanner_input_sha256=hcl_digest,
        checkov_version=scan.VERSION, image=scan.IMAGE, source_representation="generated_HCL",
        docker_network="none", image_pull=False, real_plan=False)
    require(parsed == json.loads(observed["results.json"]), "Stored scan results differ from raw report")
    expected_findings = set(review.FINDINGS)
    if sns_revised:
        expected_findings.remove(("CKV_AWS_385", "aws_sns_topic_policy.stage7_alerts"))
    require(parsed["passed"] == (22 if sns_revised else 21) and parsed["failed"] == len(expected_findings)
            and parsed["reported_resource_count"] == 20 and parsed["resources_with_checks"] == 12
            and parsed["default_provider_alias_count"] == 1 and set(parsed["no_check_addresses"]) == UNCHECKED
            and {(f["check_id"], f["resource"]) for f in parsed["findings"]} == expected_findings,
            "Fresh result differs from owner-observed finding or coverage inventory")
    return parsed


def review_unchecked(config):
    """Independent exact source assertions only, never a security-policy or live acceptance pass."""
    r = config["resource"]
    account = config["provider"]["aws"]["allowed_account_ids"][0]
    region = scan.combined.REGION
    require(region == config["provider"]["aws"]["region"] == "us-east-1"
            and re.fullmatch(r"[0-9]{12}", account), "Unexpected source account/region")
    variables = config["variable"]

    def required(var):
        require(var in variables and "default" not in variables[var] and variables[var]["nullable"] is False,
                "Unapproved input default")
        return scan.combined.ref("var." + var)

    ref = scan.combined.ref
    tags = {"Project": "secure-container-infrastructure", "ManagedBy": "Terraform"}
    budget = r["aws_budgets_budget"]["stage7_project_before_credit"]
    expected_budget = {"account_id": account, "name": "project1-before-credit-monthly",
        "budget_type": "COST", "time_unit": "MONTHLY", "limit_amount": required("stage7_budget_limit_usd"),
        "limit_unit": "USD", "cost_filter": [{"name": "TagKeyValue", "values": ["user:Project$secure-container-infrastructure"]}],
        "cost_types": {k: False for k in ("include_credit", "include_refund", "use_blended", "use_amortized")},
        "notification": [{"comparison_operator": "GREATER_THAN", "threshold": n,
            "threshold_type": "PERCENTAGE", "notification_type": typ,
            "subscriber_email_addresses": [required("stage7_budget_email")]}
            for n, typ in ((50, "ACTUAL"), (80, "ACTUAL"), (100, "ACTUAL"), (100, "FORECASTED"))]}
    expected_budget["cost_types"].update({k: True for k in ("include_tax", "include_discount",
        "include_other_subscription", "include_recurring", "include_subscription", "include_support", "include_upfront")})
    require(budget == expected_budget, "Budget filter, charge treatment or notification scope differs")

    dashboard = r["aws_cloudwatch_dashboard"]["stage7_project"]
    dims = r["aws_cloudwatch_metric_alarm"]["stage7_healthy_targets"]["dimensions"]
    ecs = ["ClusterName", "project1-container-cluster", "ServiceName", "project1-secure-apache"]
    lb = ["LoadBalancer", dims["LoadBalancer"]]
    target = lb + ["TargetGroup", dims["TargetGroup"]]
    expected = [
        ("CPU utilization", "AWS/ECS", "CPUUtilization", ecs, "Average"),
        ("Memory utilization", "AWS/ECS", "MemoryUtilization", ecs, "Average"),
        ("Running task count", "ECS/ContainerInsights", "RunningTaskCount", ecs, "Average"),
        ("Healthy targets", "AWS/ApplicationELB", "HealthyHostCount", target, "Minimum"),
        ("Target HTTP 5xx", "AWS/ApplicationELB", "HTTPCode_Target_5XX_Count", target, "Sum"),
        ("Load balancer HTTP 5xx", "AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count", lb, "Sum"),
    ]
    widgets = [{"type": "metric", "x": (i % 2) * 12, "y": (i // 2) * 6, "width": 12, "height": 6,
        "properties": {"title": title, "region": region, "view": "timeSeries", "stat": stat, "period": 300,
                       "metrics": [[ns, metric, *dimensions]]}}
        for i, (title, ns, metric, dimensions, stat) in enumerate(expected)]
    require(set(dashboard) == {"dashboard_name", "dashboard_body"}
            and dashboard["dashboard_name"] == "project1-monitoring-dashboard"
            and json.loads(dashboard["dashboard_body"]) == {"widgets": widgets}, "Dashboard metric scope differs")

    rule = r["aws_cloudwatch_event_rule"]["stage7_deployment_failed"]
    rule_pattern = {"source": ["aws.ecs"], "detail-type": ["ECS Deployment State Change"],
        "account": [account], "region": [region],
        "resources": [f"arn:aws:ecs:{region}:{account}:service/project1-container-cluster/project1-secure-apache"],
        "detail": {"eventName": ["SERVICE_DEPLOYMENT_FAILED"]}}
    require(set(rule) == {"name", "event_pattern", "state", "tags"}
            and rule["name"] == "project1-deployment-failed" and rule["state"] == "DISABLED"
            and rule["tags"] == tags and json.loads(rule["event_pattern"]) == rule_pattern, "Event rule scope differs")
    group_name = "/aws/events/project1-deployment-failures"
    group = "aws_cloudwatch_log_group.stage7_deployment_failures"
    group_row = r["aws_cloudwatch_log_group"]["stage7_deployment_failures"]
    require(group_row["name"] == group_name and group_row["kms_key_id"] == required("stage7_event_logs_kms_key_arn"),
            "Event destination scope or proposed encryption differs")
    log_policy = r["aws_cloudwatch_log_resource_policy"]["stage7_deployment_failures"]
    statement = {"Sid": "Project1DeploymentEventWrite", "Effect": "Allow",
        "Principal": {"Service": ["events.amazonaws.com", "delivery.logs.amazonaws.com"]},
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{region}:{account}:log-group:{group_name}:*"}
    require(set(log_policy) == {"policy_name", "policy_document", "depends_on"}
            and log_policy["policy_name"] == "project1-stage7-deployment-events"
            and log_policy["depends_on"] == [group]
            and json.loads(log_policy["policy_document"]) == {"Version": "2012-10-17", "Statement": [statement]},
            "Event log resource policy scope differs")
    require(r["aws_cloudwatch_event_target"]["stage7_deployment_failures"] == {
        "rule": ref("aws_cloudwatch_event_rule.stage7_deployment_failed.name"), "arn": ref(group + ".arn"),
        "target_id": "Project1DeploymentFailureLogs",
        "depends_on": ["aws_cloudwatch_log_resource_policy.stage7_deployment_failures"]}, "Event target scope differs")
    bucket = ref("aws_s3_bucket.stage7_cloudtrail.id")
    require(r["aws_s3_bucket_server_side_encryption_configuration"]["stage7_cloudtrail"] == {
        "bucket": bucket, "rule": {"apply_server_side_encryption_by_default": {"sse_algorithm": "AES256"}}},
        "Unexpected delivery bucket encryption; re-review required")
    require(r["aws_s3_bucket_versioning"]["stage7_cloudtrail"] == {
        "bucket": bucket, "versioning_configuration": {"status": "Enabled"}}, "Versioning or bucket differs")
    require(r["aws_sns_topic_subscription"]["stage7_email"] == {
        "topic_arn": ref("aws_sns_topic.stage7_alerts.arn"), "protocol": "email",
        "endpoint": required("stage7_alert_email"), "depends_on": ["aws_sns_topic_policy.stage7_alerts"]},
        "SNS recipient or topic changed")
    return {
        "budget": "exact tagged budget and four proposed thresholds; amount/recipient/cost/open",
        "dashboard": "six exact project metric widgets; live dashboard pending",
        "event_rule": "exact disabled failure rule; activation and native delivery pending",
        "event_target": "one exact project destination; live delivery pending",
        "event_log_policy": "two services and exact log streams; effective IAM/KMS/source-condition review pending",
        "bucket_encryption": "AES256 candidate; KMS finding remains OPEN",
        "bucket_versioning": "versioning enabled in source; actual bucket verification pending",
        "sns_subscription": "exact topic and unset email; confirmation and delivery pending",
    }


def main():
    require(len(sys.argv) == 7, "Usage: stage7-checkov-coverage.py STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR SCHEMA_DIR FRESH_SCAN_DIR")
    root = Path.home() / ".local/share/project1-security"
    config, _, n = scan.combined.archived_config(root, *sys.argv[1:5])
    schema = scan.combined.scope.checked_folder(Path(sys.argv[5]), root, "stage7-combined-draft-")
    draft_sha = scan.schema_evidence(schema, config)
    folder = scan.combined.scope.checked_folder(Path(sys.argv[6]), root, "stage7-draft-checkov-")
    parsed = checked_scan(folder, config, draft_sha)
    observations = review_unchecked(config)
    print(f"Stage 6 archived checksums: {n}; actual schema, fresh scan input/exit and four scan checksums: PASS")
    print("Exact 14 findings, 12/20 reported-check coverage, default-provider label reconciliation: PASS (report integrity only)")
    for k, v in observations.items():
        print("SOURCE REVIEW", k + ":", v)
    print("8/8 uncovered addresses reviewed within source-only scope. CKV findings remain open.")
    print("Not scanner compliance, effective IAM/KMS, live delivery, budget enforcement or formal acceptance.")
    print("No scan, AWS/Terraform calls, file writes or changes.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError):
        print("BLOCKED: fresh evidence or source assertions differ; keep evidence private.", file=sys.stderr)
        sys.exit(1)
