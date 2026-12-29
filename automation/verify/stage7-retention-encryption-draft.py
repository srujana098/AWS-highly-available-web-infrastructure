"""Cumulative offline candidate: stronger retention and symmetric KMS for audit data.

The proposed key is an unset owner input, not an existing key or permission grant.
No AWS API, deployment, scope widening, real plan or activation.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

spec = importlib.util.spec_from_file_location("sns_revision", Path(__file__).with_name("stage7-sns-policy-revision.py"))
sns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sns)
coverage, scan, combined, require = sns.coverage, sns.scan, sns.combined, sns.require
KEY = "stage7_cloudtrail_kms_key_arn"
KEY_VAR = "variable." + KEY
LOG = "aws_cloudwatch_log_group.stage7_deployment_failures"
TRAIL = "aws_cloudtrail.stage7_object_audit"
BUCKET = "aws_s3_bucket.stage7_cloudtrail"
TARGETS = {("CKV_AWS_338", LOG), ("CKV_AWS_35", TRAIL), ("CKV_AWS_145", BUCKET)}


def digest(config):
    return hashlib.sha256((json.dumps(config, indent=2) + "\n").encode()).hexdigest()


def revise(sns_config):
    revised = copy.deepcopy(sns_config)
    provider = revised["provider"]["aws"]
    account = provider["allowed_account_ids"][0]
    require(provider["region"] == "us-east-1" and re.fullmatch(r"[0-9]{12}", account)
            and KEY not in revised["variable"], "Exact project key scope required")
    prefix = f"arn:aws:kms:us-east-1:{account}:key/"
    key_pattern = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32}"
    revised["variable"][KEY] = {
        "type": "string", "nullable": False,
        "description": "Approved symmetric audit key with reviewed CloudTrail and S3 permissions; no default",
        "validation": {
            "condition": combined.ref(f'can(regex("^{prefix}({key_pattern})$", var.{KEY}))'),
            "error_message": "Supply an approved regional customer-managed key ARN, not an alias."}}
    r = revised["resource"]
    group = r["aws_cloudwatch_log_group"]["stage7_deployment_failures"]
    trail = r["aws_cloudtrail"]["stage7_object_audit"]
    encryption = r["aws_s3_bucket_server_side_encryption_configuration"]["stage7_cloudtrail"]["rule"]["apply_server_side_encryption_by_default"]
    require(group["retention_in_days"] == 7 and "kms_key_id" not in trail
            and encryption == {"sse_algorithm": "AES256"}, "Prior candidate differs")
    group["retention_in_days"] = 365
    trail["kms_key_id"] = combined.ref("var." + KEY)
    encryption.update(sse_algorithm="aws:kms", kms_master_key_id=combined.ref("var." + KEY))
    return revised


def check_revision(sns_config, revised):
    require(revised == revise(sns_config), "Candidate differs from exact retention/KMS proposal")
    r = revised["resource"]
    require({f"{kind}.{name}" for kind, rows in r.items() for name in rows} == scan.EXPECTED
            and all(a["actions_enabled"] is False for a in r["aws_cloudwatch_metric_alarm"].values())
            and r["aws_cloudwatch_event_rule"]["stage7_deployment_failed"]["state"] == "DISABLED"
            and r["aws_cloudtrail"]["stage7_object_audit"]["enable_logging"] is False
            and set(revised["variable"]) == set(combined.VARIABLES) | {KEY}
            and all("default" not in v for v in revised["variable"].values()),
            "Resource scope, disabled controls or unset inputs differ")


def finding_set(report):
    return {(r["check_id"], r["resource"]) for r in report["findings"]}


def assess(previous, fresh):
    before, after = finding_set(previous), finding_set(fresh)
    require(before == set(sns.review.FINDINGS) - {sns.FINDING}, "Prior revised findings differ")
    require(all(fresh[k] is False for k in ("security_gate_pass", "formal_acceptance", "aws_mutations")),
            "Unexpected acceptance claim")
    # Do not require a scanner to pass a new config; preserve all actual results.
    closed, new = before - after, after - before
    require(fresh["failed"] == len(after), "Finding count differs")
    coverage_same = all(previous[k] == fresh[k] for k in (
        "reported_resource_count", "resources_with_checks", "default_provider_alias_count", "no_check_addresses"))
    for item in sorted(closed):
        print("NO LONGER REPORTED:", *item)
    for item in sorted(after):
        print("OPEN:", *item)
    for item in sorted(new):
        print("NEW FINDING:", *item)
    # Unexpected findings/coverage changes are not an accepted delta.
    return closed <= TARGETS and not new and coverage_same, closed & TARGETS


def main():
    require(len(sys.argv) == 8,
            "Usage: STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR ORIGINAL_SCHEMA_DIR SNS_SCHEMA_DIR SNS_SCAN_DIR")
    root = Path.home() / ".local/share/project1-security"
    original, workload, count = combined.archived_config(root, *sys.argv[1:5])
    schema = combined.scope.checked_folder(Path(sys.argv[5]), root, "stage7-combined-draft-")
    original_digest = scan.schema_evidence(schema, original)
    prior = sns.revise(original)
    prior_digest = digest(prior)
    prior_schema = combined.scope.checked_folder(Path(sys.argv[6]), root, "stage7-sns-policy-revision-")
    sns.saved_revision_validation(prior_schema, original_digest, prior_digest)
    prior_scan = combined.scope.checked_folder(Path(sys.argv[7]), root, "stage7-draft-checkov-")
    previous = coverage.checked_scan(prior_scan, prior, prior_digest, sns_revised=True)
    revised = revise(prior)
    print(f"Verified {count} archive checksums and actual SNS-revised 22 PASS/13 findings provenance.", flush=True)
    print("Candidate: 365-day deployment failure log retention; CloudTrail and delivery bucket SSE-KMS.", flush=True)
    print("Eight owner inputs remain unset; 20 addresses; exact original two-bucket object scope.", flush=True)
    print("No key created or changed. No permissions, AWS calls, active config, plan or apply.", flush=True)
    # Check local scanner before invoking Terraform to avoid a repeat validation due to Docker unavailability.
    scan.local_scanner()
    report = combined.m.local_validate(revised, workload, root,
        shape_check=lambda c: check_revision(prior, c),
        evidence_prefix="stage7-retention-encryption-draft-",
        report_fields={"candidate_resources": 20, "required_inputs": 8,
                       "revision": "retention_and_audit_kms", "prior_draft_sha256": prior_digest,
                       "actions_enabled": False, "rule_enabled": False, "trail_logging_enabled": False})
    require(report["draft_sha256"] == digest(revised) and report["warning_count"] == 0,
            "Revised schema differs or has warnings")
    print("Revised candidate schema: PASS (zero warnings)", flush=True)
    fresh = scan.run_scan(scan.render_hcl(revised), root, digest(revised), extra_addresses={KEY_VAR})
    print(f"Pinned Checkov: {fresh['passed']} passed, {fresh['failed']} findings; zero skips/parsing errors.")
    normal, removed = assess(previous, fresh)
    print(f"Targeted findings no longer reported: {len(removed)}/3; remaining findings: {fresh['failed']}.")
    require(normal, "Unexpected finding/coverage delta; review private evidence before further steps")
    print("STAGE 7 REVISED RETENTION/KMS DRAFT SCAN COLLECTED. No live security or acceptance claim.")
    print("KMS key policy, encryption context, provenance, delivery, cost and plan approval still required.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        print("BLOCKED:", str(exc) if type(exc) in (ValueError, scan.ScannerPreflightError) else type(exc).__name__,
              "Keep private evidence. No AWS changes.", file=sys.stderr)
        sys.exit(1)
