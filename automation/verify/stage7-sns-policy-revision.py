"""Rehearse the exact SNS owner-condition fix on the actual archived draft.
No live credentials, resources, notifications, plan or apply.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

spec = importlib.util.spec_from_file_location("coverage", Path(__file__).with_name("stage7-checkov-coverage.py"))
coverage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coverage)
review = coverage.review
scan = review.scan
combined = scan.combined
require = scan.require
FINDING = ("CKV_AWS_385", "aws_sns_topic_policy.stage7_alerts")


def policy_block(config):
    return config["resource"]["aws_sns_topic_policy"]["stage7_alerts"]


def revise(original):
    review.sns_scope_review(original)
    revised = copy.deepcopy(original)
    account = original["provider"]["aws"]["allowed_account_ids"][0]
    policy = json.loads(policy_block(original)["policy"])
    policy["Statement"][0]["Condition"] = {"StringEquals": {"aws:PrincipalAccount": account}}
    policy_block(revised)["policy"] = json.dumps(policy, separators=(",", ":"))
    check_revision(original, revised)
    return revised


def check_revision(original, revised):
    review.sns_scope_review(original)
    account = original["provider"]["aws"]["allowed_account_ids"][0]
    before = json.loads(policy_block(original)["policy"])
    after = json.loads(policy_block(revised)["policy"])
    require(after["Statement"][0].get("Condition") == {"StringEquals": {"aws:PrincipalAccount": account}},
            "SNS management must be restricted to the exact owner account")
    restored = copy.deepcopy(after)
    del restored["Statement"][0]["Condition"]
    require(restored == before, "Additional SNS policy changes are not authorized")
    check = copy.deepcopy(revised)
    policy_block(check)["policy"] = policy_block(original)["policy"]
    require(check == original, "Any other candidate resource changes are prohibited")
    # Disabled controls remain disabled in this rehearsal.
    r = revised["resource"]
    require(all(a.get("actions_enabled") is False for a in r["aws_cloudwatch_metric_alarm"].values())
            and r["aws_cloudwatch_event_rule"]["stage7_deployment_failed"]["state"] == "DISABLED"
            and r["aws_cloudtrail"]["stage7_object_audit"]["enable_logging"] is False,
            "Offline candidate unexpectedly enables controls")
    return True


def compare_scan(old, new):
    previous = {(r["check_id"], r["resource"]) for r in old["findings"]}
    observed = {(r["check_id"], r["resource"]) for r in new["findings"]}
    require(previous == set(review.FINDINGS) and FINDING in previous, "Original findings differ")
    require(observed == previous - {FINDING} and new["failed"] == old["failed"] - 1
            and new["passed"] == old["passed"] + 1, "Expected exactly one finding correction; review fresh results")
    require(all(new[k] == old[k] for k in ("reported_resource_count", "resources_with_checks",
                    "extra_addresses_checked", "default_provider_alias_count", "no_check_addresses")),
            "Scanner coverage changed; review")
    require(all(new[k] is False for k in ("security_gate_pass", "formal_acceptance", "aws_mutations")),
            "Unexpected security acceptance claim")
    return len(observed)


def main():
    require(len(sys.argv) == 7,
            "Usage: STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR COMBINED_DRAFT_DIR BASELINE_SCAN_DIR")
    root = Path.home() / ".local/share/project1-security"
    original, workload, count = combined.archived_config(root, *sys.argv[1:5])
    schema_folder = combined.scope.checked_folder(Path(sys.argv[5]), root, "stage7-combined-draft-")
    original_digest = scan.schema_evidence(schema_folder, original)
    prior_folder = combined.scope.checked_folder(Path(sys.argv[6]), root, "stage7-draft-checkov-")
    previous = coverage.checked_scan(prior_folder, original, original_digest)
    revised = revise(original)
    raw = (json.dumps(revised, indent=2) + "\n").encode()
    digest = hashlib.sha256(raw).hexdigest()
    print(f"Original {count} archive checksums, validated draft and 14-finding scan provenance: PASS", flush=True)
    print("Revised draft: one exact SNS owner-account restriction; all other candidate values unchanged.", flush=True)
    print("One local schema validation and full pinned Checkov regression; no AWS calls or active Terraform changes.", flush=True)
    report = combined.m.local_validate(revised, workload, root,
        shape_check=lambda c: check_revision(original, c),
        evidence_prefix="stage7-sns-policy-revision-",
        report_fields={"candidate_resources": 20, "required_inputs": len(combined.VARIABLES),
                       "revision": "sns_owner_account_only", "original_draft_sha256": original_digest,
                       "actions_enabled": False, "rule_enabled": False, "trail_logging_enabled": False})
    require(report["draft_sha256"] == digest and report["warning_count"] == 0, "Revised schema validation differs")
    print("Revised actual candidate schema: PASS, zero warnings", flush=True)
    fresh = scan.run_scan(scan.render_hcl(revised), root, digest)
    print(f"Fresh scanner: {fresh['passed']} passed, {fresh['failed']} findings", flush=True)
    for row in fresh["findings"]:
        print("REVIEW:", row["check_id"], row["resource"])
    remaining = compare_scan(previous, fresh)
    print("CKV_AWS_385: original candidate FAIL -> revised candidate PASS; unchanged scan coverage.")
    print(f"Remaining draft findings: {remaining}. No skips or parsing failures.")
    print("STAGE 7 SNS DRAFT CORRECTION VERIFIED. Effective IAM/KMS, real policy delivery and activation remain untested.")
    print("No security gate acceptance, live configuration change or AWS expenditure authorized.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("BLOCKED: archive, exact candidate, schema or scan result differs. Keep private evidence; no AWS changes.",
              file=sys.stderr)
        sys.exit(1)
