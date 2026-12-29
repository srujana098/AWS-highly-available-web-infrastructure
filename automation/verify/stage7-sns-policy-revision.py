"""Rehearse the exact SNS owner-condition fix on the actual archived draft.
No live credentials, resources, notifications, plan or apply.
"""
import copy
import hashlib
import importlib.util
import json
import re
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


VALIDATION_FILES = {"results.json", "version.stdout", "version.stderr", "init.stdout",
                    "init.stderr", "validate.stdout", "validate.stderr"}


def saved_revision_validation(folder, original_digest, revised_digest):
    """Resume only a complete checksummed exact-schema PASS; no Terraform calls."""
    entries = list(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in entries)
            and {p.name for p in entries} == VALIDATION_FILES | {"checksums.txt"},
            "Unexpected saved revised schema evidence inventory")
    hashes = {}
    for line in (folder / "checksums.txt").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(match is not None and match[2] in VALIDATION_FILES and match[2] not in hashes,
                "Invalid revised schema checksum entry")
        raw = (folder / match[2]).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == match[1], "Saved revised schema checksum mismatch")
        hashes[match[2]] = match[1]
    require(set(hashes) == VALIDATION_FILES, "Incomplete saved revised schema manifest")
    report = json.loads((folder / "results.json").read_text())
    valid = json.loads((folder / "validate.stdout").read_text())
    version = json.loads((folder / "version.stdout").read_text())
    require(report.get("draft_sha256") == revised_digest
            and report.get("original_draft_sha256") == original_digest
            and report.get("revision") == "sns_owner_account_only"
            and report.get("candidate_resources") == 20
            and report.get("required_inputs") == len(combined.VARIABLES)
            and report.get("valid") is True and report.get("warning_count") == 0
            and report.get("provider_version") == "6.75.0"
            and re.fullmatch(r"1\.17\.(?:[2-9]|[1-9][0-9]+)", report.get("terraform_version", "")) is not None
            and version.get("terraform_version") == report.get("terraform_version")
            and all(report.get(k) is False for k in ("actions_enabled", "rule_enabled",
                "trail_logging_enabled", "real_plan", "aws_mutations", "formal_acceptance"))
            and valid.get("valid") is True and valid.get("error_count") == 0
            and valid.get("warning_count") == 0, "Saved revision schema, provenance or scope differs")
    return report


def main():
    require(len(sys.argv) in (7, 8),
            "Usage: STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR COMBINED_DRAFT_DIR BASELINE_SCAN_DIR [REVISED_SCHEMA_DIR]")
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
    if len(sys.argv) == 8:
        saved = combined.scope.checked_folder(Path(sys.argv[7]), root, "stage7-sns-policy-revision-")
        report = saved_revision_validation(saved, original_digest, digest)
        print("Saved revised actual schema: PASS, zero warnings; exact archived evidence reused, no Terraform calls.", flush=True)
    else:
        print("One local schema validation and full pinned Checkov regression; no AWS calls or active Terraform changes.", flush=True)
        report = combined.m.local_validate(revised, workload, root,
            shape_check=lambda c: check_revision(original, c),
            evidence_prefix="stage7-sns-policy-revision-",
            report_fields={"candidate_resources": 20, "required_inputs": len(combined.VARIABLES),
                           "revision": "sns_owner_account_only", "original_draft_sha256": original_digest,
                           "actions_enabled": False, "rule_enabled": False, "trail_logging_enabled": False})
        print("Revised actual candidate schema: PASS, zero warnings", flush=True)
    require(report["draft_sha256"] == digest and report["warning_count"] == 0, "Revised schema validation differs")
    hcl = scan.render_hcl(revised)
    print("Exact revised HCL rendered; checking pinned local Docker/Checkov image.", flush=True)
    fresh = scan.run_scan(hcl, root, digest)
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
    except scan.ScannerPreflightError as error:
        print("BLOCKED: " + str(error) + " Saved schema retained; no AWS changes.", file=sys.stderr)
        sys.exit(1)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        # ValueError from require() is fixed verifier text; subclasses (e.g. JSON errors)
        # and external exceptions may contain private content and are not printed.
        reason = str(error) if type(error) is ValueError else type(error).__name__
        print("BLOCKED: " + reason + ". Keep private evidence; no AWS changes.", file=sys.stderr)
        sys.exit(1)
