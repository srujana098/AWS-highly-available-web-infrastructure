"""Fail closed unless raw Checkov results match the exact owner-approved findings."""
import hashlib
import json
import sys
from pathlib import Path

APPROVED = {
    ("CKV2_AWS_76", "aws_lb.app", "workload/service.tf"),
    ("CKV_AWS_136", "aws_ecr_repository.app", "workload/ecr.tf"),
    # Owner-approved scanner compatibility finding (2026-12-26; not suppressed).
    # Checkov 3.4.16 rejects immutable owner@ID/repo@ID; require exact reviewed source.
    ("CKV_AWS_393", "aws_iam_role.github_release", "workload/release-iam.tf"),
    ("CKV_AWS_260", 'aws_vpc_security_group_ingress_rule.web["80"]', "workload/security.tf"),
    *((check, resource, path)
      for check in ("CKV_AWS_18", "CKV_AWS_144", "CKV_AWS_145")
      for resource, path in (
          ("aws_s3_bucket.state", "bootstrap/main.tf"),
          ("aws_s3_bucket.access_logs", "workload/access-logs.tf"),
      )),
}


# Fail closed if ANY reviewed OIDC/IAM source byte changes. The saved-plan gate
# separately checks the resolved trust and complete identity policy and runs IAM simulations.
REVIEWED_RELEASE_IAM_SHA256 = "719442c097ec1425ee7ef095683ed4c07bdbf46cf9a971039799c67903773d21"
RELEASE_IAM_SOURCE = Path(__file__).resolve().parents[1] / "terraform/workload/release-iam.tf"


def verify_immutable_trust_source(path=RELEASE_IAM_SOURCE):
    if hashlib.sha256(Path(path).read_bytes()).hexdigest() != REVIEWED_RELEASE_IAM_SHA256:
        raise ValueError("Immutable OIDC trust/IAM source changed; re-review required")


def validate(report, exit_code):
    if exit_code != 1:
        raise ValueError(f"Expected raw Checkov exit 1, got {exit_code}")
    if isinstance(report, list):
        if len(report) != 1:
            raise ValueError("Expected exactly one Terraform report")
        report = report[0]
    if report["check_type"] != "terraform":
        raise ValueError("Unexpected scanner framework")
    summary = report["summary"]
    results = report["results"]
    failures = results["failed_checks"]
    if (
        str(summary["checkov_version"]) != "3.4.16"
        or summary["passed"] <= 0
        or summary["resource_count"] < 64
        or summary["skipped"] != 0
        or summary["parsing_errors"] != 0
        or results.get("skipped_checks")
        or results.get("parsing_errors")
        or summary["failed"] != len(failures)
        or summary["passed"] != len(results["passed_checks"])
    ):
        raise ValueError("Unexpected Checkov summary, coverage, or report integrity")
    observed = [
        (f["check_id"], f["resource"], f["file_path"].removeprefix("/scan/").lstrip("/"))
        for f in failures
    ]
    if len(observed) != len(set(observed)):
        raise ValueError("Duplicate findings")
    if set(observed) != APPROVED:
        raise ValueError(
            f"Unexpected findings: {sorted(set(observed) - APPROVED)}; "
            f"missing approved findings (review required): {sorted(APPROVED - set(observed))}"
        )
    return summary


def main():
    try:
        summary = validate(json.loads(Path(sys.argv[1]).read_text()), int(sys.argv[2]))
        verify_immutable_trust_source()
    except (ValueError, KeyError, TypeError, OSError, IndexError) as exc:
        print(f"Checkov gate BLOCKED: {exc}", file=sys.stderr)
        return 1
    print("CKV_AWS_393: owner-approved scanner compatibility finding; exact IAM source verified (not skipped).")
    print(f"Checkov gate PASS: {summary['passed']} passed; "
          f"{summary['failed']} exact owner-approved findings; "
          f"{summary['resource_count']} resources; no skipped checks or parsing errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
