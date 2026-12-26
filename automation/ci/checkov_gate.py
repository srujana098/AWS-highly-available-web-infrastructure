"""Fail closed unless raw Checkov results match the nine owner-approved findings."""
import json
import sys
from pathlib import Path

APPROVED = {
    ("CKV2_AWS_76", "aws_lb.app", "workload/service.tf"),
    ("CKV_AWS_136", "aws_ecr_repository.app", "workload/ecr.tf"),
    ("CKV_AWS_260", 'aws_vpc_security_group_ingress_rule.web["80"]', "workload/security.tf"),
    *((check, resource, path)
      for check in ("CKV_AWS_18", "CKV_AWS_144", "CKV_AWS_145")
      for resource, path in (
          ("aws_s3_bucket.state", "bootstrap/main.tf"),
          ("aws_s3_bucket.access_logs", "workload/access-logs.tf"),
      )),
}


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
    except (ValueError, KeyError, TypeError, OSError, IndexError) as exc:
        print(f"Checkov gate BLOCKED: {exc}", file=sys.stderr)
        return 1
    print(f"Checkov gate PASS: {summary['passed']} passed; "
          f"{summary['failed']} exact owner-approved findings; "
          f"{summary['resource_count']} resources; no skipped checks or parsing errors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
