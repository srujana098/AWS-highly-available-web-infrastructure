"""Resolve exactly the aggregate ECS check from the owner-run native audit; two AWS reads only."""
from collections import Counter
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("native", Path(__file__).with_name("stage6-native-security-audit.py"))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
require = native.require
EXPECTED_COUNTS = {"PASS": 55, "FAIL": 1, "REVIEW": 4, "PENDING": 3}
MAX_READS = 2


def original_result(folder, private):
    folder = native.gate.scope.checked_folder(folder, private, "stage6-native-security-audit-")
    hashes = native.complete_manifest(folder)
    require(set(hashes) == {"results.json"}, "Unexpected native audit evidence")
    report = json.loads((folder / "results.json").read_text())
    require(report.get("aws_reads") == 53 and report.get("aws_mutations") is False
            and report.get("formal_acceptance") is False and report.get("full_prowler_equivalence") is False,
            "Unexpected original native audit boundary")
    checks = report["checks"]
    require(len(checks) == 63 and set(x["area"] for x in checks) == set(native.AREAS)
            and len({(x["area"], x["control"]) for x in checks}) == 63
            and Counter(x["status"] for x in checks) == EXPECTED_COUNTS
            and report["counts"] == EXPECTED_COUNTS,
            "Original report differs from owner-reported 55/1/4/3")
    failures = [x for x in checks if x["status"] == "FAIL"]
    require(failures == [{"area":"ECS","control":native.ECS_COMBINED_CONTROL,"status":"FAIL"}],
            "Unexpected failed control")
    return report, hashes["results.json"]


def service_record(response, scope):
    require(not response.get("failures"), "Service lookup failed")
    e = native.exact_rows(response, "services", "serviceArn", [scope["service"]])[scope["service"]]
    require(e.get("clusterArn") == scope["cluster"] and e.get("taskDefinition") ==
            scope["values"][native.gate.ADDRESS]["task_definition"]
            and e.get("status") == "ACTIVE" and e.get("launchType") == "FARGATE",
            "Reviewed service scope/state changed")
    return e


def review(reader, scope):
    require(reader("sts", "get-caller-identity").get("Account") == scope["account"], "AWS account mismatch")
    response = reader("ecs", "describe-services", "--cluster", scope["cluster"],
                      "--services", scope["service"], "--include", "TAGS")
    return native.ecs_control_states(service_record(response, scope))


def print_states(label, states):
    print(label, flush=True)
    for control, state in states.items():
        print(f'  {state["status"]}: {control} | observed={state["observed"]}', flush=True)


def main():
    require(len(sys.argv) == 6, "Usage: recheck FINAL_AUDIT TAG_APPLY BOOTSTRAP_DRIFT TRAIL_DISCOVERY NATIVE_AUDIT")
    private = Path.home() / ".local/share/project1-security"
    scope = native.preflight(sys.argv[1:5], private)
    original, digest = original_result(Path(sys.argv[5]), private)
    applied = native.gate.scope.checked_folder(Path(sys.argv[2]), private, "stage6-ecs-cost-tag-apply-")
    # Final post-apply snapshot: read #10 is the exact DescribeServices call with TAGS.
    historical = native.ecs_control_states(service_record(json.loads((applied / "read-10.stdout").read_text()), scope))
    print("Original audit checksum verified; retain 55 PASS, 4 REVIEW, 3 PENDING; isolate only the one ECS FAIL.", flush=True)
    print_states("Historical post-tag-apply service metadata (not current):", historical)
    print("Two single-attempt AWS reads: account identity and exact ECS service metadata including TAGS.", flush=True)
    print("No Terraform, task launch/restart, tag writes, cost query, or other AWS calls. API usage may be metered.", flush=True)
    require(input("Type RECHECK-PROJECT1-ECS to approve: ").strip() == "RECHECK-PROJECT1-ECS", "Owner approval missing")
    reader = native.Reader()
    def bounded(service, operation, *args):
        require(reader.calls < MAX_READS, "Exceeded targeted review call count")
        return reader(service, operation, *args)
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage6-native-ecs-recheck-", dir=private))
    print("Private evidence directory:", out, flush=True)
    try:
        current = review(bounded, scope)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        current = {label: {"observed":"UNAVAILABLE", "status":"BLOCKED"} for label in native.ECS_CONTROL_LABELS}
    print_states("Current exact ECS controls:", current)
    passed = all(x["status"] == "PASS" for x in current.values())
    report = {"checked_at_utc":datetime.now(timezone.utc).isoformat(), "source_audit_sha256":digest,
              "source_audit_checked_at_utc":original["checked_at_utc"], "retained_prior_counts":EXPECTED_COUNTS,
              "historical_applied_controls":historical,"current_controls":current,
              "aggregate_failure_resolved_by_current_sample":passed,
              "aws_reads":reader.calls,"aws_mutations":False,"formal_acceptance":False}
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    (out / "checksums.txt").write_text(native.apply.digest(out / "results.json") + "  results.json\n")
    if passed:
        print("The one combined ECS finding is resolved in this current sample. 55 prior PASS retained + 4 current PASS.")
        print("Original result preserved; no evidence that the old failure was a specific AWS setting or drift.")
    else:
        print("The combined finding remains open; only the non-PASS field(s) need review.")
    print(f"AWS reads: {reader.calls}; AWS changes: none. Stage 6 formal acceptance still pending.")
    return 0 if passed else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, TypeError, AttributeError, OSError, EOFError, KeyboardInterrupt, subprocess.SubprocessError):
        print("BLOCKED: historical evidence, scope, owner approval, or AWS read. No AWS changes.", file=sys.stderr)
        sys.exit(1)
