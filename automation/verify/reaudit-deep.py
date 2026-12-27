"""Read-only deeper re-audit of selected private Project 1 archives."""
from pathlib import Path
import importlib.util
import json
import re
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("archived", HERE / "reaudit-contents.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
app = a.post.app
waf = a.load_module("waf", HERE / "stage6-iam-waf.py")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def json_file(folder, name):
    return a.read_json(a.directory(folder) / name)


def one(value, key):
    if isinstance(value, dict) and key in value:
        value = value[key]
    if isinstance(value, list):
        check(len(value) == 1, key + " count")
        return value[0]
    check(isinstance(value, dict), key + " shape")
    return value


def list_items(value, key):
    if isinstance(value, dict):
        value = value[key]
    check(isinstance(value, list), key + " list shape")
    return value


def summary_checkov(folder, expected_hash, count):
    path = a.directory(folder) / "checkov.json"
    actual = a.sha(path)
    print("  Checksum matches tracker:", actual == expected_hash)
    print("  Actual SHA256:", actual)
    report = a.read_json(path)
    if isinstance(report, list):
        check(len(report) == 1, "report count")
        report = report[0]
    summary = report["summary"]
    results = report["results"]
    fields = ("passed", "failed", "resource_count", "skipped", "parsing_errors", "checkov_version")
    print("  Summary:", {k: summary.get(k) for k in fields
                              if isinstance(summary.get(k), (int, float, str))})
    failures = results["failed_checks"]
    observed = []
    for f in failures:
        raw = f["file_path"]
        path = raw.removeprefix("/scan/").lstrip("/")
        observed.append((f["check_id"], f["resource"], path))
    expected = {x for x in a.checkov.APPROVED if x[0] != "CKV_AWS_393"}
    exact = len(observed) == len(set(observed)) == 9 and set(observed) == expected
    print("  Exact approved findings:", exact)
    if not exact:
        for cid, resource, path in sorted(set(observed) - expected):
            safe_resource = resource if re.fullmatch(r'[A-Za-z0-9_.\[\]"-]{1,120}', resource) else "[redacted]"
            # Show only a repository-relative path or final two components.
            parts = Path(path).parts
            safe_path = "/".join(parts[-2:]) if len(parts) >= 2 else "[redacted]"
            print("  Unmatched tuple:", cid if re.fullmatch(r"CKV[A-Z0-9_]+", cid) else "[redacted]", safe_resource, safe_path)
    metrics = (report["check_type"] == "terraform"
               and str(summary.get("checkov_version")) == "3.4.16"
               and summary["passed"] == len(results["passed_checks"]) == 163
               and summary["failed"] == len(failures) == 9
               and summary["resource_count"] == count
               and summary["skipped"] == summary["parsing_errors"] == 0
               and not results.get("skipped_checks") and not results.get("parsing_errors"))
    print("  Report counts and structure:", metrics)
    check(actual == expected_hash and metrics and exact, "checksum/count/finding reconciliation")


def service_tasks(folder, service_file, task_file, target_file, count=2):
    s = one(json_file(folder, service_file), "services")
    check(s.get("status") == "ACTIVE" and s["desiredCount"] == s["runningCount"] == count
          and s["pendingCount"] == 0, "service capacity")
    deployments = s["deployments"]
    check(len(deployments) == 1 and deployments[0]["rolloutState"] == "COMPLETED",
          "stable deployment")
    check(s["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"] == "DISABLED",
          "private network")
    a.post.verify_tasks(json_file(folder, task_file), json_file(folder, target_file),
                        s["taskDefinition"], app.BASELINE, count)
    return s


def stage3_runtime():
    folder = "runtime-verify-RTDTcI"
    s = service_tasks(folder, "service.json", "tasks.json", "target-health.json")
    lb = one(json_file(folder, "load-balancer.json"), "LoadBalancers")
    check(lb["State"]["Code"] == "active" and len(lb["AvailabilityZones"]) >= 2,
          "load balancer state/AZ")


def stage3_dns():
    folder = "certificate-final-Zr3jsR"
    cert = one(json_file(folder, "certificate.json"), "Certificate")
    check(cert["Status"] == "ISSUED" and cert["DomainName"] == "cloudproject.projectstackhub.com"
          and cert["RenewalEligibility"] == "ELIGIBLE" and cert.get("InUseBy"), "certificate attachment")
    check(all(x["ValidationStatus"] == "SUCCESS" for x in cert["DomainValidationOptions"]),
          "domain validation")
    text = (a.directory(folder) / "redirect.txt").read_text(errors="replace").lower()
    check("301" in text and "https://cloudproject.projectstackhub.com" in text, "redirect record")


def stage3_waf():
    folder = "waf-retest-b4pMdD"
    path = (a.directory(folder) / "test-path.txt").read_text().strip()
    events = list_items(json_file(folder, "waf-events.json"), "events")
    check(waf.check_event(events, path), "exact WAF event correlation")


def stage3_drift():
    plan = json_file("bug022-retest-6hIerD", "workload-plan.json")
    changes = [r for r in plan["resource_changes"] if r["mode"] == "managed"
               and r["change"]["actions"] != ["no-op"]]
    check(not changes and not plan.get("errored", False), "managed changes remain")


def stage4_final():
    folder = "stage4-final-audit-k1pbvm"
    service_tasks(folder, "service.json", "running-tasks.json", "target-health.json")
    target = one(json_file(folder, "scaling-target.json"), "ScalableTargets")
    policy = one(json_file(folder, "scaling-policy.json"), "ScalingPolicies")
    a.post.verify_scaling(target, policy)
    p = json_file(folder, "final-plan.json")
    check(not p.get("errored", False) and not [
          r for r in p["resource_changes"]
          if r["mode"] == "managed" and r["change"]["actions"] != ["no-op"]], "final managed plan changes")


def stage4_cleanup():
    for n in (2, 3):
        t = one(json_file("stage4-final-cleanup-l2AXbF", f"revision-{n}-inactive.json"), "taskDefinition")
        check(t.get("family") == app.NAME and t.get("revision") == n
              and t.get("status") == "INACTIVE", "temporary revision cleanup")


def statuses(value):
    if isinstance(value, dict):
        for k, v in value.items():
            if k.lower() in ("status", "rolloutstate", "deploymentstatus") and isinstance(v, str):
                yield v
            yield from statuses(v)
    elif isinstance(value, list):
        for v in value:
            yield from statuses(v)


def stage4_rollback():
    folder = "stage4-automatic-rollback-ivUxz5"
    proof = json_file(folder, "automatic-rollback-proof.json")
    check("ROLLBACK_SUCCESSFUL" in set(statuses(proof)), "rollback success status in proof")
    before = one(json_file(folder, "service-before.json"), "services")
    after = one(json_file(folder, "service-after.json"), "services")
    check(before["taskDefinition"] == after["taskDefinition"] and app.stable(after, after["taskDefinition"]),
          "original service revision restored")


def stage4_healing():
    folder = "stage4-self-healing-jhkEue"
    old = list_items(json_file(folder, "tasks-before.json"), "tasks")
    new = list_items(json_file(folder, "replacement-tasks.json"), "tasks")
    old_ids = {t["taskArn"] for t in old}
    new_ids = {t["taskArn"] for t in new}
    check(len(old_ids) == 2 and len(new_ids) == 2 and len(new_ids - old_ids) == 1,
          "exactly one replacement task")
    check(all(t["lastStatus"] == "RUNNING" for t in new), "replacement running")
    before = one(json_file(folder, "service-before.json"), "services")
    after = one(json_file(folder, "service-after.json"), "services")
    check(before["taskDefinition"] == after["taskDefinition"] and app.stable(after, after["taskDefinition"]),
          "service stable on original revision")


def stage2_scan():
    folder = a.directory("ecr-scan-Igx721")
    expected = "0bb9bea74eb4dbbb8e45b7ddb603f59294a11d76068fbffb79a667f0f940de58"
    candidates = [p for p in folder.glob("*.json") if p.is_file() and not p.is_symlink()
                  and p.stat().st_size <= 100_000_000 and a.sha(p) == expected]
    check(len(candidates) == 1, "exact recorded scan report checksum")
    scan = a.read_json(candidates[0])
    check(scan["imageScanStatus"]["status"] == "COMPLETE"
          and not any(scan["imageScanFindings"].get("findingSeverityCounts", {}).values()),
          "completed zero-finding scan")


def main():
    tests = [
        ("Stage 3 Checkov archive reconciliation", lambda: summary_checkov(
            "checkov-final-pTNW3V", "54bbd19da3d371ed05c0f20806c0866408ae5c7afdf3553b306926062e1b1ae7", 64)),
        ("Stage 4 Checkov archive reconciliation", lambda: summary_checkov(
            "stage4-checkov-rqYBCB", "7933e06eb36575d6e1126aafdbed8ebb3dc9cc9bc1fe8a45f9878722f6d24f32", 66)),
        ("Stage 2 historical ECR scan checksum and findings", stage2_scan),
        ("Stage 3 historical runtime / target snapshot", stage3_runtime),
        ("Stage 3 historical certificate / redirect", stage3_dns),
        ("Stage 3 historical WAF block / redaction", stage3_waf),
        ("Stage 3 historical no-change plan", stage3_drift),
        ("Stage 4 final service/scaling/plan snapshot", stage4_final),
        ("Stage 4 temporary revisions inactive", stage4_cleanup),
        ("Stage 4 rollback status and service restoration", stage4_rollback),
        ("Stage 4 replacement tasks and stable service", stage4_healing),
    ]
    passed = 0
    print("=== SELECTED RAW ARCHIVE RECHECKS ===")
    for label, fn in tests:
        try:
            fn()
        except (Exception, SystemExit) as exc:
            # Only labels authored by this script are printed, not AWS data.
            detail = str(exc) if type(exc) is ValueError and re.fullmatch(r"[A-Za-z0-9 /._-]{1,80}", str(exc)) else type(exc).__name__
            print(label + ": REVIEW REQUIRED (" + detail + ")")
        else:
            passed += 1
            print(label + ": PASS")
    print(f"Selected archive checks passed: {passed}/{len(tests)}")
    print("\n=== EXTRA PROJECT EVIDENCE NAMES (not contents) ===")
    names = set()
    pattern = re.compile(r"^(stage[014](?:[-.]|$)|project1[-.]|bootstrap[-.]|backend[-.]|s3[-.]|state[-.](?:lock|recover|audit|backup)|scaling[-.]|lock[-.]|tfstate[-.])", re.I)
    for root in a.ROOTS:
        if root.is_dir():
            for p in root.iterdir():
                if p.is_dir() and pattern.match(p.name):
                    names.add(a.safe_name(p.name))
    print(", ".join(sorted(names)[:100]))
    print("\n=== STAGE 2 FINAL EVIDENCE FILE NAMES ===")
    for folder in ("stage2-final-sypX8a", "ecr-policy-sUZXON", "ecr-pull-c35BKn", "ecr-scan-Igx721"):
        try:
            files = sorted(a.safe_name(p.name) for p in a.directory(folder).iterdir() if p.is_file())
            print(folder + ": " + ", ".join(files[:30]))
        except (OSError, ValueError):
            print(folder + ": REVIEW REQUIRED")
    print("Archived checks only. No AWS calls or file mutations. Raw evidence stays private.")


if __name__ == "__main__":
    main()
