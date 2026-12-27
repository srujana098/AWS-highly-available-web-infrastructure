"""Read-only deeper re-audit of selected private Project 1 archives."""
from pathlib import Path
import importlib.util
import ipaddress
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
    # The historical scan ran from a different directory than current CI.
    # Only normalize its immutable archived report after exact hash anchoring.
    # All entries must share one source-root prefix, have no traversal, and
    # match the exact two-component Terraform path and finding tuple.
    observed, prefixes = [], set()
    for f in failures:
        raw = f["file_path"]
        parts = Path(raw).parts
        check(len(parts) >= 2 and ".." not in parts and "\\" not in raw,
              "historical path shape")
        prefixes.add(parts[:-2])
        path = "/".join(parts[-2:])
        observed.append((f["check_id"], f["resource"], path))
    expected = {x for x in a.checkov.APPROVED if x[0] != "CKV_AWS_393"}
    exact = len(prefixes) == 1 and len(observed) == len(set(observed)) == 9 and set(observed) == expected
    print("  Consistent historical source root:", len(prefixes) == 1)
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


def task_records(value):
    if isinstance(value, list):
        return value
    for key in ("tasks", "taskArns", "Tasks", "TaskArns"):
        if isinstance(value.get(key), list):
            return value[key]
    if isinstance(value.get("task"), dict):
        return [value["task"]]
    return [value]


def field(value, *names):
    if not isinstance(value, dict):
        return None
    normalized = {re.sub(r"[^a-z0-9]", "", k.lower()): v for k, v in value.items()}
    for name in names:
        key = re.sub(r"[^a-z0-9]", "", name.lower())
        if key in normalized:
            return normalized[key]
    return None


def task_id(record):
    arn = record if isinstance(record, str) else field(record, "taskArn", "arn", "task", "id")
    if isinstance(arn, str) and re.fullmatch(r"arn:aws:ecs:us-east-1:[0-9]{12}:task/(?:project1-container-cluster/)?[0-9a-f]+", arn):
        return arn
    return None


def shape(value):
    # Key names only; never dump private values or ARNs.
    if isinstance(value, list):
        return f"list[{len(value)}]; first keys=" + str(sorted(a.safe_name(k) for k in value[0]) if value and isinstance(value[0], dict) else [])
    if isinstance(value, dict):
        return "keys=" + str(sorted(a.safe_name(k) for k in value))
    return type(value).__name__


def task_map_ids(value):
    # Historical self-healing tool stored {taskArn: metadata}, whereas the
    # standard ECS responses use taskArn fields in an array.
    if isinstance(value, dict):
        ids = {task_id(k) for k in value} - {None}
        if ids:
            check(len(ids) == len(value), "unexpected task map keys")
            return ids
    return {task_id(t) for t in task_records(value)} - {None}


def stage4_healing():
    folder = "stage4-self-healing-jhkEue"
    snapshots = {name: json_file(folder, name) for name in (
        "tasks-before.json", "selected-tasks.json", "replacement-tasks.json", "stopped-task.json",
        "service-before.json", "service-after.json", "final-results.json", "target-health-after.json")}
    try:
        old_ids = task_map_ids(snapshots["tasks-before.json"])
        new_ids = task_map_ids(snapshots["replacement-tasks.json"])
        selected = snapshots["selected-tasks.json"]
        survivor = task_id(selected["task_to_preserve"])
        stop = task_id(selected["task_to_stop"])
        stopped = one(snapshots["stopped-task.json"], "tasks")
        check(survivor is not None and stop is not None and survivor != stop
              and old_ids == {survivor, stop} and len(new_ids) == 2
              and survivor in new_ids and stop not in new_ids and len(new_ids-old_ids) == 1,
              "exact stopped/surviving/replacement task identities")
        check(task_id(stopped) == stop and stopped["lastStatus"] == "STOPPED",
              "selected stopped task status")
        before = one(snapshots["service-before.json"], "services")
        after = one(snapshots["service-after.json"], "services")
        check(before["taskDefinition"] == after["taskDefinition"]
              and before["desiredCount"] == after["desiredCount"] == after["runningCount"] == 2
              and app.stable(after, after["taskDefinition"]), "service stable on original revision")
        target_data = snapshots["target-health-after.json"]
        if isinstance(target_data, dict) and "TargetHealthDescriptions" in target_data:
            targets = target_data["TargetHealthDescriptions"]
            check(len(targets) == 2 and all(t["TargetHealth"]["State"] == "healthy" for t in targets),
                  "two healthy final targets")
        elif isinstance(target_data, list):
            check(len(target_data) == 2 and all(t["TargetHealth"]["State"] == "healthy" for t in target_data),
                  "two healthy final target records")
        elif isinstance(target_data, dict):
            # Historical compact target snapshots may be keyed by private IPv4.
            check(len(target_data) == 2 and all(ipaddress.IPv4Address(k).is_private for k in target_data),
                  "two private target keys")
            check(all((v if isinstance(v, str) else field(v, "State", "status")) == "healthy"
                      for v in target_data.values()), "two healthy final target states")
        else:
            print("  Target snapshot schema:", shape(target_data))
            check(False, "final target snapshot format")
        final = snapshots["final-results.json"]
        check(all(final[k] is True for k in ("automatic_replacement_verified", "desired_count_preserved",
                  "surviving_task_preserved", "target_cleanup_verified"))
              and final["website_checks"] == 66 and final["website_failures"] == 0 and not final["error"],
              "stored self-healing outcome")
        print("  Old tasks: 2; preserved: 1; stopped: 1; new: 1; healthy targets: 2")
    except (Exception, SystemExit):
        for name, value in snapshots.items():
            print("  " + name + ": " + shape(value))
            if isinstance(value, dict) and task_map_ids(value):
                vals = list(value.values())
                print("    task map value schema:", shape(vals[0]) if vals else "empty")
            records = task_records(value)
            if records and isinstance(records[0], dict) and name in (
                    "tasks-before.json", "selected-tasks.json", "replacement-tasks.json", "stopped-task.json"):
                print("    first record keys:", sorted(a.safe_name(k) for k in records[0]))
        raise


def stage4_scaling_activities():
    folder = a.directory("stage4-corrected-aws-cpu-J0qny8")
    matched = {}
    def visit(x):
        if isinstance(x, dict):
            if x.get("StatusCode") == "Successful" and x.get("ResourceId") == "service/project1-container-cluster/project1-secure-apache":
                m = re.search(r"desired count to (\d+)", x.get("Description", ""), re.I)
                if m and "policy" in x.get("Cause", "").lower():
                    matched[x.get("ActivityId", x["StartTime"])] = (x["StartTime"], int(m.group(1)))
            for v in x.values():
                visit(v)
        elif isinstance(x, list):
            for v in x:
                visit(v)
    for p in folder.glob("*.json"):
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= 20_000_000:
            try:
                visit(a.read_json(p))
            except (OSError, ValueError, TypeError, KeyError):
                continue
    counts = [n for t, n in sorted(matched.values())]
    print("  Recorded successful policy capacity sequence:", counts)
    check(any(counts[i:i+3] == [4, 3, 2] for i in range(len(counts))), "successful 4-3-2 policy sequence")


def stage2_final_archive():
    folder = "stage2-final-sypX8a"
    files = {name: json_file(folder, name) for name in (
        "repository.json", "current-scan.json", "current-lifecycle.json", "current-inventory.json")}
    try:
        value = files["repository.json"]
        repo = one(value, "repositories")
        if isinstance(repo, dict) and "repository" in repo:
            repo = one(repo, "repository")
        check(repo["repositoryName"] == app.NAME and repo["imageTagMutability"] == "IMMUTABLE"
              and repo["encryptionConfiguration"]["encryptionType"] == "AES256"
              and repo["imageScanningConfiguration"]["scanOnPush"], "registry controls")
        print("  Registry controls: PASS")
        scan = files["current-scan.json"]
        check(scan["imageScanStatus"]["status"] == "COMPLETE" and
              not any(scan["imageScanFindings"].get("findingSeverityCounts", {}).values()), "final archived scan")
        print("  Scan complete, zero findings: PASS")
        lc = files["current-lifecycle.json"]
        policy = json.loads(lc["lifecyclePolicyText"]) if "lifecyclePolicyText" in lc else lc
        rules = sorted(policy["rules"], key=lambda r: r["rulePriority"])
        check(len(rules) == 2 and [r["rulePriority"] for r in rules] == [1, 2]
              and all(r["action"] == {"type": "expire"} for r in rules)
              and rules[0]["selection"] == {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": 7}
              and rules[1]["selection"] == {"tagStatus": "tagged", "tagPrefixList": ["release-"], "countType": "imageCountMoreThan", "countNumber": 5},
              "exact lifecycle rules")
        print("  Lifecycle rules: PASS")
        inv = files["current-inventory.json"]
        if isinstance(inv, list):
            inventory = inv
        elif isinstance(inv, dict) and "imageIds" in inv:
            inventory = inv["imageIds"]
        else:
            inventory = list_items(inv, "imageDetails")
        expected = "sha256:1d097f969131f887134553d7bf662d943beb667a9cc15c577abd63e6a55ce4ff"
        check(any(x["imageDigest"] == expected and ("release-stage2-v3" == x.get("imageTag")
                  or "release-stage2-v3" in x.get("imageTags", [])) for x in inventory),
              "approved Stage 2 release retained")
        print("  Approved digest and tag retained: PASS")
        text = (a.directory(folder) / "terraform-plan.txt").read_text(errors="replace")
        check("No changes." in text or "0 to add, 0 to change, 0 to destroy" in text, "archived no-change plan")
    except (Exception, SystemExit):
        for name, value in files.items():
            print("  " + name + ": " + shape(value))
            if isinstance(value, dict):
                for key in ("repositories", "repository", "imageIds", "imageDetails", "imageScanStatus", "imageScanFindings"):
                    if key in value:
                        print("    " + key + ": " + shape(value[key]))
        raise


def stage1_lock_logs():
    folder = a.directory("project1-state-test-TwqkFI")
    first = (folder / "lock-test-first.log").read_text(errors="replace")
    second = (folder / "lock-test-second.log").read_text(errors="replace")
    # Strip terminal color sequences; do not print log bodies.
    clean = lambda text: re.sub(r"\x1b\[[0-9;]*m", "", text).lower()
    first, second = clean(first), clean(second)
    check("terraform_data.lock_test" in first and "apply complete" in first, "first lock operation completion")
    check("error acquiring the state lock" in second, "second operation rejected by state lock")
    check("apply complete" not in second, "second operation did not apply")


def stage0_provider_archive():
    folder = a.directory("project1-preflight-HVh8Ff")
    source = (folder / "main.tf").read_text()
    lock = (folder / ".terraform.lock.hcl").read_text()
    check("required_version" in source and "hashicorp/aws" in source
          and 'provider "registry.terraform.io/hashicorp/aws"' in lock
          and re.search(r'version\s*=\s*"6\.75\.0"', lock),
          "recorded Terraform AWS provider configuration/pin")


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
        ("Stage 2 final registry / lifecycle / plan archive", stage2_final_archive),
        ("Stage 3 historical runtime / target snapshot", stage3_runtime),
        ("Stage 3 historical certificate / redirect", stage3_dns),
        ("Stage 3 historical WAF block / redaction", stage3_waf),
        ("Stage 3 historical no-change plan", stage3_drift),
        ("Stage 4 final service/scaling/plan snapshot", stage4_final),
        ("Stage 4 temporary revisions inactive", stage4_cleanup),
        ("Stage 4 rollback status and service restoration", stage4_rollback),
        ("Stage 4 replacement tasks and stable service", stage4_healing),
        ("Stage 4 successful scaling policy activities", stage4_scaling_activities),
        ("Stage 0 historical provider configuration and lock", stage0_provider_archive),
        ("Stage 1 historical lock contention evidence", stage1_lock_logs),
    ]
    if "--pending-only" in sys.argv:
        wanted = ("Stage 2 final registry", "Stage 4 replacement tasks", "Stage 0 historical provider", "Stage 1 historical lock")
        tests = [(label, fn) for label, fn in tests if label.startswith(wanted)]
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
    print("\n=== EARLY-STAGE / SCALING EVIDENCE FILE NAMES ===")
    for folder in ("project1-preflight-HVh8Ff", "project1-state-test-TwqkFI", "project1-foundation-SppVzQ", "stage2-final-sypX8a", "ecr-policy-sUZXON", "ecr-pull-c35BKn", "ecr-scan-Igx721", "stage4-corrected-aws-cpu-J0qny8"):
        try:
            files = sorted(a.safe_name(p.name) for p in a.directory(folder).iterdir() if p.is_file())
            print(folder + ": " + ", ".join(files[:30]))
        except (OSError, ValueError):
            print(folder + ": REVIEW REQUIRED")
    print("Archived checks only. No AWS calls or file mutations. Raw evidence stays private.")


if __name__ == "__main__":
    main()
