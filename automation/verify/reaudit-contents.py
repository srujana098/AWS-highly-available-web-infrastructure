"""Recheck selected archived Project 1 evidence without making AWS calls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inventory = load_module("inventory", HERE / "reaudit-evidence.py")
checkov = load_module("checkov", HERE.parent / "ci/checkov_gate.py")
post = load_module("post", HERE / "stage5-post-release.py")
iam = load_module("iam", HERE / "stage6-iam-plan.py")
home = Path.home()
ROOTS = [home / ".local/share/project1-security", home,
         home / "project1-plan-fQHspC", Path("/tmp")]


def require(ok):
    if not ok:
        raise ValueError("Evidence does not match expected check")


def directory(name):
    paths = [p / name for p in ROOTS if (p / name).is_dir()]
    require(len(paths) == 1)
    return paths[0]


def read_json(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 100_000_000)
    return json.loads(path.read_text())


def sha(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 100_000_000)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def historical_checkov(directory_name, expected_hash, resource_count):
    folder = directory(directory_name)
    files = [p for p in folder.glob("*.json")
             if p.is_file() and not p.is_symlink() and p.stat().st_size <= 100_000_000]
    matches = [p for p in files if sha(p) == expected_hash]
    require(len(matches) == 1)
    report = read_json(matches[0])
    if isinstance(report, list):
        require(len(report) == 1)
        report = report[0]
    summary = report["summary"]
    results = report["results"]
    require(report["check_type"] == "terraform" and str(summary["checkov_version"]) == "3.4.16")
    require(summary["passed"] == len(results["passed_checks"]) == 163
            and summary["failed"] == len(results["failed_checks"]) == 9
            and summary["resource_count"] == resource_count
            and summary["skipped"] == summary["parsing_errors"] == 0
            and not results.get("skipped_checks") and not results.get("parsing_errors"))
    observed = [(f["check_id"], f["resource"],
                 f["file_path"].removeprefix("/scan/").lstrip("/"))
                for f in results["failed_checks"]]
    expected = {x for x in checkov.APPROVED if x[0] != "CKV_AWS_393"}
    require(len(observed) == len(set(observed)) == 9 and set(observed) == expected)


def release_snapshot():
    path = directory("stage5-post-release-wi5uujns")
    baseline = read_json(directory("stage5-iam-plan-psvTYN") / "plan.json")
    account = baseline["variables"]["expected_account_id"]["value"]
    require(re.fullmatch(r"[0-9]{12}", account))
    app = post.app
    def load(label):
        return read_json(path / (label + ".json"))
    service = app.single(load("service")["services"], "service")
    app.safe_service(service)
    arn = service["taskDefinition"]
    require(arn.startswith(f"arn:aws:ecs:{app.REGION}:{account}:task-definition/{app.NAME}:")
            and app.stable(service, arn))
    new = load("new")["taskDefinition"]
    old = load("original")["taskDefinition"]
    require(new["revision"] == 6 and old["revision"] == 1 and new["taskDefinitionArn"] == arn)
    registry = f"{account}.dkr.ecr.{app.REGION}.amazonaws.com"
    require(app.safe_task(old, registry, account) == app.BASELINE)
    digest = app.safe_task(new, registry, account)
    app.verify_revision(old, new, f"{registry}/{app.NAME}@{digest}")
    for label, expected in (("published", digest), ("rollback", app.BASELINE)):
        require(app.single(load(label)["imageDetails"], "ECR image")["imageDigest"] == expected)
    arns = load("task-list")["taskArns"]
    snapshots = load("tasks")
    require(len(arns) == service["runningCount"] == service["desiredCount"] == 2)
    require(set(arns) == {t["taskArn"] for t in snapshots["tasks"]})
    post.verify_tasks(snapshots, load("targets"), arn, digest, len(arns))
    post.verify_scaling(app.single(load("target")["ScalableTargets"], "target"),
                        app.single(load("policy")["ScalingPolicies"], "policy"))


def release_plan_log():
    path = directory("stage5-post-release-wi5uujns") / "plan.log"
    require(path.is_file() and not path.is_symlink() and path.stat().st_size < 10_000_000)
    text = path.read_text(errors="replace")
    require("No changes." in text or "0 to add, 0 to change, 0 to destroy" in text)


def stage6_checksums_and_plan():
    path = directory("stage6-iam-plan-6qtwv5h4")
    manifest = path / "evidence.sha256"
    require(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size < 10000)
    expected = {"execution-trust.tfplan", "plan.json", "state-before.tfstate",
                "commit.txt", "trust-before.json", "service-before.json"}
    seen = set()
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name in expected and name not in seen and re.fullmatch(r"[0-9a-f]{64}", digest))
        require(sha(path / name) == digest)
        seen.add(name)
    require(seen == expected)
    require((path / "commit.txt").read_text().strip() == "ce23dbaf8de482d9f9774364535993455061c9d8")
    baseline = read_json(directory("stage5-iam-plan-psvTYN") / "plan.json")
    plan = read_json(path / "plan.json")
    account = baseline["variables"]["expected_account_id"]["value"]
    require(re.fullmatch(r"[0-9]{12}", account))
    require(iam.verify_plan(plan, account, baseline))
    require(read_json(path / "trust-before.json") == iam.original_trust())


def safe_name(name):
    return re.sub(r"[0-9]{12,}", "[redacted]", name) if re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) else "[redacted-name]"


def main():
    checks = [
        ("Stage 3: exact archived Checkov report", lambda: historical_checkov(
            "checkov-final-pTNW3V", "54bbd19da3d371ed05c0f20806c0866408ae5c7afdf3553b306926062e1b1ae7", 64)),
        ("Stage 4: exact archived Checkov report", lambda: historical_checkov(
            "stage4-checkov-rqYBCB", "7933e06eb36575d6e1126aafdbed8ebb3dc9cc9bc1fe8a45f9878722f6d24f32", 66)),
        ("Stage 5: saved release, task, target, scaling snapshots", release_snapshot),
        ("Stage 5: saved no-change plan log", release_plan_log),
        ("Stage 6: six artifact checksums and exact saved plan", stage6_checksums_and_plan),
    ]
    passed = 0
    print("=== ARCHIVED CONTENT CHECKS ===")
    for label, run in checks:
        try:
            run()
        except (Exception, SystemExit) as exc:
            print(label + ": REVIEW REQUIRED (" + type(exc).__name__ + ")")
        else:
            passed += 1
            print(label + ": PASS")
    print(f"Archived checks passed: {passed}/{len(checks)}")
    print("Archive checks are not a new live AWS test or formal stage acceptance.")
    print("\n=== STAGE 0–2 POSSIBLE EVIDENCE DIRECTORIES ===")
    # Only list names, not contents, in the known project evidence base or
    # explicitly stage-related top-level folders. Do not read unrelated files.
    candidates = set()
    pattern = re.compile(r"^(stage[012](?:[-.]|$)|bootstrap[-.]|backend[-.]|ecr[-.]|trivy[-.]|hadolint[-.]|docker[-.]|state[-.](?:lock|recover|audit|backup)|v[234]-final-)", re.I)
    for root in ROOTS:
        if root.is_dir():
            for path in root.iterdir():
                if path.is_dir() and pattern.match(path.name):
                    candidates.add(safe_name(path.name))
    for name in sorted(candidates)[:100]:
        print(name)
    print(f"Possible directories: {len(candidates)} (names only; not verified)")
    print("\n=== STAGE 3–4 FILE INDEX (names only) ===")
    for stage in ("Stage 3", "Stage 4"):
        for name in inventory.EVIDENCE[stage]:
            try:
                folder = directory(name)
                files = sorted(safe_name(p.name) for p in folder.iterdir()
                               if p.is_file() and not p.is_symlink()
                               and p.suffix.lower() in (".json", ".log", ".txt", ".sha256", ".tfplan", ".tfstate"))
                print(name + ": " + ", ".join(files[:25]) + (f" (+{len(files)-25} more)" if len(files) > 25 else ""))
            except (OSError, ValueError):
                print(name + ": REVIEW REQUIRED")
    print("\nNo AWS calls, no files modified. Share summary only; keep raw evidence private.")


if __name__ == "__main__":
    main()
