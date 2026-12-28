"""Prepare and verify a saved, tag-propagation-only plan. Never apply or tag."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tags = load("stage6-ecs-cost-tags")
scope = load("stage7-cloudtrail-scope")
require = tags.require
REGION = tags.REGION
PROJECT = tags.PROJECT
BASE = "cce692a0a723e74a74c44c80ff4ca40bda2cc545"
SOURCE = "automation/terraform/workload/service.tf"
ADDRESS = "aws_ecs_service.app"
ANCHOR = b'  launch_type                        = "FARGATE"\n'
ADDITION = b'  propagate_tags                     = "SERVICE"\n'


def exact_source(before, after):
    require(before.count(ANCHOR) == 1 and after == before.replace(ANCHOR, ANCHOR + ADDITION),
            "Terraform source differs beyond the exact tag-propagation addition")


def tag_evidence(e):
    require(e == {"service_project_tag": "MATCH", "propagate_tags": "NONE",
        "ecs_managed_tags": False, "running_task_count": 2,
        "task_project_tag_counts": {"MATCH": 0, "MISSING": 2, "OTHER_VALUE": 0, "NOT_RETURNED": 0},
        "actual_historical_cost_verified": False, "aws_mutations": False,
        "formal_acceptance": False, "aws_reads": 4}, "Archived tag finding differs")


def managed(plan):
    rows = [r for r in plan["resource_changes"] if r["mode"] == "managed"]
    require(len(rows) == 63 and len({r["address"] for r in rows}) == 63,
            "Expected exactly 63 distinct managed resources")
    return {r["address"]: r["change"] for r in rows}


def unknown(v):
    if isinstance(v, dict):
        return any(unknown(x) for x in v.values())
    if isinstance(v, list):
        return any(unknown(x) for x in v)
    return v is True


def verify_plan(plan, archived, account, cluster, service):
    require(not plan.get("errored", False) and plan.get("complete", True)
            and plan.get("applyable", True) and not plan.get("deferred_changes")
            and not plan.get("resource_drift"), "Incomplete, deferred or drifted plan")
    require(plan["variables"] == archived["variables"]
            and plan["variables"]["expected_account_id"]["value"] == account,
            "Terraform inputs differ from verified baseline")
    old, new = managed(archived), managed(plan)
    require(set(old) == set(new), "Managed addresses differ")
    require(all(ch["actions"] == ["no-op"] for ch in old.values()), "Archived plan not no-op")
    require([addr for addr, ch in new.items() if ch["actions"] != ["no-op"]] == [ADDRESS],
            "Only one service change allowed")
    for addr, ch in new.items():
        before, after = ch["before"], ch["after"]
        require(isinstance(before, dict) and isinstance(after, dict)
                and not ch.get("replace_paths"), "Unexpected managed replacement or missing values")
        for key in ("id", "arn"):
            if key in old[addr]["after"]:
                require(before.get(key) == old[addr]["after"][key], "Managed identity differs from archive")
        if addr != ADDRESS:
            require(before == after, "Unexpected no-op resource value change")
    ch = new[ADDRESS]
    before, after = ch["before"], ch["after"]
    require(ch["actions"] == ["update"] and before == old[ADDRESS]["after"]
            and before.get("name") == service.rsplit("/", 1)[-1]
            and before.get("cluster") == cluster and before.get("launch_type") == "FARGATE"
            and before.get("desired_count") == 2
            and before.get("tags_all", {}).get("Project") == PROJECT
            and before.get("force_new_deployment") in (None, False)
            and before.get("enable_ecs_managed_tags") in (None, False)
            and before.get("propagate_tags") in (None, "", "NONE")
            and after == {**before, "propagate_tags": "SERVICE"}
            and not unknown(ch.get("after_unknown", {}))
            and not ch.get("importing"), "Proposed update is not the exact reviewed service tag setting")
    require(all(r["change"]["actions"] in (["no-op"], ["read"])
            for r in plan["resource_changes"] if r["mode"] != "managed"),
            "Unexpected non-managed action")
    require(all(c["actions"] == ["no-op"] for c in plan.get("output_changes", {}).values()),
            "Unexpected output changes")
    return True


def main():
    require(len(sys.argv) == 4, "Usage: stage6-ecs-cost-tag-plan.py STAGE6_FINAL_AUDIT_DIR TAG_EVIDENCE_DIR STAGE3_DRIFT_DIR")
    private = Path.home() / ".local/share/project1-security"
    archived, result, count = tags.baseline.archive.read_archive(Path(sys.argv[1]), private)
    account, cluster, service, _, target, *_ = tags.baseline.scope(archived, result)
    cert = archived["variables"]["certificate_arn"]["value"]
    require(re.fullmatch(r"arn:aws:acm:" + REGION + ":" + account + r":certificate/[a-fA-F0-9-]+", cert),
            "Archived certificate input differs")
    evidence = scope.checked_folder(Path(sys.argv[2]), private, "stage6-ecs-cost-tags-")
    tag_evidence(scope.digest_entry(evidence, "results.json", "checksums.txt"))
    drift = scope.checked_folder(Path(sys.argv[3]), private, "final-drift-")
    bucket, _ = scope.state_identity(scope.digest_entry(drift, "bootstrap-before.tfstate", "state-checksums.txt"))
    root = Path(__file__).resolve().parents[2]
    tf = root / "automation/terraform/workload"
    backend = tf / ".terraform/terraform.tfstate"
    require(backend.is_file() and not backend.is_symlink(), "Local initialized backend is missing")
    scope.backend_identity(json.loads(backend.read_text()), bucket)
    require(not os.environ.get("TF_DATA_DIR"), "Unexpected TF_DATA_DIR override")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("TF_CLI_ARGS", "TF_VAR_")) and k != "TF_WORKSPACE"}
    env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off",
               AWS_MAX_ATTEMPTS="1", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=cert)
    def git(*args):
        p = subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, timeout=30)
        require(p.returncode == 0, "Git verification failed")
        return p.stdout
    require(git("branch", "--show-current").strip() == b"feature/terraform-docker-automation"
            and not git("status", "--porcelain").strip(), "Wrong branch or dirty working tree")
    require(git("diff", "--name-only", BASE, "HEAD", "--", "automation/terraform").decode().splitlines()
            == [SOURCE], "Unexpected Terraform source changes")
    exact_source(git("show", BASE + ":" + SOURCE), (root / SOURCE).read_bytes())
    print(f"Archived evidence ({count} checksums), confirmed tag gap, exact backend and one source addition: PASS", flush=True)
    print("Plan only: 5 scoped AWS reads plus Terraform refresh/state read and temporary backend lock; usage may be metered.", flush=True)
    print("No apply, tag changes, new resources, task restart, or deployment.", flush=True)
    require(input("Type PLAN-PROJECT1-COST-TAGS to approve: ").strip() == "PLAN-PROJECT1-COST-TAGS",
            "Owner did not approve plan")
    read = tags.ReadOnly()
    live = tags.review(read, account, cluster, service)
    tag_evidence({**live, "aws_reads": read.calls})
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage6-ecs-cost-tag-plan-", dir=private))
    print("Private evidence directory:", out, flush=True)
    def call(label, argv, codes=(0,), timeout=120):
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, timeout=timeout)
        (out / (label + ".stderr")).write_bytes(p.stderr)
        (out / (label + ".stdout")).write_bytes(p.stdout)
        require(p.returncode in codes, label + " failed; keep private diagnostics")
        return p.stdout
    data = json.loads(call("targets", ["aws", "elbv2", "describe-target-health", "--target-group-arn", target,
                                      "--region", REGION, "--output", "json", "--no-cli-pager"], timeout=45))
    targets = data["TargetHealthDescriptions"]
    require(len(targets) == 2 and all(t["TargetHealth"]["State"] == "healthy" for t in targets),
            "Project targets not healthy")
    print("Live two untagged tasks, matching service, no propagation and two healthy targets: PASS", flush=True)
    prefix = ["terraform", "-chdir=" + str(tf)]
    require(call("workspace", prefix + ["workspace", "show"]).strip() == b"default",
            "Unexpected Terraform workspace")
    (out / "commit.txt").write_bytes(git("rev-parse", "HEAD"))
    (out / "terraform-tree.txt").write_bytes(git("rev-parse", "HEAD:automation/terraform"))
    (out / "state-before.tfstate").write_bytes(call("state-before", prefix + ["state", "pull"]))
    call("format", prefix + ["fmt", "-check", "-diff"])
    call("validate", prefix + ["validate", "-no-color"])
    saved = out / "tag-propagation.tfplan"
    call("plan", prefix + ["plan", "-input=false", "-no-color", "-lock-timeout=60s",
                           "-detailed-exitcode", "-out=" + str(saved)], codes=(2,), timeout=360)
    raw = call("show", prefix + ["show", "-json", str(saved)])
    (out / "plan.json").write_bytes(raw)
    verify_plan(json.loads(raw), archived, account, cluster, service)
    require(json.loads(call("state-recheck", prefix + ["state", "pull"])) ==
            json.loads((out / "state-before.tfstate").read_text()), "State changed while planning")
    summary = {"exact_one_inplace_update": True, "other_managed_changes": 0, "reviewed_drift": 0,
        "propagate_tags_before": "NONE", "propagate_tags_after": "SERVICE",
        "direct_aws_reads": 5, "apply": False, "task_tags_changed": False,
        "historical_project_cost_verified": False, "formal_acceptance": False}
    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    files = sorted(p for p in out.iterdir() if p.is_file())
    (out / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()
            + "  " + p.name + "\n" for p in files))
    print("Exactly one in-place ECS update: propagate_tags NONE -> SERVICE")
    print("62 other managed resources unchanged; zero drift, replacement, create or delete.")
    print("Saved plan/state/source evidence checksums: PASS")
    print("STAGE 6 COST TAG PLAN VERIFIED. Nothing applied; historical costs and BUG-036 remain open.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, EOFError):
        print("BLOCKED: plan or evidence verification failed. No apply or task tagging; keep diagnostics private.",
              file=sys.stderr)
        sys.exit(1)
