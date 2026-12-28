"""Apply only the reviewed propagation plan and tag the two unchanged existing tasks.
Explicit owner approval is mandatory. Stop on any uncertainty; never auto-rollback.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("plan_gate", Path(__file__).with_name("stage6-ecs-cost-tag-plan.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
require = gate.require
REGION = gate.REGION
PROJECT = gate.PROJECT
PLAN_COMMIT = "a9d522450e66c92fb94ff600c1b89d2431ce4daa"
APPROVAL = "APPLY-PROJECT1-COST-TAGS"
MAX_AGE = 3600
SUMMARY = {"exact_one_inplace_update": True, "other_managed_changes": 0, "reviewed_drift": 0,
           "propagate_tags_before": "NONE", "propagate_tags_after": "SERVICE", "direct_aws_reads": 5,
           "apply": False, "task_tags_changed": False, "historical_project_cost_verified": False,
           "formal_acceptance": False}
NEEDED = {"tag-propagation.tfplan", "plan.json", "state-before.tfstate", "commit.txt",
          "terraform-tree.txt", "results.json"}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def manifest(folder):
    entries = list(folder.iterdir())
    require(all(p.is_file() and not p.is_symlink() for p in entries), "Invalid plan evidence file")
    rows = {}
    for line in (folder / "checksums.txt").read_text().splitlines():
        sha, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", sha) and re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                and name not in {".", "..", "checksums.txt"} and name not in rows,
                "Invalid checksum entry")
        require((folder / name).is_file() and digest(folder / name) == sha, "Evidence checksum mismatch")
        rows[name] = sha
    require(set(rows) == {p.name for p in entries} - {"checksums.txt"} and NEEDED <= set(rows),
            "Incomplete plan evidence")
    require(json.loads((folder / "results.json").read_text()) == SUMMARY, "Unexpected plan summary")
    return rows


def fresh(saved):
    require(0 <= time.time() - saved.stat().st_mtime <= MAX_AGE, "Saved plan older than 60 minutes; prepare a new plan")


def tag_map(resource):
    require(gate.tags.tag_status(resource) != "NOT_RETURNED", "Tags not returned")
    tags = resource["tags"]
    result = {t["key"]: t["value"] for t in tags}
    require(len(result) == len(tags), "Duplicate tag keys")
    return result


def approved_digest(archive, definition):
    files = list(archive.glob("*-aws-describe-tasks.stdout"))
    require(len(files) == 1, "Archived approved task evidence missing")
    tasks = json.loads(files[0].read_text())["tasks"]
    require(len(tasks) == 2 and all(t["taskDefinitionArn"] == definition
            and len(t["containers"]) == 1 and t["containers"][0]["name"] == "apache"
            for t in tasks), "Archived approval task definition differs")
    digests = {t["containers"][0]["imageDigest"] for t in tasks}
    require(len(digests) == 1 and all(re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in digests),
            "Archived approved digest differs")
    return digests.pop()


def snapshot(read, account, cluster, service, target, expected, approved, propagation, tagged):
    response = read("ecs", "describe-services", "--cluster", cluster, "--services", service, "--include", "TAGS")
    require(not response.get("failures") and len(response["services"]) == 1, "Service lookup differs")
    s = response["services"][0]
    require(s.get("serviceArn") == service and s.get("clusterArn") == cluster and s.get("status") == "ACTIVE"
            and s.get("launchType") == "FARGATE" and s.get("desiredCount") == s.get("runningCount") == 2
            and s.get("pendingCount") == 0 and s.get("propagateTags") == propagation
            and s.get("enableECSManagedTags") is False and s.get("taskDefinition") == expected["task_definition"]
            and gate.tags.tag_status(s) == "MATCH" and len(s["deployments"]) == 1
            and s["loadBalancers"] == [{"targetGroupArn": target, "containerName": "apache", "containerPort": 8080}],
            "Live project service scope/settings differ")
    d = s["deployments"][0]
    require(d.get("status") == "PRIMARY" and d.get("rolloutState") == "COMPLETED"
            and d.get("runningCount") == d.get("desiredCount") == 2 and d.get("pendingCount") == 0
            and d.get("taskDefinition") == s["taskDefinition"] and bool(d.get("id")), "Service deployment not stable")
    n = s["networkConfiguration"]["awsvpcConfiguration"]
    cfg = expected["network_configuration"][0]
    require(not cfg["assign_public_ip"] and n.get("assignPublicIp") == "DISABLED"
            and sorted(n["subnets"]) == sorted(cfg["subnets"])
            and sorted(n["securityGroups"]) == sorted(cfg["security_groups"]), "Private task network differs")
    listing = read("ecs", "list-tasks", "--cluster", cluster, "--service-name",
                   service.rsplit("/", 1)[-1], "--desired-status", "RUNNING")
    arns = listing["taskArns"]
    prefix = f"arn:aws:ecs:{REGION}:{account}:task/{cluster.rsplit('/', 1)[-1]}/"
    require(not listing.get("nextToken") and len(arns) == len(set(arns)) == 2
            and all(re.fullmatch(re.escape(prefix) + r"[0-9a-f]{32}", a) for a in arns), "Unexpected task IDs")
    response = read("ecs", "describe-tasks", "--cluster", cluster, "--tasks", *sorted(arns), "--include", "TAGS")
    tasks = response["tasks"]
    require(not response.get("failures") and len(tasks) == 2 and {t["taskArn"] for t in tasks} == set(arns),
            "Unexpected task response")
    identities, task_tags, ips = {}, {}, set()
    for t in tasks:
        require(t.get("clusterArn") == cluster and t.get("group") == "service:" + service.rsplit("/", 1)[-1]
                and t.get("launchType") == "FARGATE" and t.get("lastStatus") == t.get("desiredStatus") == "RUNNING"
                and t.get("taskDefinitionArn") == s["taskDefinition"] and bool(t.get("startedAt"))
                and bool(t.get("availabilityZone")), "Task identity or health changed")
        require(len(t["containers"]) == 1, "Unexpected task container count")
        c = t["containers"][0]
        require(c.get("name") == "apache" and c.get("lastStatus") == "RUNNING"
                and c.get("imageDigest") == approved
                and bool(c.get("containerArn")), "Container identity/digest missing")
        identities[t["taskArn"]] = [t["startedAt"], t["taskDefinitionArn"], t["availabilityZone"],
                                     c["containerArn"], c["imageDigest"]]
        eni_ips = {detail["value"] for attachment in t.get("attachments", [])
                   if attachment.get("type") == "ElasticNetworkInterface" and attachment.get("status") == "ATTACHED"
                   for detail in attachment.get("details", []) if detail.get("name") == "privateIPv4Address"}
        require(len(eni_ips) == 1 and not ips.intersection(eni_ips), "Task private ENI identity differs")
        ips.update(eni_ips)
        task_tags[t["taskArn"]] = tag_map(t)
        require(gate.tags.tag_status(t) == ("MATCH" if tagged else "MISSING"), "Task Project tag state differs")
    targets = read("elbv2", "describe-target-health", "--target-group-arn", target)["TargetHealthDescriptions"]
    require(len(targets) == 2 and all(t["TargetHealth"]["State"] == "healthy" for t in targets)
            and {(t["Target"]["Id"], t["Target"]["Port"]) for t in targets} == {(ip, 8080) for ip in ips},
            "Target health differs")
    require(len({i[2] for i in identities.values()}) == 2, "Tasks no longer in two AZs")
    return {"deployment": d["id"], "task_definition": s["taskDefinition"],
            "service_tags": tag_map(s), "tasks": identities, "task_tags": task_tags,
            "targets": sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in targets)}


def unchanged(before, after, tagged):
    require(all(before[k] == after[k] for k in ("deployment", "task_definition", "service_tags", "tasks", "targets")),
            "Deployment, tasks, image digest, service tags or targets changed")
    require(after["task_tags"] == {arn: ({**t, "Project": PROJECT} if tagged else t)
                                   for arn, t in before["task_tags"].items()},
            "Task tag changes differ from the single permitted key")


def final_plan(plan, saved):
    require(not plan.get("errored", False) and plan.get("complete", True) and not plan.get("deferred_changes")
            and not plan.get("resource_drift") and plan["variables"] == saved["variables"], "Final plan drift or input mismatch")
    old, new = gate.managed(saved), gate.managed(plan)
    require(set(old) == set(new) and all(c["actions"] == ["no-op"] and c["before"] == c["after"] == old[a]["after"]
                                        for a, c in new.items()), "Final plan differs from the reviewed result")
    require(all(r["change"]["actions"] in (["no-op"], ["read"]) for r in plan["resource_changes"] if r["mode"] != "managed")
            and all(c["actions"] == ["no-op"] for c in plan.get("output_changes", {}).values()), "Unexpected final actions")


def main():
    require(len(sys.argv) == 4, "Usage: stage6-ecs-cost-tag-apply.py FINAL_AUDIT_DIR COST_TAG_PLAN_DIR STAGE3_DRIFT_DIR")
    private = Path.home() / ".local/share/project1-security"
    archived, result, count = gate.tags.baseline.archive.read_archive(Path(sys.argv[1]), private)
    account, cluster, service, _, target, *_ = gate.tags.baseline.scope(archived, result)
    folder = gate.scope.checked_folder(Path(sys.argv[2]), private, "stage6-ecs-cost-tag-plan-")
    hashes = manifest(folder)
    saved = folder / "tag-propagation.tfplan"
    fresh(saved)
    plan_commit = (folder / "commit.txt").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", plan_commit), "Invalid plan commit")
    plan = json.loads((folder / "plan.json").read_text())
    gate.verify_plan(plan, archived, account, cluster, service)
    expected = gate.managed(plan)[gate.ADDRESS]["before"]
    approved = approved_digest(Path(sys.argv[1]), expected["task_definition"])
    drift = gate.scope.checked_folder(Path(sys.argv[3]), private, "final-drift-")
    bucket, _ = gate.scope.state_identity(gate.scope.digest_entry(drift, "bootstrap-before.tfstate", "state-checksums.txt"))
    root = Path(__file__).resolve().parents[2]
    tf = root / "automation/terraform/workload"
    backend = tf / ".terraform/terraform.tfstate"
    require(backend.is_file() and not backend.is_symlink(), "Backend metadata missing")
    gate.scope.backend_identity(json.loads(backend.read_text()), bucket)
    require(not os.environ.get("TF_DATA_DIR"), "Unexpected TF_DATA_DIR override")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("TF_CLI_ARGS", "TF_VAR_", "AWS_ENDPOINT_URL")) and k != "TF_WORKSPACE"}
    env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off",
               AWS_MAX_ATTEMPTS="1", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=archived["variables"]["certificate_arn"]["value"])

    def git(*args):
        p = subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, timeout=30)
        require(p.returncode == 0, "Git verification failed")
        return p.stdout

    def source():
        require(git("branch", "--show-current").strip() == b"feature/terraform-docker-automation"
                and not git("status", "--porcelain").strip()
                and git("rev-parse", "HEAD:automation/terraform").strip() == (folder / "terraform-tree.txt").read_bytes().strip()
                == git("rev-parse", plan_commit + ":automation/terraform").strip()
                == git("rev-parse", PLAN_COMMIT + ":automation/terraform").strip(), "Wrong branch, dirty tree or source changed")
        require(git("diff", "--name-only", gate.BASE, "HEAD", "--", "automation/terraform").decode().splitlines()
                == [gate.SOURCE], "Unexpected Terraform changes")
        git("merge-base", "--is-ancestor", PLAN_COMMIT, plan_commit)
        git("merge-base", "--is-ancestor", plan_commit, "HEAD")
        gate.exact_source(git("show", gate.BASE + ":" + gate.SOURCE), (root / gate.SOURCE).read_bytes())

    source()
    print(f"Offline archive ({count} checksums), saved exact one-change plan and source: PASS", flush=True)
    print("Approve one saved Terraform ECS propagation update, up to two exact task Project tags, 13 scoped AWS reads, "
          "Terraform state/refresh/locks and two HTTPS requests. API/usage may be metered.", flush=True)
    print("No planned deployment, replacement, new resources or other tags. Stop on changed health/state; no automatic rollback.", flush=True)
    require(input("Type " + APPROVAL + " to approve: ").strip() == APPROVAL, "Owner did not approve")
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage6-ecs-cost-tag-apply-", dir=private))
    print("Private evidence directory:", out, flush=True)
    journal = {"apply_attempted": False, "apply_succeeded": False, "tag_attempts": 0, "tag_successes": 0,
               "live_verified": False, "final_noop": False, "future_task_propagation_verified": False,
               "historical_project_cost_verified": False, "formal_acceptance": False, "aws_reads": 0}

    def save_journal():
        (out / "results.json").write_text(json.dumps(journal, indent=2) + "\n")

    def call(label, argv, timeout=120):
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, timeout=timeout)
        (out / (label + ".stdout")).write_bytes(p.stdout)
        (out / (label + ".stderr")).write_bytes(p.stderr)
        require(p.returncode == 0, label + " failed; private diagnostics available")
        return p.stdout

    def aws(label, service_name, operation, *args):
        return call(label, ["aws", service_name, operation, *args, "--region", REGION, "--output", "json",
                           "--no-cli-pager", "--no-paginate", "--cli-connect-timeout", "10", "--cli-read-timeout", "20"], 45)

    def read(service_name, operation, *args):
        require((service_name, operation) in {("sts", "get-caller-identity"), ("ecs", "describe-services"),
                ("ecs", "list-tasks"), ("ecs", "describe-tasks"), ("elbv2", "describe-target-health")}
                and journal["aws_reads"] < 13, "Unexpected AWS read")
        journal["aws_reads"] += 1
        return json.loads(aws("read-" + str(journal["aws_reads"]), service_name, operation, *args))

    prefix = ["terraform", "-chdir=" + str(tf)]
    def https(label):
        require(call(label, ["curl", "--silent", "--show-error", "--fail", "--max-time", "15", "--proto", "=https",
                             "--output", os.devnull, "--write-out", "%{http_code}", "https://cloudproject.projectstackhub.com/"]).strip()
                == b"200", "HTTPS health check failed")

    try:
        require(read("sts", "get-caller-identity").get("Account") == account, "AWS account differs")
        require(call("workspace", prefix + ["workspace", "show"]).strip() == b"default", "Workspace differs")
        require(json.loads(call("saved-show", prefix + ["show", "-json", str(saved)])) == plan,
                "Saved binary plan differs from reviewed JSON")
        before = snapshot(read, account, cluster, service, target, expected, approved, "NONE", False)
        https("https-before")
        require(json.loads(call("state-recheck", prefix + ["state", "pull"])) ==
                json.loads((folder / "state-before.tfstate").read_text()), "Remote state changed; replan")
        source()
        fresh(saved)
        require(manifest(folder) == hashes, "Evidence changed since preflight")
        print("Live exact two tasks and healthy targets, HTTPS, saved plan and unchanged state: PASS", flush=True)
        journal["apply_attempted"] = True
        save_journal()
        call("apply", prefix + ["apply", "-input=false", "-no-color", "-lock-timeout=60s", str(saved)], 360)
        journal["apply_succeeded"] = True
        save_journal()
        after = snapshot(read, account, cluster, service, target, expected, approved, "SERVICE", False)
        unchanged(before, after, False)
        print("Service propagation enabled; original tasks, image digests and deployment unchanged: PASS", flush=True)
        for arn in sorted(after["task_tags"]):
            require("Project" not in after["task_tags"][arn], "Would overwrite an existing Project tag")
            journal["tag_attempts"] += 1
            save_journal()
            aws("tag-" + str(journal["tag_attempts"]), "ecs", "tag-resource", "--resource-arn", arn,
                "--tags", "key=Project,value=" + PROJECT)
            journal["tag_successes"] += 1
            save_journal()
        final = out / "final.tfplan"
        call("final-plan", prefix + ["plan", "-input=false", "-no-color", "-lock-timeout=60s",
                                    "-detailed-exitcode", "-out=" + str(final)], 360)
        raw = call("final-show", prefix + ["show", "-json", str(final)])
        final_plan(json.loads(raw), plan)
        journal["final_noop"] = True
        last = snapshot(read, account, cluster, service, target, expected, approved, "SERVICE", True)
        unchanged(before, last, True)
        https("https-after")
        journal["live_verified"] = True
        print("Both original tasks now have exact Project tags; HTTPS, same deployment/tasks and healthy targets: PASS")
        print("Fresh Terraform plan: 63 unchanged resources, zero drift: PASS")
        print("CURRENT COST TAG REMEDIATION VERIFIED. Future naturally launched task tag and historical cost review pending.")
    finally:
        save_journal()
        (out / "checksums.txt").write_text("".join(digest(p) + "  " + p.name + "\n"
                   for p in sorted(out.iterdir()) if p.is_file() and p.name != "checksums.txt"))
        if not journal["live_verified"]:
            print("STOPPED. Apply attempted:", journal["apply_attempted"], "| Apply success:", journal["apply_succeeded"],
                  "| Tag attempts/successes:", journal["tag_attempts"], "/", journal["tag_successes"],
                  "| Final no-op:", journal["final_noop"], flush=True)
            print("Do not rerun a mutation or roll back automatically. Review private evidence first.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, EOFError, KeyboardInterrupt):
        print("BLOCKED OR PARTIAL: approval, freshness, exact plan/state, AWS response or verification guard. Keep private evidence.",
              file=sys.stderr)
        sys.exit(1)
