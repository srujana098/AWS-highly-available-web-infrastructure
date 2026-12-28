"""Stage 6 final evidence and current-state review; no apply, release or new test task."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TF = ROOT / "automation/terraform/workload"


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


apply = module("stage6_apply", "stage6-iam-apply.py")
gate, post, app = apply.gate, apply.post, apply.app
preflight = module("stage6_preflight", "stage6-preflight.py")
waf = module("stage6_waf", "stage6-iam-waf.py")
prowler = module("stage6_prowler", "stage6-prowler-live.py")
scope = prowler.scope
REGION = app.REGION
MANIFEST_FILES = {"session-policy.json", "container.stderr.txt", "container.stdout.txt",
                  "prowler.csv", "scan.log", "scan-console.txt", "api-summary.json", "results.json"}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read_json(path):
    require(path.is_file() and not path.is_symlink(), "Missing or symlinked private artifact")
    return json.loads(path.read_text())


def directory(path, root, prefix):
    return scope.safe_input(path, root, prefix, directory=True)


def read_text(folder, filename):
    return scope.read_file(folder, filename).decode()


def manifest(folder):
    content = read_text(folder, "checksums.txt")
    seen = set()
    for line in content.splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", digest) and name in MANIFEST_FILES
                and name not in seen, "Unexpected Prowler manifest entry")
        require(hashlib.sha256(scope.read_file(folder, name)).hexdigest() == digest,
                "Prowler artifact checksum mismatch")
        seen.add(name)
    require(seen == MANIFEST_FILES, "Incomplete Prowler archive")


def verify_prowler(folder, account):
    manifest(folder)
    arn = f"arn:aws:ecr:{REGION}:{account}:repository/{app.NAME}"
    require(read_text(folder, "session-policy.json").strip() == prowler.session.compact_policy(arn),
            "Prowler restricted policy mismatch")
    envelope = read_json(folder / "api-summary.json")
    envelope.update(csv=read_text(folder, "prowler.csv"), log=read_text(folder, "scan.log"))
    findings, errors = prowler.verify_report(envelope, account, arn)
    require(set(findings.values()) == {"PASS"}, "Prowler findings need review")
    require(read_json(folder / "results.json") == {
        "version": "5.55.0", "pin": scope.PIN, "checks": findings,
        "known_optional_errors": errors, "container_cleanup": True,
        "adapted_native_scan": True, "aws_mutation": False}, "Live scan summary mismatch")
    return findings


def archive_records(folder, pattern):
    for path in sorted(folder.glob(pattern)):
        require(path.is_file() and not path.is_symlink(), "Invalid archive response")
        if path.stat().st_size:
            yield read_json(path)


def verify_apply_archive(folder, account, definition, approved_digest):
    require("Resources: 0 added, 1 changed, 0 destroyed" in read_text(folder, "apply.log"),
            "IAM apply summary mismatch")
    token = read_text(folder, "test-token.txt").strip()
    arn = read_text(folder, "test-task-arn.txt").strip()
    require(re.fullmatch(r"s6iam-[0-9a-f]{24}", token), "Invalid archived test token")
    launched = list(archive_records(folder, "*-aws-run-task.stdout"))
    require(len(launched) == 1 and not launched[0].get("failures")
            and len(launched[0].get("tasks", [])) == 1, "Archived test launch mismatch")
    task = launched[0]["tasks"][0]
    require(task.get("taskArn") == arn and apply.expected_test(task, account, definition, token),
            "Archived test task identity differs")
    running = stopped = False
    for response in archive_records(folder, "*-aws-describe-tasks.stdout"):
        for task in response.get("tasks", []):
            if task.get("taskArn") != arn:
                continue
            require(apply.expected_test(task, account, definition, token), "Test task response differs")
            if task.get("lastStatus") == "RUNNING":
                containers = task.get("containers", [])
                running |= (len(containers) == 1 and containers[0].get("name") == "apache"
                            and containers[0].get("lastStatus") == "RUNNING"
                            and containers[0].get("imageDigest") == approved_digest)
            stopped |= task.get("lastStatus") == "STOPPED"
    require(running and stopped, "Archived exact fresh-task running/digest or stopped proof missing")
    require(any(e.get("message", "").strip() == token
                for r in archive_records(folder, "*-aws-get-log-events.stdout") for e in r.get("events", [])),
            "Archived exact fresh-task log marker missing")
    plans = list(folder.glob("*-terraform-plan.stdout"))
    require(len(plans) == 1 and "No changes." in read_text(folder, plans[0].name),
            "Archived zero-change plan proof missing")
    require((folder / "state-after.tfstate").is_file() and not (folder / "state-after.tfstate").is_symlink(),
            "Archived post-apply state backup missing")


def verify_waf_archive(folder):
    paths = set()
    for response in archive_records(folder, "waf-*.json"):
        for e in response.get("events", []):
            if not isinstance(e.get("message"), str):
                continue
            item = json.loads(e["message"])
            path = item.get("httpRequest", {}).get("uri", "")
            if re.fullmatch(r"/stage6-waf-[0-9a-f]{32}", path):
                require(waf.check_event([e], path), "WAF correlated test event mismatch")
                paths.add(path)
    require(len(paths) == 1, "Expected exactly one archived WAF test path")


def verify_final_plan(plan, baseline, account, definition):
    require(not plan.get("errored", False) and plan.get("complete", True)
            and plan["variables"]["expected_account_id"]["value"] == account,
            "Incomplete plan or wrong account")
    managed = [r for r in plan["resource_changes"] if r["mode"] == "managed"]
    require(managed and all(r["change"]["actions"] == ["no-op"] for r in managed),
            "Managed Terraform changes proposed")
    changes = {r["address"]: r["change"]["after"] for r in managed}
    require(json.loads(changes["aws_iam_role.execution"]["assume_role_policy"]) == gate.hardened_trust(account),
            "Final plan trust mismatch")
    # Review refresh drift separately from proposed changes.
    for item in plan.get("resource_drift", []):
        ch = item["change"]
        addr = item["address"]
        require(ch["actions"] == ["update"] and ch.get("before") and ch.get("after"), "Unexpected drift action")
        if addr == "aws_ecs_service.app":
            require(gate.without(ch["before"], {"task_definition", "desired_count"}) ==
                    gate.without(ch["after"], {"task_definition", "desired_count"})
                    and ch["after"]["task_definition"] == definition and ch["after"]["desired_count"] == 2,
                    "Unexpected service handoff drift")
        elif addr == "aws_appautoscaling_target.app":
            require(gate.without(ch["before"], {"tags", "tags_all"}) ==
                    gate.without(ch["after"], {"tags", "tags_all"}), "Unexpected autoscaling drift")
        elif addr not in (gate.OIDC, gate.RELEASE_ROLE):
            raise ValueError("Unexpected refreshed drift resource")
    gate.verify_release_drift(plan, account, baseline)
    return len(managed), len(plan.get("resource_drift", []))


def main(base_arg, release_arg, plan_arg, apply_arg, waf_arg, prowler_arg):
    os.umask(0o077)
    root = Path.home() / ".local/share/project1-security"
    baseline_file = scope.safe_input(base_arg, root, "stage5-iam-plan-")
    require(baseline_file.name == "plan.json", "Expected Stage 5 plan JSON")
    baseline = read_json(baseline_file)
    account, cert = (baseline["variables"][v]["value"] for v in ("expected_account_id", "certificate_arn"))
    require(re.fullmatch(r"[0-9]{12}", account)
            and cert.startswith(f"arn:aws:acm:{REGION}:{account}:certificate/"), "Wrong account/cert input")
    plan_dir = directory(plan_arg, root, "stage6-iam-plan-")
    apply.check_manifest(plan_dir)
    plan = read_json(plan_dir / "plan.json")
    gate.verify_plan(plan, account, baseline)
    definition = read_json(plan_dir / "service-before.json")["taskDefinition"]
    release = directory(release_arg, root, "stage5-post-release-")
    approved = read_json(release / "new.json")["taskDefinition"]
    require(approved["taskDefinitionArn"] == definition, "Saved Stage 5 release differs from checked Stage 6 task")
    registry = f"{account}.dkr.ecr.{REGION}.amazonaws.com"
    digest = app.safe_task(approved, registry, account)
    published = read_json(release / "published.json")["imageDetails"]
    require(len(published) == 1 and published[0]["imageDigest"] == digest, "Archived approved release digest mismatch")
    verify_apply_archive(directory(apply_arg, root, "stage6-iam-apply-"), account, definition, digest)
    verify_waf_archive(directory(waf_arg, root, "stage6-iam-waf-"))
    print("Archived IAM trust plan, exact applied task/digest/log/stop and WAF block/redaction: PASS", flush=True)
    findings = verify_prowler(directory(prowler_arg, root, "stage6-prowler-live-"), account)
    print("Eight private Prowler artifact checksums and exact four live ECR PASS results: PASS", flush=True)
    out = Path(tempfile.mkdtemp(prefix="stage6-final-audit-", dir=root))
    print("Private evidence directory:", out, flush=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("TF_CLI_ARGS")}
    env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off",
               AWS_MAX_ATTEMPTS="2", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=cert)
    seq = 0
    def call(label, args, timeout=75):
        nonlocal seq
        seq += 1
        log = out / f"{seq:03d}-{label}"
        p = subprocess.run(args, env=env, cwd=ROOT, capture_output=True, timeout=timeout)
        log.with_suffix(".stdout").write_bytes(p.stdout)
        log.with_suffix(".stderr").write_bytes(p.stderr)
        require(p.returncode == 0, label + " failed or proposed changes; keep evidence private")
        return p.stdout
    def read(service, operation, *args):
        return json.loads(call("aws-" + operation, ["aws", service, operation, *args,
             "--region", REGION, "--output", "json", "--no-cli-pager",
             "--cli-connect-timeout", "10", "--cli-read-timeout", "20"]))
    def git(*args):
        return call("git", ["git", *args]).decode().strip()
    require(git("branch", "--show-current") == "feature/terraform-docker-automation"
            and not git("status", "--porcelain"), "Branch or working tree mismatch")
    commit = read_text(plan_dir, "commit.txt").strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit)
            and git("rev-parse", commit + ":automation/terraform") == git("rev-parse", "HEAD:automation/terraform"),
            "Terraform source changed after reviewed IAM plan")
    require(read("sts", "get-caller-identity")["Account"] == account, "Current AWS account mismatch")
    resources = {r["address"]: r["values"] for r in baseline["planned_values"]["root_module"]["resources"]}
    lbs = read("elbv2", "describe-load-balancers", "--names", preflight.LB)["LoadBalancers"]
    require(len(lbs) == 1 and lbs[0]["LoadBalancerArn"] == resources["aws_lb.app"]["arn"]
            and lbs[0]["State"]["Code"] == "active", "Load balancer differs")
    acl = read("wafv2", "get-web-acl-for-resource", "--resource-arn", lbs[0]["LoadBalancerArn"])["WebACL"]
    require(acl["ARN"] == resources["aws_wafv2_web_acl.app"]["arn"], "WAF association differs")
    logs = read("wafv2", "get-logging-configuration", "--resource-arn", acl["ARN"])["LoggingConfiguration"]
    preflight.verify_waf(acl, logs, account)
    gate.verify_live_release(read, plan, baseline, account)
    hardened = copy.deepcopy(resources)
    hardened["aws_iam_role.execution"]["assume_role_policy"] = json.dumps(gate.hardened_trust(account))
    require(waf.verify_execution(lambda _label, service, operation, *a: read(service, operation, *a),
                                 account, hardened), "Expected hardened execution trust")
    role = read("iam", "get-role", "--role-name", gate.ROLE_NAME)["Role"]
    require(not role.get("PermissionsBoundary"), "Execution role boundary differs")
    print("Current WAF association/rules/redaction, hardened execution trust and exact release OIDC policy: PASS", flush=True)

    def service():
        s = read("ecs", "describe-services", "--cluster", app.CLUSTER, "--services", app.NAME)
        require(not s.get("failures") and len(s["services"]) == 1, "Service lookup")
        s = s["services"][0]
        app.safe_service(s)
        require(app.stable(s, definition) and s["desiredCount"] == 2, "Service changed or unstable")
        planned = next(r["change"]["after"] for r in plan["resource_changes"] if r["address"] == "aws_ecs_service.app")
        apply.compare_network(s, planned)
        return s
    s = service()
    current = read("ecs", "describe-task-definition", "--task-definition", definition)["taskDefinition"]
    require(app.safe_task(current, registry, account) == digest, "Current release image changed")
    for expected in (digest, app.BASELINE):
        images = read("ecr", "describe-images", "--repository-name", app.NAME, "--image-ids",
                      "imageDigest=" + expected)["imageDetails"]
        require(len(images) == 1 and images[0]["imageDigest"] == expected, "Approved/rollback image missing")
    arns = read("ecs", "list-tasks", "--cluster", app.CLUSTER, "--service-name", app.NAME,
                "--desired-status", "RUNNING")["taskArns"]
    require(len(arns) == 2, "Running task count changed")
    tasks = read("ecs", "describe-tasks", "--cluster", app.CLUSTER, "--tasks", *arns)
    targets = read("elbv2", "describe-target-health",
                   "--target-group-arn", s["loadBalancers"][0]["targetGroupArn"])
    post.verify_tasks(tasks, targets, definition, digest, 2)
    require(all(t["TargetHealth"]["State"] == "healthy" for t in targets["TargetHealthDescriptions"]),
            "Unexpected non-healthy registered target")
    scaling = ["--service-namespace", "ecs", "--scalable-dimension", "ecs:service:DesiredCount"]
    target = read("application-autoscaling", "describe-scalable-targets", *scaling,
                  "--resource-ids", post.RESOURCE)["ScalableTargets"]
    policy_data = read("application-autoscaling", "describe-scaling-policies", *scaling,
                       "--resource-id", post.RESOURCE)["ScalingPolicies"]
    require(len(target) == len(policy_data) == 1, "Unexpected autoscaling configuration count")
    post.verify_scaling(target[0], policy_data[0])
    waf.verify_normal()
    print("Two healthy approved-image tasks in two AZs, private network, retained rollback image, scaling and HTTPS: PASS", flush=True)
    call("terraform-fmt", ["terraform", "fmt", "-check", "-recursive", str(ROOT / "automation/terraform")])
    call("terraform-validate", ["terraform", "-chdir=" + str(TF), "validate", "-no-color"])
    fresh = out / "final.tfplan"
    call("terraform-plan", ["terraform", "-chdir=" + str(TF), "plan", "-input=false", "-no-color",
         "-lock-timeout=60s", "-detailed-exitcode", "-out=" + str(fresh)], timeout=360)
    raw = call("terraform-show", ["terraform", "-chdir=" + str(TF), "show", "-json", str(fresh)])
    (out / "final-plan.json").write_bytes(raw)
    count, drift = verify_final_plan(json.loads(raw), baseline, account, definition)
    service()
    waf.verify_normal()
    print(f"Terraform format/validate and {count} managed resources no-op; reviewed refresh drift count: {drift}: PASS")
    summary = {"archived_iam_waf": True, "prowler_findings": findings, "live_iam_waf": True,
               "live_service_https_scaling": True, "managed_noop_count": count, "reviewed_drift_count": drift,
               "new_mutations": False, "gross_project_cost_verified": False, "formal_acceptance": False}
    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    files = sorted(p for p in out.iterdir() if p.is_file())
    (out / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in files))
    print("STAGE 6 TECHNICAL FINAL REVIEW PASSED. No apply, new task or new WAF test.")
    print("Formal acceptance, scoped Prowler limitation review and actual project gross cost review remain pending.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 7, "Usage: STAGE5_PLAN RELEASE_DIR IAM_PLAN_DIR IAM_APPLY_DIR WAF_DIR PROWLER_DIR")
        main(*sys.argv[1:])
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError, apply.Blocked, app.Blocked) as error:
        if type(error) is ValueError or isinstance(error, (apply.Blocked, app.Blocked)):
            print("BLOCKED:", error, file=sys.stderr)
        else:
            print("BLOCKED: Evidence or live API error; keep raw evidence private.", file=sys.stderr)
        sys.exit(1)
