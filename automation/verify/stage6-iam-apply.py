"""Stage 6.3: guarded saved-plan apply and one self-terminating standalone test."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TF = ROOT / "automation/terraform/workload"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load("iam_plan", HERE / "stage6-iam-plan.py")
post = load("post_release", HERE / "stage5-post-release.py")
app = post.app
ROLE_POLICY = "project1-image-pull-and-logs"
FILES = {"execution-trust.tfplan", "plan.json", "state-before.tfstate",
         "commit.txt", "trust-before.json", "service-before.json"}


class Blocked(RuntimeError):
    pass


def require(ok, label):
    if not ok:
        raise Blocked(label)


def read_json(path):
    require(path.is_file() and not path.is_symlink(), "Missing or symlinked evidence")
    return json.loads(path.read_text())


def check_manifest(folder):
    path = folder / "evidence.sha256"
    require(path.is_file() and not path.is_symlink(), "Missing evidence manifest")
    seen = set()
    for line in path.read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name in FILES and name not in seen and re.fullmatch(r"[0-9a-f]{64}", digest),
                "Malformed evidence manifest")
        target = folder / name
        require(target.is_file() and not target.is_symlink()
                and hashlib.sha256(target.read_bytes()).hexdigest() == digest, "Evidence checksum mismatch")
        seen.add(name)
    require(seen == FILES, "Incomplete evidence manifest")


def expected_test(task, account, definition, token):
    arn = task.get("taskArn", "")
    return (bool(re.fullmatch(r"arn:aws:ecs:us-east-1:" + account
                             + r":task/project1-container-cluster/[0-9a-f]{32}", arn))
            and task.get("clusterArn") == f"arn:aws:ecs:us-east-1:{account}:cluster/{app.CLUSTER}"
            and task.get("taskDefinitionArn") == definition
            and task.get("startedBy") == token
            and not task.get("group", "").startswith("service:"))


def test_request(service, definition, token):
    network = service["networkConfiguration"]["awsvpcConfiguration"]
    require(network["assignPublicIp"] == "DISABLED" and network["subnets"]
            and network["securityGroups"], "Unexpected public or missing private task network")
    command = ["/bin/sh", "-c", 'printf "%s\\n" "$1"; sleep 300', "stage6", token]
    return ["ecs", "run-task", "--cluster", app.CLUSTER, "--task-definition", definition,
            "--count", "1", "--launch-type", "FARGATE", "--platform-version", service.get("platformVersion", "LATEST"),
            "--network-configuration", json.dumps({"awsvpcConfiguration": network}),
            "--started-by", token, "--client-token", token, "--overrides",
            json.dumps({"containerOverrides": [{"name": "apache", "command": command}]})]


def compare_network(service, expected):
    actual = service["networkConfiguration"]["awsvpcConfiguration"]
    config = expected["network_configuration"][0]
    require(actual["assignPublicIp"] == "DISABLED" and config["assign_public_ip"] is False
            and sorted(actual["subnets"]) == sorted(config["subnets"])
            and sorted(actual["securityGroups"]) == sorted(config["security_groups"]),
            "Service network differs from saved plan")


def rollback_action(trust, account):
    if trust == gate.original_trust():
        return "none"
    if trust == gate.hardened_trust(account):
        return "restore"
    return "unknown"


def main(baseline_path, evidence_path):
    os.umask(0o077)
    base = Path.home() / ".local/share/project1-security"
    folder = Path(evidence_path).resolve()
    require(folder.parent == base.resolve() and folder.name.startswith("stage6-iam-plan-"),
            "Evidence must be a private Stage 6 plan folder")
    check_manifest(folder)
    require(0 <= time.time() - (folder / "execution-trust.tfplan").stat().st_mtime <= 3600,
            "Saved plan older than 60 minutes; regenerate and review it")
    baseline = read_json(Path(baseline_path))
    plan = read_json(folder / "plan.json")
    account = baseline["variables"]["expected_account_id"]["value"]
    cert = baseline["variables"]["certificate_arn"]["value"]
    require(re.fullmatch(r"[0-9]{12}", account)
            and cert.startswith(f"arn:aws:acm:{app.REGION}:{account}:certificate/"), "Invalid account/certificate")
    gate.verify_plan(plan, account, baseline)
    require(read_json(folder / "trust-before.json") == gate.original_trust(), "Unexpected rollback trust")
    out = Path(tempfile.mkdtemp(prefix="stage6-iam-apply-", dir=base))
    print("Private evidence directory:", out, flush=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("TF_CLI_ARGS")}
    env.update(AWS_REGION=app.REGION, AWS_DEFAULT_REGION=app.REGION, AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="2", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=cert)
    seq = 0

    def call(label, argv, allowed=(0,), timeout=70):
        nonlocal seq
        seq += 1
        log = out / f"{seq:03d}-{label}"
        try:
            p = subprocess.run(argv, env=env, cwd=ROOT, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            (log.with_suffix(".stderr")).write_bytes(exc.stderr or b"")
            (log.with_suffix(".stdout")).write_bytes(exc.stdout or b"")
            raise Blocked(label + " timed out; keep diagnostics private")
        log.with_suffix(".stderr").write_bytes(p.stderr)
        log.with_suffix(".stdout").write_bytes(p.stdout)
        require(p.returncode in allowed, label + " failed; keep diagnostics private")
        return p.stdout

    def aws(*args):
        data = call("aws-" + args[1], ["aws", *args, "--region", app.REGION, "--output", "json",
                       "--cli-connect-timeout", "10", "--cli-read-timeout", "20"])
        return json.loads(data) if data.strip() else {}

    def git(*args):
        return call("git", ["git", *args]).decode().strip()

    def tf(*args, **kwargs):
        return call("terraform-" + args[0], ["terraform", "-chdir=" + str(TF), *args], **kwargs)

    def identity():
        require(aws("sts", "get-caller-identity")["Account"] == account, "AWS account mismatch")

    def current_role():
        role = aws("iam", "get-role", "--role-name", gate.ROLE_NAME)["Role"]
        require(role["Arn"] == f"arn:aws:iam::{account}:role/{gate.ROLE_NAME}", "Wrong execution role")
        return role

    def execution_policy(expected_trust):
        role = current_role()
        require(role["AssumeRolePolicyDocument"] == expected_trust and not role.get("PermissionsBoundary"),
                "Execution role trust/boundary differs")
        role_args = ("--role-name", gate.ROLE_NAME)
        require(not aws("iam", "list-attached-role-policies", *role_args)["AttachedPolicies"],
                "Unexpected attached execution policies")
        require(aws("iam", "list-role-policies", *role_args)["PolicyNames"] == [ROLE_POLICY],
                "Unexpected inline execution policies")
        resources = {r["address"]: r["values"]
                     for r in baseline["planned_values"]["root_module"]["resources"]}
        actual = aws("iam", "get-role-policy", *role_args, "--policy-name", ROLE_POLICY)["PolicyDocument"]
        require(actual == json.loads(resources["aws_iam_role_policy.execution"]["policy"]),
                "Execution identity permissions differ")
        return role

    changes = {r["address"]: r["change"] for r in plan["resource_changes"]}
    planned_service = changes["aws_ecs_service.app"]["after"]
    saved_service = read_json(folder / "service-before.json")
    definition = saved_service["taskDefinition"]
    require(definition.startswith(f"arn:aws:ecs:us-east-1:{account}:task-definition/{app.NAME}:"),
            "Unexpected saved task definition")

    def service_health():
        result = aws("ecs", "describe-services", "--cluster", app.CLUSTER, "--services", app.NAME)
        require(not result.get("failures") and len(result["services"]) == 1, "Service lookup")
        s = result["services"][0]
        app.safe_service(s)
        require(app.stable(s, definition) and s["desiredCount"] == saved_service["desiredCount"] == 2,
                "Service not stable at original revision/capacity")
        compare_network(s, planned_service)
        task_definition = aws("ecs", "describe-task-definition", "--task-definition", definition)["taskDefinition"]
        require(task_definition["executionRoleArn"] == f"arn:aws:iam::{account}:role/{gate.ROLE_NAME}",
                "Task execution role changed")
        digest = app.safe_task(task_definition, f"{account}.dkr.ecr.{app.REGION}.amazonaws.com", account)
        arns = aws("ecs", "list-tasks", "--cluster", app.CLUSTER, "--service-name",
                    app.NAME, "--desired-status", "RUNNING")["taskArns"]
        require(len(arns) == 2, "Service task count")
        tasks = aws("ecs", "describe-tasks", "--cluster", app.CLUSTER, "--tasks", *arns)
        target = s["loadBalancers"][0]["targetGroupArn"]
        targets = aws("elbv2", "describe-target-health", "--target-group-arn", target)
        post.verify_tasks(tasks, targets, definition, digest, 2)
        require(app.website(), "Public HTTPS content check failed")
        return s, digest

    require(git("branch", "--show-current") == "feature/terraform-docker-automation"
            and not git("status", "--porcelain"), "Branch or working tree mismatch")
    commit = (folder / "commit.txt").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "Unexpected plan source commit")
    require(git("rev-parse", commit + ":automation/terraform") == git("rev-parse", "HEAD:automation/terraform"),
            "Terraform source changed since saved plan")
    require(json.loads(tf("show", "-json", str(folder / "execution-trust.tfplan"))) == plan,
            "Saved binary plan differs from reviewed JSON")
    identity()
    require(json.loads(tf("state", "pull")) == read_json(folder / "state-before.tfstate"),
            "Remote state changed; regenerate plan")
    execution_policy(gate.original_trust())
    gate.verify_live_release(aws, plan, baseline, account)
    service, digest = service_health()
    print("Preflight PASS: exact saved plan, same Terraform source/state, account, permissions, healthy service.", flush=True)
    print("One scoped trust update and one 5-minute maximum container-command test; no service redeployment.", flush=True)
    require(sys.stdin.isatty(), "Interactive owner approval required")
    require(input("Type APPLY-STAGE6 to approve IAM update + temporary task: ").strip() == "APPLY-STAGE6",
            "Owner did not approve apply")

    # Revalidate after approval; Terraform also refuses stale saved state.
    check_manifest(folder)
    require(0 <= time.time() - (folder / "execution-trust.tfplan").stat().st_mtime <= 3600,
            "Plan became stale while waiting for approval")
    require(not git("status", "--porcelain") and git("branch", "--show-current") == "feature/terraform-docker-automation"
            and git("rev-parse", commit + ":automation/terraform") == git("rev-parse", "HEAD:automation/terraform"),
            "Repository changed while waiting for approval")
    identity()
    require(json.loads(tf("state", "pull")) == read_json(folder / "state-before.tfstate"),
            "Remote state changed after approval")
    execution_policy(gate.original_trust())
    gate.verify_live_release(aws, plan, baseline, account)
    service, digest = service_health()
    token = "s6iam-" + uuid.uuid4().hex[:24]
    (out / "test-token.txt").write_text(token + "\n")
    task_arn = None
    launch_attempted = False
    cleanup_ok = False
    mutation_attempted = False
    validation_ok = False
    error = None

    def describe(arn):
        res = aws("ecs", "describe-tasks", "--cluster", app.CLUSTER, "--tasks", arn)
        require(not res.get("failures") and len(res["tasks"]) == 1, "Test task lookup")
        task = res["tasks"][0]
        require(task["taskArn"] == arn and expected_test(task, account, definition, token),
                "Unexpected test task identity")
        return task

    def cleanup():
        if not launch_attempted:
            return True
        candidates = set()
        if task_arn:
            candidates.add(task_arn)
        # If launch returned an unknown result, look up only the unique started-by token.
        if not candidates:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                result = aws("ecs", "list-tasks", "--cluster", app.CLUSTER, "--started-by", token)
                candidates.update(result["taskArns"])
                if candidates:
                    break
                time.sleep(5)
        if not candidates:
            # No positive cleanup claim if RunTask outcome was ambiguous.
            return False
        require(len(candidates) == 1, "Unexpected test-task count; manual review required")
        arn = next(iter(candidates))
        t = describe(arn)
        if t["lastStatus"] != "STOPPED":
            aws("ecs", "stop-task", "--cluster", app.CLUSTER, "--task", arn,
                "--reason", "Stage 6 execution-role validation cleanup")
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            if describe(arn)["lastStatus"] == "STOPPED":
                return True
            time.sleep(5)
        return False

    def restore():
        identity()
        action = rollback_action(current_role()["AssumeRolePolicyDocument"], account)
        if action == "unknown":
            return False
        if action == "restore":
            aws("iam", "update-assume-role-policy", "--role-name", gate.ROLE_NAME,
                "--policy-document", json.dumps(gate.original_trust()))
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if current_role()["AssumeRolePolicyDocument"] == gate.original_trust():
                return True
            time.sleep(5)
        return False

    def interrupt(_signum, _frame):
        raise KeyboardInterrupt()

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)

    try:
        mutation_attempted = True
        output = tf("apply", "-input=false", "-no-color", "-lock-timeout=60s",
                    str(folder / "execution-trust.tfplan"), timeout=300)
        (out / "apply.log").write_bytes(output)
        require(b"Resources: 0 added, 1 changed, 0 destroyed" in output, "Unexpected apply summary")
        deadline = time.monotonic() + 60
        while current_role()["AssumeRolePolicyDocument"] != gate.hardened_trust(account):
            require(time.monotonic() < deadline, "Hardened trust not visible")
            time.sleep(5)
        execution_policy(gate.hardened_trust(account))
        print("Exactly scoped IAM apply and hardened live trust: PASS", flush=True)
        launch_attempted = True
        result = aws(*test_request(service, definition, token))
        require(len(result.get("tasks", [])) == 1 and not result.get("failures"), "Standalone test launch rejected")
        task = result["tasks"][0]
        require(expected_test(task, account, definition, token), "Returned test identity mismatch")
        task_arn = task["taskArn"]
        (out / "test-task-arn.txt").write_text(task_arn + "\n")
        deadline = time.monotonic() + 360
        while time.monotonic() < deadline:
            task = describe(task_arn)
            require(task["lastStatus"] != "STOPPED", "Fresh task stopped before validation")
            if task["lastStatus"] == "RUNNING":
                container = app.single(task["containers"], "test container")
                require(container["name"] == "apache" and container["imageDigest"] == digest
                        and container["lastStatus"] == "RUNNING", "Fresh task image/status differs")
                stream = "apache/apache/" + task_arn.rsplit("/", 1)[1]
                try:
                    logs = aws("logs", "get-log-events", "--log-group-name", "/ecs/project1-secure-apache",
                               "--log-stream-name", stream, "--limit", "100")
                except Blocked:
                    logs = {"events": []}
                if any(e["message"].strip() == token for e in logs["events"]):
                    validation_ok = True
                    break
            time.sleep(8)
        require(validation_ok, "Fresh private task / log delivery verification timed out")
        print("Fresh Fargate task pulled approved digest and delivered test log: PASS", flush=True)
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        error = type(exc).__name__
        print("Validation stopped:", str(exc) if isinstance(exc, Blocked) else error, flush=True)
    finally:
        # Attempt cleanup despite interrupted/failed launch or validation.
        try:
            cleanup_ok = cleanup()
        except (Exception, SystemExit, KeyboardInterrupt):
            cleanup_ok = False
        if cleanup_ok:
            print("Temporary task cleanup: PASS (or no task launch attempted)", flush=True)
        else:
            print("CRITICAL: test task cleanup not confirmed; inspect exact private token/task evidence.", flush=True)

    if error or not validation_ok or not cleanup_ok:
        restored = False
        if mutation_attempted:
            try:
                restored = restore()
            except (Exception, SystemExit, KeyboardInterrupt):
                restored = False
        print("Original trust restored/unchanged:", "PASS" if restored else "REVIEW REQUIRED", flush=True)
        print("Do not push or edit Terraform state. Reconcile a fresh plan after any rollback.", flush=True)
        raise Blocked("Live validation or cleanup incomplete; inspect private evidence")

    try:
        execution_policy(gate.hardened_trust(account))
        service_health()
        gate.verify_live_release(aws, plan, baseline, account)
        print("Final service, HTTPS, execution policy and release OIDC regression: PASS", flush=True)
    except (Exception, SystemExit, KeyboardInterrupt):
        try:
            restored = restore()
        except (Exception, SystemExit, KeyboardInterrupt):
            restored = False
        print("Original trust restored/unchanged:", "PASS" if restored else "REVIEW REQUIRED")
        raise Blocked("Final live regression failed; reconcile Terraform state via fresh plan")
    # A failed post-apply drift check is not a reason to blindly undo a verified
    # hardened trust. It is a Stage 6 acceptance blocker.
    tf("plan", "-input=false", "-no-color", "-lock-timeout=60s", "-detailed-exitcode", timeout=360)
    print("Fresh Terraform plan: no proposed changes", flush=True)
    (out / "state-after.tfstate").write_bytes(tf("state", "pull"))
    print("STAGE 6.3 CONTROLLED APPLY AND FRESH TASK VALIDATION PASSED. Stage 6 acceptance still pending.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3, "Usage: stage6-iam-apply.py PRIVATE_STAGE5_PLAN_JSON PRIVATE_STAGE6_EVIDENCE_DIR")
        main(*sys.argv[1:])
    except Blocked as exc:
        sys.exit("BLOCKED: " + str(exc))
    except (Exception, SystemExit, KeyboardInterrupt) as exc:
        sys.exit("BLOCKED: " + type(exc).__name__ + "; keep diagnostics private.")
