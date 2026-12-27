"""Stage 6.3: verify a saved plan changes only the ECS execution role trust."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROLE = "aws_iam_role.execution"
ROLE_NAME = "project1-container-execution"
REGION = "us-east-1"
SERVICE = "project1-secure-apache"
CLUSTER = "project1-container-cluster"


def require(ok, message):
    if not ok:
        raise SystemExit("BLOCKED: " + message)


def original_trust():
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}


def hardened_trust(account):
    value = original_trust()
    value["Statement"][0]["Condition"] = {
        "ArnLike": {"aws:SourceArn": f"arn:aws:ecs:{REGION}:{account}:*"},
        "StringEquals": {"aws:SourceAccount": account},
    }
    return value


def without(d, keys):
    return {k: v for k, v in d.items() if k not in keys}


def verify_plan(plan, account):
    require(not plan.get("errored", False) and plan.get("complete", True),
            "Terraform plan incomplete")
    require(plan["variables"]["expected_account_id"]["value"] == account, "Plan account")
    changes = [r for r in plan["resource_changes"]
               if r["mode"] == "managed" and r["change"]["actions"] != ["no-op"]]
    require(len(changes) == 1 and changes[0]["address"] == ROLE
            and changes[0]["change"]["actions"] == ["update"], "Only one in-place IAM update allowed")
    c = changes[0]["change"]
    before, after = c["before"], c["after"]
    require(before["name"] == ROLE_NAME and before["arn"] == f"arn:aws:iam::{account}:role/{ROLE_NAME}",
            "Unexpected execution role identity")
    require(not c.get("replace_paths"), "Unexpected replacement")
    require(not any(v for k, v in c.get("after_unknown", {}).items()
                    if k == "assume_role_policy"), "Unresolved trust value")
    require(without(before, {"assume_role_policy"}) == without(after, {"assume_role_policy"}),
            "Other role fields would change")
    require(json.loads(before["assume_role_policy"]) == original_trust(),
            "Unexpected current trust")
    require(json.loads(after["assume_role_policy"]) == hardened_trust(account),
            "Unexpected target trust")
    for r in plan.get("resource_drift", []):
        ch = r["change"]
        require(ch["actions"] == ["update"] and ch.get("before") and ch.get("after"),
                "Unexpected drift action")
        if r["address"] == "aws_appautoscaling_target.app":
            keys = {"tags", "tags_all"}
        elif r["address"] == "aws_ecs_service.app":
            keys = {"task_definition", "desired_count"}
            new = ch["after"]
            require(2 <= new["desired_count"] <= 4 and
                    new["task_definition"].startswith(
                        f"arn:aws:ecs:{REGION}:{account}:task-definition/{SERVICE}:"),
                    "Unexpected service drift")
        else:
            raise SystemExit("BLOCKED: Unexpected drift resource " + r["address"])
        require(without(ch["before"], keys) == without(ch["after"], keys),
                "Drift outside known handoff fields")
    return True


def main(baseline_path):
    os.umask(0o077)
    baseline = json.loads(Path(baseline_path).read_text())["variables"]
    account = baseline["expected_account_id"]["value"]
    cert = baseline["certificate_arn"]["value"]
    require(re.fullmatch(r"[0-9]{12}", account) and
            cert.startswith(f"arn:aws:acm:{REGION}:{account}:certificate/"), "Invalid saved inputs")
    root = Path(__file__).resolve().parents[2]
    tf = root / "automation/terraform/workload"
    env = {k: v for k, v in os.environ.items() if not k.startswith("TF_CLI_ARGS")}
    env.update(AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="2",
               AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=cert)
    out = Path(tempfile.mkdtemp(prefix="stage6-iam-plan-",
                               dir=Path.home() / ".local/share/project1-security"))
    print("Private evidence directory:", out, flush=True)

    def call(label, argv, codes=(0,), timeout=120):
        result = subprocess.run(argv, cwd=root, env=env, capture_output=True, timeout=timeout)
        (out / (label + ".stderr")).write_bytes(result.stderr)
        if result.returncode not in codes:
            (out / (label + ".stdout")).write_bytes(result.stdout)
        require(result.returncode in codes, label + " failed; check private diagnostics")
        return result.stdout

    branch = call("branch", ["git", "branch", "--show-current"]).decode().strip()
    require(branch == "feature/terraform-docker-automation", "Wrong branch")
    require(not call("status", ["git", "status", "--porcelain"]).strip(), "Working tree not clean")
    head = call("head", ["git", "rev-parse", "HEAD"])
    (out / "commit.txt").write_bytes(head)

    def aws(*args):
        return json.loads(call("aws-" + args[1], ["aws", *args, "--region", REGION, "--output", "json"]))

    require(aws("sts", "get-caller-identity")["Account"] == account, "AWS identity mismatch")
    old = aws("iam", "get-role", "--role-name", ROLE_NAME)["Role"]
    require(old["Arn"] == f"arn:aws:iam::{account}:role/{ROLE_NAME}" and
            old["AssumeRolePolicyDocument"] == original_trust(), "Current execution role trust")
    s = aws("ecs", "describe-services", "--cluster", CLUSTER, "--services", SERVICE)
    require(not s.get("failures") and len(s["services"]) == 1, "ECS lookup")
    s = s["services"][0]
    require(s["status"] == "ACTIVE" and 2 <= s["desiredCount"] == s["runningCount"] <= 4
            and s["pendingCount"] == 0 and len(s["deployments"]) == 1
            and s["deployments"][0]["rolloutState"] == "COMPLETED"
            and s["taskDefinition"].startswith(
                f"arn:aws:ecs:{REGION}:{account}:task-definition/{SERVICE}:"), "ECS not stable")
    (out / "service-before.json").write_text(json.dumps(s, indent=2))
    (out / "trust-before.json").write_text(json.dumps(old["AssumeRolePolicyDocument"], indent=2))
    print("Account, original execution trust and ECS health: PASS", flush=True)
    prefix = ["terraform", "-chdir=" + str(tf)]
    (out / "state-before.tfstate").write_bytes(call("state", prefix + ["state", "pull"]))
    call("format", prefix + ["fmt", "-check", "-diff"])
    call("validate", prefix + ["validate", "-no-color"])
    print("Terraform formatting and validation: PASS", flush=True)
    saved = out / "execution-trust.tfplan"
    output = call("plan", prefix + ["plan", "-input=false", "-no-color", "-lock-timeout=60s",
                                    "-detailed-exitcode", "-out=" + str(saved)],
                  codes=(0, 2), timeout=360)
    (out / "plan.log").write_bytes(output)
    require(saved.is_file(), "Saved plan absent")
    details = call("show", prefix + ["show", "-json", str(saved)])
    (out / "plan.json").write_bytes(details)
    verify_plan(json.loads(details), account)
    print("Exactly one in-place execution role trust update: PASS")
    print("No create, delete, replacement or other managed update: PASS")
    print("Exact account and regional ECS trust restrictions: PASS")
    names = ["execution-trust.tfplan", "plan.json", "state-before.tfstate",
             "commit.txt", "trust-before.json", "service-before.json"]
    checksums = "".join(hashlib.sha256((out / n).read_bytes()).hexdigest() + "  " + n + "\n"
                        for n in names)
    (out / "evidence.sha256").write_text(checksums)
    print("Saved plan, rollback trust and state backup checksums: PASS")
    print("STAGE 6.3 IAM PLAN VERIFIED. Nothing applied.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB automation/verify/stage6-iam-plan.py PRIVATE_STAGE5_PLAN_JSON")
    try:
        main(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        sys.exit("BLOCKED: Plan audit failed (" + type(exc).__name__ + "). Keep diagnostics private.")
