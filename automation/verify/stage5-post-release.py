"""Owner-side release verification. AWS reads and a Terraform plan only."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("release", ROOT / "automation/release/release.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
CLUSTER, NAME = app.CLUSTER, app.NAME
RESOURCE = f"service/{CLUSTER}/{NAME}"
require = app.require


def verify_tasks(tasks, targets, arn, digest, count):
    require(not tasks.get("failures") and len(tasks["tasks"]) == count,
            "Task count or lookup mismatch")
    ips, zones = set(), set()
    for task in tasks["tasks"]:
        require(task["lastStatus"] == "RUNNING" and task["taskDefinitionArn"] == arn,
                "Unexpected task revision or status")
        c = app.single(task["containers"], "Apache container")
        require(c["name"] == "apache" and c.get("imageDigest") == digest,
                "Running image differs from the release digest")
        ip = app.single(c["networkInterfaces"], "container interface")["privateIpv4Address"]
        ips.add((ip, 8080))
        zones.add(task["availabilityZone"])
    require(len(ips) == count and len(zones) >= 2, "Check task IPs and availability zones")
    healthy = set()
    for target in targets["TargetHealthDescriptions"]:
        state = target["TargetHealth"]["State"]
        if state == "draining":
            continue
        require(state == "healthy", "A non-draining target is unhealthy")
        healthy.add((target["Target"]["Id"], target["Target"]["Port"]))
    require(healthy == ips, "Healthy target IPs do not match live tasks")


def verify_scaling(target, policy):
    require(target["ResourceId"] == policy["ResourceId"] == RESOURCE, "Scaling resource mismatch")
    require(target["MinCapacity"] == 2 and target["MaxCapacity"] == 4
            and not any(target.get("SuspendedState", {}).values()), "Scaling limits changed")
    cfg = policy["TargetTrackingScalingPolicyConfiguration"]
    require(policy["PolicyType"] == "TargetTrackingScaling"
            and cfg["PredefinedMetricSpecification"]["PredefinedMetricType"]
            == "ECSServiceAverageCPUUtilization"
            and cfg["TargetValue"] == 50 and cfg["ScaleOutCooldown"] == 60
            and cfg["ScaleInCooldown"] == 120 and not cfg.get("DisableScaleIn", False),
            "CPU target tracking changed")


def main(plan_file, tag):
    os.umask(0o077)
    plan_file = Path(plan_file).resolve()
    os.chdir(ROOT)
    os.environ.update(AWS_PAGER="", AWS_REGION=app.REGION, AWS_DEFAULT_REGION=app.REGION)
    for key in ("TF_CLI_ARGS", "TF_CLI_ARGS_plan"):
        os.environ.pop(key, None)
    require(re.fullmatch(r"release-[0-9]+-[0-9]+-[0-9a-f]{12}", tag), "Invalid release tag")
    require(app.run(["git", "branch", "--show-current"]).strip()
            == b"feature/terraform-docker-automation", "Wrong branch")
    require(not app.run(["git", "status", "--porcelain"]).strip(), "Working tree not clean")
    values = json.loads(Path(plan_file).read_text())["variables"]
    account, cert = (values[k]["value"] for k in ("expected_account_id", "certificate_arn"))
    require(re.fullmatch(r"[0-9]{12}", account)
            and app.aws("sts", "get-caller-identity")["Account"] == account
            and cert.startswith(f"arn:aws:acm:{app.REGION}:{account}:certificate/"),
            "Unexpected account or certificate")
    base = Path.home() / ".local/share/project1-security"
    out = Path(tempfile.mkdtemp(prefix="stage5-post-release-", dir=base))
    print("Private evidence directory:", out)

    def read(label, *args):
        data = app.aws(*args)
        (out / (label + ".json")).write_text(json.dumps(data, indent=2))
        return data

    s = app.single(read("service", "ecs", "describe-services", "--cluster", CLUSTER,
                        "--services", NAME)["services"], "service")
    app.safe_service(s)
    arn = s["taskDefinition"]
    prefix = f"arn:aws:ecs:{app.REGION}:{account}:task-definition/{NAME}:"
    require(arn.startswith(prefix) and app.stable(s, arn), "Service not stable")
    old, new = [read(label, "ecs", "describe-task-definition", "--task-definition", value)
                ["taskDefinition"] for label, value in (("original", prefix + "1"), ("new", arn))]
    registry = f"{account}.dkr.ecr.{app.REGION}.amazonaws.com"
    require(app.safe_task(old, registry, account) == app.BASELINE, "Bootstrap revision changed")
    digest = app.safe_task(new, registry, account)
    release_image = f"{registry}/{NAME}@{digest}"
    app.verify_revision(old, new, release_image)
    for label, key, expected in (("published", "imageTag=" + tag, digest),
                                 ("rollback", "imageDigest=" + app.BASELINE, app.BASELINE)):
        image = app.single(read(label, "ecr", "describe-images", "--repository-name", NAME,
                                "--image-ids", key)["imageDetails"], "ECR image")
        require(image["imageDigest"] == expected, "ECR digest mismatch")
    print("Release image, security and rollback image: PASS. ECS revision", new["revision"])

    arns = read("task-list", "ecs", "list-tasks", "--cluster", CLUSTER,
                "--service-name", NAME, "--desired-status", "RUNNING")["taskArns"]
    require(len(arns) == s["runningCount"], "Task count changed during verification")
    tasks = read("tasks", "ecs", "describe-tasks", "--cluster", CLUSTER, "--tasks", *arns)
    targets = read("targets", "elbv2", "describe-target-health",
                   "--target-group-arn", s["loadBalancers"][0]["targetGroupArn"])
    verify_tasks(tasks, targets, arn, digest, len(arns))
    print("Healthy targets matching released tasks across AZs:", len(arns))
    scaling = ["--service-namespace", "ecs", "--scalable-dimension", "ecs:service:DesiredCount"]
    target = app.single(read("target", "application-autoscaling", "describe-scalable-targets",
                             *scaling, "--resource-ids", RESOURCE)["ScalableTargets"], "scaling target")
    policy = app.single(read("policy", "application-autoscaling", "describe-scaling-policies",
                             *scaling, "--resource-id", RESOURCE)["ScalingPolicies"], "scaling policy")
    verify_scaling(target, policy)
    require(app.website(), "HTTPS content check failed")
    print("CPU 50%, capacity 2-4 and HTTPS: PASS")

    kbs = read("kb", "bedrock-agent", "list-knowledge-bases")["knowledgeBaseSummaries"]
    require(any(k["name"] == "enterprise-ai-knowledge-base" and k["status"] == "ACTIVE"
                for k in kbs), "Project 2 knowledge base not confirmed ACTIVE")
    stack = app.single(read("stack", "cloudformation", "describe-stacks",
                            "--stack-name", "enterprise-ai-security-posture",
                            "--query", "Stacks[].{StackStatus:StackStatus}"), "AI security stack")
    require(stack["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
            "Project 2 stack not in a completed state")
    print("Project 2 knowledge base and stack status: PASS")

    os.environ.update(TF_VAR_expected_account_id=account, TF_VAR_certificate_arn=cert)
    with (out / "plan.log").open("w") as log:
        rc = subprocess.run(["terraform", "-chdir=automation/terraform/workload", "plan",
                             "-input=false", "-no-color", "-lock-timeout=60s", "-detailed-exitcode"],
                            stdout=log, stderr=subprocess.STDOUT, timeout=300).returncode
    require(rc == 0, "Terraform proposes changes" if rc == 2 else "Terraform plan failed")
    final = app.service()
    app.safe_service(final)
    require(app.stable(final, arn) and final["desiredCount"] == len(arns),
            "Service changed during check")
    print("Terraform plan: 0 proposed changes")
    print("POST-RELEASE CHECKS PASSED. No apply or release requested.")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except app.Blocked as exc:
        sys.exit(f"STOP: {exc}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        import traceback
        line = traceback.extract_tb(exc.__traceback__)[-1].lineno
        sys.exit(f"STOP: {type(exc).__name__} at line {line}. Keep evidence private.")
