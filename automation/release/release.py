"""Fail-closed, image-only release to the existing Project 1 service.

Run only after the same-run credential-free CI and protected environment review.
No Terraform state access, desired count edits, or manual rollback mutations.
"""
import copy
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.request

REGION = "us-east-1"
CLUSTER = "project1-container-cluster"
NAME = "project1-secure-apache"
BRANCH = "refs/heads/feature/terraform-docker-automation"
SITE = "https://cloudproject.projectstackhub.com/"
BASELINE = "sha256:e5cede6af431ea59982b32af556b122ecfd090d915f536a5290ba42518b5784d"
REGISTER_FIELDS = (
    "family", "executionRoleArn", "networkMode", "containerDefinitions",
    "volumes", "requiresCompatibilities", "cpu", "memory", "runtimePlatform",
    "placementConstraints", "ephemeralStorage", "pidMode", "ipcMode",
    "proxyConfiguration", "inferenceAccelerators", "enableFaultInjection",
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class Blocked(RuntimeError):
    pass


class AwsError(Blocked):
    pass


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def run(argv, data=None, timeout=60):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # Print neither AWS response bodies nor credential-bearing process output.
        if argv[0] == "aws":
            match = re.search(rb"\(([A-Za-z0-9]+)\) when calling", result.stderr)
            code = match.group(1).decode() if match else "UnknownError"
            raise AwsError(f"{argv[1]} {argv[2]}: {code}")
        raise Blocked(f"{argv[0]} {argv[1]} failed")
    return result.stdout


def aws(*args):
    return json.loads(run(["aws", *args, "--region", REGION, "--output", "json",
                           "--no-cli-pager"]))


def single(items, label):
    require(len(items) == 1, f"Expected exactly one {label}")
    return items[0]


def service():
    response = aws("ecs", "describe-services", "--cluster", CLUSTER, "--services", NAME)
    require(not response.get("failures"), "ECS service lookup failed")
    return single(response["services"], "service")


def safe_service(s):
    d = s["deploymentConfiguration"]
    require(s["status"] == "ACTIVE" and s["launchType"] == "FARGATE", "Unexpected service")
    require(2 <= s["desiredCount"] <= 4, "Unexpected desired count")
    require(s.get("deploymentController", {}).get("type", "ECS") == "ECS",
            "Not an ECS rolling deployment")
    require(d["minimumHealthyPercent"] == 100 and d["maximumPercent"] == 200,
            "Deployment capacity settings changed")
    # AWS can return additional settings such as resetOnHealthyTask and
    # thresholdConfiguration. Require both protection flags explicitly.
    breaker = d.get("deploymentCircuitBreaker")
    require(isinstance(breaker, dict), "Missing or invalid ECS deployment circuit breaker")
    require(breaker.get("enable") is True, "ECS deployment circuit breaker not enabled")
    require(breaker.get("rollback") is True, "ECS automatic rollback not enabled")
    require(not s.get("enableExecuteCommand", False), "ECS Exec enabled")
    require(s["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"] == "DISABLED",
            "Public IP enabled")
    lb = single(s["loadBalancers"], "service target group")
    require(lb["containerName"] == "apache" and lb["containerPort"] == 8080,
            "Unexpected service load balancer mapping")


def stable(s, arn):
    return (
        s["taskDefinition"] == arn and s["desiredCount"] == s["runningCount"]
        and s["pendingCount"] == 0 and len(s["deployments"]) == 1
        and s["deployments"][0]["taskDefinition"] == arn
        and s["deployments"][0]["rolloutState"] == "COMPLETED"
    )


def website():
    try:
        with urllib.request.urlopen(SITE, timeout=12) as r:
            body = r.read(1024 * 1024)
            return (r.status == 200 and r.geturl() == SITE
                    and b"Welcome to My CloudOps Project" in body
                    and b"Secure and Automated AWS Container Infrastructure" in body)
    except (OSError, ValueError):
        return False


def task(arn):
    return aws("ecs", "describe-task-definition", "--task-definition", arn)["taskDefinition"]


def safe_task(t, registry, account):
    require(t["family"] == NAME and t["status"] == "ACTIVE", "Unexpected task family/status")
    require(t["cpu"] == "256" and t["memory"] == "512" and t["networkMode"] == "awsvpc",
            "Task CPU, memory or network changed")
    require(t["requiresCompatibilities"] == ["FARGATE"], "Task not Fargate-only")
    require(t["runtimePlatform"] == {"cpuArchitecture": "X86_64", "operatingSystemFamily": "LINUX"},
            "Unexpected platform")
    require(not t.get("taskRoleArn") and t["executionRoleArn"].startswith(f"arn:aws:iam::{account}:role/"),
            "Unexpected task IAM role")
    c = single(t["containerDefinitions"], "container")
    require(c["name"] == "apache" and c["essential"] and c["user"] == "65534:65534",
            "Unexpected application identity")
    require(c["readonlyRootFilesystem"] and not c.get("privileged", False),
            "Container hardening changed")
    caps = c["linuxParameters"]["capabilities"]
    require(caps["drop"] == ["ALL"] and not caps.get("add"), "Unexpected capabilities")
    require(c["mountPoints"] == [{"sourceVolume": "apache-tmp", "containerPath": "/tmp",
                                  "readOnly": False}], "Unexpected writable mount")
    require(t["volumes"] == [{"name": "apache-tmp", "host": {}}]
            or t["volumes"] == [{"name": "apache-tmp"}], "Unexpected task volume")
    port = single(c["portMappings"], "container port")
    require(port["containerPort"] == 8080 and port["protocol"] == "tcp", "Unexpected port")
    require(c["logConfiguration"]["logDriver"] == "awslogs"
            and c["logConfiguration"]["options"]["awslogs-group"] == "/ecs/project1-secure-apache",
            "Unexpected logging")
    for key in ("entryPoint", "command", "environment", "environmentFiles", "secrets",
                "resourceRequirements", "volumesFrom", "systemControls"):
        require(not c.get(key), f"Unexpected container {key}")
    prefix = registry + "/" + NAME + "@"
    require(c["image"].startswith(prefix) and DIGEST.fullmatch(c["image"][len(prefix):]),
            "Image not pinned to project ECR digest")
    return c["image"][len(prefix):]


def register_payload(t, image):
    payload = {k: copy.deepcopy(t[k]) for k in REGISTER_FIELDS if k in t}
    payload["containerDefinitions"][0]["image"] = image
    return payload


def verify_revision(old, new, image):
    require(new["taskDefinitionArn"] != old["taskDefinitionArn"]
            and new["revision"] > old["revision"], "New revision not registered")
    require(new["containerDefinitions"][0]["image"] == image, "Registered image mismatch")
    require(register_payload(old, image) == register_payload(new, image),
            "Registered configuration changed beyond image")


def timestamp(value):
    if isinstance(value, (int, float)):
        return dt.datetime.fromtimestamp(value, dt.timezone.utc)
    result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.tzinfo is not None, "Timestamp lacks timezone")
    return result


def retention_guard(images, protected, tag):
    require(not any(tag in x.get("imageTags", []) for x in images), "Release tag exists")
    releases = [x for x in images if any(t.startswith("release-") for t in x.get("imageTags", []))]
    for digest in protected:
        current = single([x for x in releases if x["imageDigest"] == digest], "protected release image")
        # Conservative: count equal timestamps as potentially newer. Allow one new digest.
        newer = sum(x["imageDigest"] != digest
                    and timestamp(x["imagePushedAt"]) >= timestamp(current["imagePushedAt"])
                    for x in releases)
        require(newer < 4, "ECR retention could expire a protected image; release blocked")


def verify_policy(policy):
    rules = sorted(policy["rules"], key=lambda x: x["rulePriority"])
    require(len(rules) == 2, "Unexpected ECR lifecycle policy")
    require(rules[0]["selection"] == {"tagStatus": "untagged", "countType": "sinceImagePushed",
                                      "countUnit": "days", "countNumber": 7},
            "Unexpected untagged image lifecycle")
    require(rules[1]["selection"] == {"tagStatus": "tagged", "tagPrefixList": ["release-"],
                                      "countType": "imageCountMoreThan", "countNumber": 5},
            "Unexpected release image retention")
    require(all(r["action"] == {"type": "expire"} for r in rules), "Unexpected lifecycle action")


def scan_status(data, digest, now):
    require(data["imageId"]["imageDigest"] == digest, "Scan digest mismatch")
    status = data["imageScanStatus"]["status"]
    if status in ("IN_PROGRESS", "PENDING"):
        return False
    require(status == "COMPLETE", "ECR scan did not complete successfully")
    findings = data["imageScanFindings"]
    age = (now - timestamp(findings["imageScanCompletedAt"])).total_seconds()
    require(-60 <= age <= 86400, "ECR scan older than 24 hours or clock mismatch")
    counts = findings.get("findingSeverityCounts")
    require(isinstance(counts, dict), "ECR severity counts unavailable")
    require(all(type(n) is int and n >= 0 for n in counts.values()), "Invalid ECR severity counts")
    require(counts.get("HIGH", 0) == counts.get("CRITICAL", 0) == 0,
            "ECR HIGH or CRITICAL findings block deployment")
    return True


def wait_scan(digest):
    until = time.monotonic() + 300
    while time.monotonic() < until:
        try:
            data = aws("ecr", "describe-image-scan-findings", "--repository-name", NAME,
                       "--image-id", f"imageDigest={digest}")
        except AwsError as exc:
            if "ScanNotFoundException" not in str(exc):
                raise
        else:
            if scan_status(data, digest, dt.datetime.now(dt.timezone.utc)):
                print("ECR completed scan within 24 hours: no HIGH/CRITICAL findings", flush=True)
                return
        time.sleep(12)
    raise Blocked("ECR scan did not become available within five minutes")


def monitor(old, new):
    until = time.monotonic() + 720
    failed_health = 0
    samples = 0
    while time.monotonic() < until:
        s = service()
        safe_service(s)
        ok = website()
        samples += 1
        failed_health += int(not ok)
        print(f"Rollout sample {samples}: desired={s['desiredCount']} running={s['runningCount']} website={'PASS' if ok else 'FAIL'}",
              flush=True)
        states = [d["rolloutState"] for d in s["deployments"] if d["taskDefinition"] == new]
        require("FAILED" not in states, "ECS reported failed deployment; circuit breaker rollback may continue")
        require(s["taskDefinition"] in (old, new), "Unexpected competing service deployment")
        if s["taskDefinition"] == old:
            raise Blocked("ECS reverted to previous task definition; verify automatic rollback")
        if stable(s, new):
            require(failed_health == 0, "Deployment stable but at least one website check failed")
            print(f"Release stable; {samples} sampled HTTPS checks passed", flush=True)
            return
        time.sleep(15)
    raise Blocked("Deployment monitoring expired; ECS may still be progressing")


def main():
    require(os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF") == BRANCH,
            "Release requires approved feature branch push")
    request = json.loads(Path("automation/release/request.json").read_text())
    require(request.get("release") is True and isinstance(request.get("request"), str)
            and bool(request["request"].strip()), "Invalid explicit release request")
    account = os.environ.get("AWS_ACCOUNT_ID", "")
    require(re.fullmatch(r"[0-9]{12}", account), "Missing expected AWS account")
    identity = aws("sts", "get-caller-identity")
    require(identity["Account"] == account
            and identity["Arn"].startswith(f"arn:aws:sts::{account}:assumed-role/project1-github-release/"),
            "OIDC assumed role/account did not match")
    print("Live AWS OIDC identity: PASS", flush=True)
    registry = f"{account}.dkr.ecr.{REGION}.amazonaws.com"
    s = service()
    safe_service(s)
    breaker = s["deploymentConfiguration"]["deploymentCircuitBreaker"]
    print("ECS circuit breaker and automatic rollback: PASS "
          f"(additional settings: {len(breaker) - 2})", flush=True)
    old = s["taskDefinition"]
    require(stable(s, old) and website(), "Original service not stable and healthy")
    current = task(old)
    protected = {BASELINE, safe_task(current, registry, account)}
    repo = single(aws("ecr", "describe-repositories", "--repository-names", NAME)["repositories"], "ECR repository")
    require(repo["imageTagMutability"] == "IMMUTABLE" and repo["imageScanningConfiguration"]["scanOnPush"],
            "ECR immutability or scan-on-push disabled")
    verify_policy(json.loads(aws("ecr", "get-lifecycle-policy", "--repository-name", NAME)["lifecyclePolicyText"]))
    run_id, attempt, commit = (os.environ[k] for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"))
    require(run_id.isdigit() and attempt.isdigit() and re.fullmatch(r"[0-9a-f]{40}", commit),
            "Invalid GitHub run context")
    tag = f"release-{run_id}-{attempt}-{commit[:12]}"
    retention_guard(aws("ecr", "describe-images", "--repository-name", NAME)["imageDetails"], protected, tag)
    image_id = os.environ["SCANNED_IMAGE_ID"]
    require(DIGEST.fullmatch(image_id), "Invalid scanned image ID")
    inspect = single(json.loads(run(["docker", "image", "inspect", "project1-ci:local"])), "local image")
    require(inspect["Id"] == image_id and inspect["Architecture"] == "amd64" and inspect["Os"] == "linux",
            "Loaded image does not match scanned AMD64 image")
    print("Original service, hardened task, ECR retention and exact scanned image: PASS", flush=True)
    target = f"{registry}/{NAME}:{tag}"
    try:
        password = run(["aws", "ecr", "get-login-password", "--region", REGION, "--no-cli-pager"])
        run(["docker", "login", "--username", "AWS", "--password-stdin", registry], data=password)
        del password
        run(["docker", "tag", image_id, target])
        run(["docker", "push", target], timeout=240)
    finally:
        subprocess.run(["docker", "logout", registry], capture_output=True, timeout=30, check=False)
    details = single(aws("ecr", "describe-images", "--repository-name", NAME,
                         "--image-ids", f"imageTag={tag}")["imageDetails"], "published image")
    digest = details["imageDigest"]
    require(DIGEST.fullmatch(digest), "Invalid ECR image digest")
    manifest = aws("ecr", "batch-get-image", "--repository-name", NAME, "--image-ids",
                   f"imageDigest={digest}")
    require(not manifest.get("failures"), "ECR manifest lookup failed")
    m = single(manifest["images"], "ECR manifest")
    require(m["imageId"]["imageDigest"] == digest
            and json.loads(m["imageManifest"])["config"]["digest"] == image_id,
            "Published image config does not match scanned image")
    print("Published immutable ECR image matches scanned image", flush=True)
    wait_scan(digest)
    # Never advance the service if the previous known-good image disappeared or service changed.
    for d in protected:
        single(aws("ecr", "describe-images", "--repository-name", NAME,
                   "--image-ids", f"imageDigest={d}")["imageDetails"], "protected image")
    fresh = service()
    safe_service(fresh)
    require(stable(fresh, old) and website(), "Service changed during ECR publish")
    image = f"{registry}/{NAME}@{digest}"
    payload = register_payload(current, image)
    # No temporary files containing account or role data in the repository.
    result = aws("ecs", "register-task-definition", "--cli-input-json", json.dumps(payload))
    next_task = result["taskDefinition"]
    safe_task(next_task, registry, account)
    verify_revision(current, next_task, image)
    new = next_task["taskDefinitionArn"]
    print("New hardened task definition registered; only image changed", flush=True)
    fresh = service()
    safe_service(fresh)
    require(stable(fresh, old) and website(), "Service changed before deployment")
    updated = aws("ecs", "update-service", "--cluster", CLUSTER, "--service", NAME, "--task-definition", new)
    require(updated["service"]["taskDefinition"] == new, "ECS did not accept requested task definition")
    print("ECS rolling deployment requested; native rollback enabled", flush=True)
    monitor(old, new)


if __name__ == "__main__":
    try:
        main()
    except Blocked as exc:
        print(f"RELEASE BLOCKED: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        print("RELEASE BLOCKED: invalid/missing data or command timeout; verify AWS state before retry",
              file=sys.stderr, flush=True)
        sys.exit(1)
