"""Read-only IAM audit and one bounded WAF block/normal HTTPS regression."""
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid

REGION = "us-east-1"
HOST = "cloudproject.projectstackhub.com"
NAME = "project1-secure-apache"
CLUSTER = "project1-container-cluster"
ROLE = "project1-container-execution"
POLICY = "project1-image-pull-and-logs"
LOG_GROUP = "aws-waf-logs-project1"
RULE = "SizeRestrictions_QUERYSTRING"
MARKER = b"Welcome to My CloudOps Project"


def require(ok, label):
    if not ok:
        raise SystemExit("REVIEW: " + label)


def verify_execution(read, account, resources):
    args = ("--role-name", ROLE)
    role = read("role", "iam", "get-role", *args)["Role"]
    expected = resources["aws_iam_role.execution"]
    require(role["Arn"] == expected["arn"] == f"arn:aws:iam::{account}:role/{ROLE}",
            "Unexpected execution role")
    require(role["AssumeRolePolicyDocument"] == json.loads(expected["assume_role_policy"]),
            "Execution trust differs from reviewed baseline")
    require(not read("attached", "iam", "list-attached-role-policies", *args)["AttachedPolicies"],
            "Unexpected attached execution role policy")
    require(read("inline", "iam", "list-role-policies", *args)["PolicyNames"] == [POLICY],
            "Unexpected inline execution role policy")
    doc = read("policy", "iam", "get-role-policy", *args, "--policy-name", POLICY)["PolicyDocument"]
    require(doc == json.loads(resources["aws_iam_role_policy.execution"]["policy"]),
            "Execution permissions differ from reviewed baseline")
    svc = read("service", "ecs", "describe-services", "--cluster", CLUSTER,
               "--services", NAME)
    require(not svc.get("failures") and len(svc["services"]) == 1, "Service lookup")
    s = svc["services"][0]
    require(s["status"] == "ACTIVE" and s["runningCount"] == s["desiredCount"] == 2
            and s["pendingCount"] == 0 and len(s["deployments"]) == 1
            and s["deployments"][0]["rolloutState"] == "COMPLETED",
            "ECS baseline not stable")
    require(not s.get("enableExecuteCommand") and
            s["networkConfiguration"]["awsvpcConfiguration"]["assignPublicIp"] == "DISABLED",
            "ECS private settings changed")
    arn = s["taskDefinition"]
    require(arn.startswith(f"arn:aws:ecs:{REGION}:{account}:task-definition/{NAME}:"),
            "Unexpected task definition")
    task = read("task", "ecs", "describe-task-definition",
                "--task-definition", arn)["taskDefinition"]
    require(task["executionRoleArn"] == role["Arn"] and not task.get("taskRoleArn"),
            "Execution role changed or application AWS role present")
    return "Condition" in role["AssumeRolePolicyDocument"]["Statement"][0]


def request(path):
    conn = http.client.HTTPSConnection(HOST, timeout=15)
    try:
        conn.request("GET", path, headers={"User-Agent": "Project1Stage6Check/1.0",
                                           "Cache-Control": "no-cache"})
        res = conn.getresponse()
        return res.status, res.read(1024 * 1024)
    finally:
        conn.close()


def verify_normal():
    status, body = request("/")
    require(status == 200 and MARKER in body, "Normal HTTPS content check failed")
    return body


def check_event(events, path):
    for e in events:
        if not isinstance(e.get("message"), str):
            continue
        d = json.loads(e["message"])
        http = d.get("httpRequest", {})
        if http.get("uri") != path:
            continue
        terminating = [g.get("terminatingRule") or {} for g in d.get("ruleGroupList", [])]
        require(d.get("action") == "BLOCK", "Correlated WAF event not BLOCK")
        require(d.get("terminatingRuleId") == RULE or
                any(g.get("ruleId") == RULE for g in terminating), "Unexpected terminating WAF rule")
        require(http.get("args") == "REDACTED", "Query redaction not verified")
        return True
    return False


def main(plan_file):
    os.umask(0o077)
    p = json.loads(Path(plan_file).read_text())
    account = p["variables"]["expected_account_id"]["value"]
    require(re.fullmatch(r"[0-9]{12}", account), "Invalid saved account input")
    resources = {r["address"]: r["values"] for r in p["planned_values"]["root_module"]["resources"]}
    base = Path.home() / ".local/share/project1-security"
    out = Path(tempfile.mkdtemp(prefix="stage6-iam-waf-", dir=base))
    print("Private evidence directory:", out, flush=True)
    env = dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="2",
               AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")

    def read(label, service, operation, *args):
        result = subprocess.run(["aws", service, operation, *args, "--region", REGION,
                                 "--output", "json"], capture_output=True, env=env, timeout=60)
        if result.returncode:
            (out / (label + ".err")).write_bytes(result.stderr)
            raise SystemExit("REVIEW: " + label + " API failed. Keep error private.")
        data = json.loads(result.stdout)
        if service != "sts":
            (out / (label + ".json")).write_bytes(result.stdout)
        return data

    require(read("account", "sts", "get-caller-identity")["Account"] == account,
            "AWS account mismatch")
    has_condition = verify_execution(read, account, resources)
    print("Execution role permissions, attachment list and current ECS configuration: PASS", flush=True)
    print("Execution role trust condition present:", "yes" if has_condition else "no (hardening review)", flush=True)
    baseline = verify_normal()
    print("HTTPS baseline: PASS", flush=True)
    path = "/stage6-waf-" + uuid.uuid4().hex
    start = int(time.time() * 1000) - 60000
    status, _ = request(path + "?probe=" + "a" * 2100)
    require(status == 403, "Expected one WAF test request to return HTTP 403")
    print("Controlled WAF request: HTTP 403", flush=True)
    require(verify_normal() == baseline, "Unexpected normal HTTPS content")
    print("Normal website after test: PASS", flush=True)
    for i in range(12):
        events = read(f"waf-{i+1:02}", "logs", "filter-log-events",
                      "--log-group-name", LOG_GROUP, "--start-time", str(start),
                      "--filter-pattern", '{ $.httpRequest.uri = "' + path + '" }')
        if check_event(events["events"], path):
            print("Matching WAF BLOCK event, expected rule, redacted query: PASS")
            require(verify_normal() == baseline, "Final normal HTTPS content")
            print("STAGE 6.2 CHECKS PASSED. No AWS configuration changes.")
            return
        if i != 11:
            time.sleep(20)
    raise SystemExit("REVIEW: WAF blocked request, but exact log event not yet observed. Do not repeat the test yet.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB automation/verify/stage6-iam-waf.py PRIVATE_STAGE5_PLAN_JSON")
    try:
        main(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired,
            http.client.HTTPException) as exc:
        sys.exit("REVIEW: Audit failed (" + type(exc).__name__ + "). Keep raw evidence private.")
