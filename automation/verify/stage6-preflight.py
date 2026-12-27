"""Stage 6.1. Read Project 1 WAF and release IAM settings, without deploying."""
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REGION = "us-east-1"
LB = "project1-container-web"
ROLE = "project1-github-release"
POLICY = "project1-release-minimal"
ISSUER = "token.actions.githubusercontent.com"
SUBJECT = "repo:srujana098@185207453/AWS-highly-available-web-infrastructure@1438212941:environment:project1-release"
GROUPS = ["AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet"]


def check(ok, message):
    if not ok:
        raise SystemExit("REVIEW: " + message)


def one(items, label):
    check(len(items) == 1, label + " count differs from baseline")
    return items[0]


def verify_waf(acl, logs, account):
    prefix = f"arn:aws:wafv2:{REGION}:{account}:regional/webacl/{LB}/"
    check(acl.get("Name") == LB and acl["ARN"].startswith(prefix),
          "Load balancer WAF association")
    check("Allow" in acl["DefaultAction"], "WAF default action")
    rules = sorted(acl["Rules"], key=lambda r: r["Priority"])
    check(len(rules) == 2, "WAF rule count changed")
    for i, name in enumerate(GROUPS, 1):
        r = rules[i-1]
        group = r["Statement"].get("ManagedRuleGroupStatement", {})
        check(r["Priority"] == i and r["Name"] == name and group.get("Name") == name
              and group.get("VendorName") == "AWS" and r.get("OverrideAction") == {"None": {}}
              and not any(group.get(k) for k in ("RuleActionOverrides", "ExcludedRules",
                                                  "ScopeDownStatement", "Version")), name)
    for item in [acl] + rules:
        visibility = item["VisibilityConfig"]
        check(visibility["CloudWatchMetricsEnabled"] is True
              and visibility["SampledRequestsEnabled"] is False, "WAF visibility settings")
    destination = f"arn:aws:logs:{REGION}:{account}:log-group:aws-waf-logs-project1"
    check(logs["ResourceArn"] == acl["ARN"] and
          one(logs["LogDestinationConfigs"], "WAF log destination").removesuffix(":*")
          == destination, "WAF log destination")
    config = logs["LoggingFilter"]
    rule = one(config["Filters"], "WAF logging filter")
    check(config["DefaultBehavior"] == "DROP" and rule["Behavior"] == "KEEP"
          and rule["Requirement"] == "MEETS_ANY"
          and rule["Conditions"] == [{"ActionCondition": {"Action": "BLOCK"}}],
          "WAF blocked request log configuration")
    fields = logs["RedactedFields"]
    headers = {x["SingleHeader"]["Name"].lower() for x in fields if "SingleHeader" in x}
    check({"authorization", "cookie"} <= headers and any("QueryString" in x for x in fields),
          "WAF log redaction")


def verify_iam(read, account, resources):
    provider = f"arn:aws:iam::{account}:oidc-provider/{ISSUER}"
    oidc = read("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", provider)
    check(oidc["Url"] in (ISSUER, "https://" + ISSUER)
          and oidc["ClientIDList"] == ["sts.amazonaws.com"], "GitHub provider or audience")
    role_args = ("--role-name", ROLE)
    role = read("iam", "get-role", *role_args)["Role"]
    trust = json.loads(resources["aws_iam_role.github_release"]["assume_role_policy"])
    check(role["Arn"] == f"arn:aws:iam::{account}:role/{ROLE}"
          and role["MaxSessionDuration"] == 3600 and role["AssumeRolePolicyDocument"] == trust
          and trust["Statement"] == [{
              "Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
              "Principal": {"Federated": provider},
              "Condition": {"StringEquals": {ISSUER + ":aud": "sts.amazonaws.com",
                                              ISSUER + ":sub": SUBJECT}}}],
          "Release role or GitHub trust changed")
    check(not read("iam", "list-attached-role-policies", *role_args)["AttachedPolicies"],
          "Managed policies attached to release role")
    check(read("iam", "list-role-policies", *role_args)["PolicyNames"] == [POLICY],
          "Release inline policy list changed")
    expected = json.loads(resources["aws_iam_role_policy.github_release"]["policy"])
    actual = read("iam", "get-role-policy", *role_args, "--policy-name", POLICY)
    check(actual["PolicyDocument"] == expected, "Release policy differs from approved plan")


def main(plan_file):
    os.umask(0o077)
    plan = json.loads(Path(plan_file).read_text())
    account = plan["variables"]["expected_account_id"]["value"]
    check(re.fullmatch(r"[0-9]{12}", account), "Invalid saved account input")
    resources = {r["address"]: r["values"]
                 for r in plan["planned_values"]["root_module"]["resources"]}
    base = Path.home() / ".local/share/project1-security"
    base.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="stage6-preflight-", dir=base))
    print("Private evidence directory:", out, flush=True)
    env = dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="2",
               AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")

    def read(service, operation, *args):
        label = service + "-" + operation
        p = subprocess.run(["aws", service, operation, *args, "--region", REGION,
                            "--output", "json"], env=env, capture_output=True, timeout=60)
        if p.returncode:
            (out / (label + ".err")).write_bytes(p.stderr)
            raise SystemExit("REVIEW: " + label + " failed. Keep error file private.")
        data = json.loads(p.stdout)
        if service != "sts":
            (out / (label + ".json")).write_bytes(p.stdout)
        return data

    check(read("sts", "get-caller-identity")["Account"] == account, "AWS account mismatch")
    lbs = read("elbv2", "describe-load-balancers", "--names", LB)["LoadBalancers"]
    lb = one(lbs, "Load balancer")
    arn = lb["LoadBalancerArn"]
    check(arn == resources["aws_lb.app"]["arn"] and lb["State"]["Code"] == "active",
          "Project load balancer identity or status")
    acl = read("wafv2", "get-web-acl-for-resource", "--resource-arn", arn).get("WebACL")
    check(acl and acl["ARN"] == resources["aws_wafv2_web_acl.app"]["arn"],
          "Expected project WAF association missing or changed")
    logs = read("wafv2", "get-logging-configuration", "--resource-arn", acl["ARN"])
    verify_waf(acl, logs["LoggingConfiguration"], account)
    print("WAF association, two rule groups, logging settings and redaction PASS")
    verify_iam(read, account, resources)
    print("GitHub trust, release policy and extra policy checks PASS")
    summary = "STAGE 6.1 CONFIGURATION CHECKS PASSED. No AWS changes."
    (out / "result.txt").write_text(datetime.datetime.now(datetime.timezone.utc).isoformat()
                                   + "\n" + summary + "\n")
    print(summary)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 -IB automation/verify/stage6-preflight.py PRIVATE_STAGE5_PLAN_JSON")
    try:
        main(sys.argv[1])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired) as exc:
        sys.exit("REVIEW: Check private plan, AWS CLI and response fields (" + type(exc).__name__ + ")")
