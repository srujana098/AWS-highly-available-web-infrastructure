"""Stage 6.4c: temporary restricted ECR session and discovery isolation test."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

spec = importlib.util.spec_from_file_location("scope", Path(__file__).with_name("stage6-prowler-scope.py"))
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)
REGION = scope.REGION
REPO = scope.REPOSITORY
DURATION = 900
REPO_ACTIONS = [
    "ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:DescribeImageScanFindings",
    "ecr:GetRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:ListTagsForResource",
]
METADATA_ACTIONS = ["ec2:DescribeRegions", "ecr:GetRegistryScanningConfiguration"]
ALL_ACTIONS = REPO_ACTIONS + METADATA_ACTIONS + ["sts:GetCallerIdentity"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def make_policy(arn):
    require(re.fullmatch(r"arn:aws:ecr:us-east-1:[0-9]{12}:repository/project1-secure-apache", arn),
            "Unexpected repository ARN")
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "NotAction": ALL_ACTIONS, "Resource": "*"},
        {"Effect": "Deny", "Action": REPO_ACTIONS, "NotResource": arn},
        {"Effect": "Deny", "Action": REPO_ACTIONS + METADATA_ACTIONS, "Resource": "*",
         "Condition": {"StringNotEquals": {"aws:RequestedRegion": REGION}}},
        {"Effect": "Allow", "Action": REPO_ACTIONS, "Resource": arn},
        {"Effect": "Allow", "Action": METADATA_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
    ]}


def compact_policy(arn):
    policy = json.dumps(make_policy(arn), separators=(",", ":"))
    require(len(policy) <= 2048, "Session policy exceeds STS limit")
    return policy


def base_env():
    env = os.environ.copy()
    env.update(AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               AWS_MAX_ATTEMPTS="2", AWS_EC2_METADATA_DISABLED="true")
    return env


def session_env(credentials):
    # Start without any host AWS profile, credential or endpoint settings.
    env = {k: v for k, v in base_env().items() if not k.upper().startswith("AWS_")}
    env.update(AWS_ACCESS_KEY_ID=credentials["AccessKeyId"],
               AWS_SECRET_ACCESS_KEY=credentials["SecretAccessKey"],
               AWS_SESSION_TOKEN=credentials["SessionToken"],
               AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
               AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="",
               AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               AWS_MAX_ATTEMPTS="2", AWS_EC2_METADATA_DISABLED="true")
    return env


def aws(args, env, region=REGION):
    return subprocess.run(["aws", *args, "--region", region, "--output", "json",
                           "--no-cli-pager"], env=env, capture_output=True, timeout=50, check=False)


def error_code(result):
    # Only an AWS error code, never raw stderr or response credentials.
    m = re.search(rb"An error occurred \(([A-Za-z0-9_.-]{1,80})\)", result.stderr)
    return m.group(1).decode() if m else "CLI_ERROR"


def result_json(result, label):
    require(result.returncode == 0, f"{label}: {error_code(result)}")
    return json.loads(result.stdout)


def denied(result, label):
    require(result.returncode != 0 and error_code(result) in {
        "AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
    }, label + ": expected an explicit access-denied response")


def validate_token(response, account, name, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    expected = f"arn:aws:sts::{account}:federated-user/{name}"
    require(response.get("FederatedUser", {}).get("Arn") == expected, "Wrong issued session identity")
    creds = response["Credentials"]
    require(isinstance(creds.get("AccessKeyId"), str) and creds["AccessKeyId"].startswith("ASIA")
            and isinstance(creds.get("SecretAccessKey"), str) and bool(creds["SecretAccessKey"])
            and isinstance(creds.get("SessionToken"), str) and bool(creds["SessionToken"]),
            "Incomplete temporary credentials")
    end = dt.datetime.fromisoformat(creds["Expiration"].replace("Z", "+00:00"))
    remaining = (end - now).total_seconds()
    require(300 < remaining <= DURATION + 30, "Unexpected session expiration")
    return creds, expected


def verify_discovery(response, account):
    require(not response.get("NextToken") and not response.get("nextToken"),
            "Discovery was truncated; exact isolation not proven")
    # Never write raw unfiltered discovery data. Reject even one extra repository.
    scope.verify_repository(response, account)


def main(plan_arg, preflight_arg, scope_arg):
    os.umask(0o077)
    root = Path.home() / ".local/share/project1-security"
    preflight = scope.safe_input(preflight_arg, root, "stage6-prowler-preflight-", directory=True)
    plan_path = scope.safe_input(plan_arg, root, "stage5-iam-plan-")
    scope_dir = scope.safe_input(scope_arg, root, "stage6-prowler-scope-", directory=True)
    scope.verify_preflight(preflight)
    require(plan_path.name == "plan.json", "Expected reviewed Stage 5 plan JSON")
    account = json.loads(plan_path.read_text())["variables"]["expected_account_id"]["value"]
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account), "Invalid account")
    arn = f"arn:aws:ecr:{REGION}:{account}:repository/{REPO}"
    saved = json.loads(scope.read_file(scope_dir, "scope.json"))
    require(saved == {"version": scope.VERSION, "pin": scope.PIN, "region": REGION,
                     "repository_arn": arn, "principal_type": "IAM user",
                     "checks": list(scope.CHECKS), "live_prowler_scan": False},
            "Scope evidence not exact or not an IAM user")
    ver = subprocess.run(["aws", "--version"], capture_output=True, timeout=15, check=False)
    require(ver.returncode == 0 and b"linux" in (ver.stdout + ver.stderr).lower(),
            "Native Linux AWS CLI required for isolated environment")
    owner_env = base_env()
    identity = result_json(aws(["sts", "get-caller-identity"], owner_env), "Owner identity")
    require(scope.identity_kind(identity, account) == "IAM user", "Expected IAM user")
    policy = compact_policy(arn)
    out = Path(tempfile.mkdtemp(prefix="stage6-prowler-session-", dir=root))
    (out / "session-policy.json").write_text(policy + "\n")
    results = {"duration_requested_seconds": DURATION, "pin": scope.PIN, "checks": list(scope.CHECKS),
               "policy_saved": True, "session_issued": False, "live_prowler_scan": False}
    def save():
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    save()
    print("Private evidence directory:", out, flush=True)
    print("Account, exact scope, pinned version and 2048-character policy limit: PASS")
    print("One 15-minute AWS STS session; no persistent IAM or workload changes.")
    print("It permits six read actions only on the named repository, regional registry scan settings,"
          " enabled region names and session identity. Other actions, resources and regions explicitly denied.")
    print("Test includes one bounded repository-discovery request with the restricted session."
          " If other repository metadata is unexpectedly returned, stop without saving it.")
    print("No Docker connection, image pull, scan trigger or remediation.")
    require(input("Type TEST-PROWLER-SESSION to approve: ").strip() == "TEST-PROWLER-SESSION",
            "Owner did not approve temporary session")
    name = "project1-prowler-" + uuid.uuid4().hex[:12]
    creds = None
    scoped_env = None
    response = None
    try:
        response = result_json(aws(["sts", "get-federation-token", "--name", name,
                              "--duration-seconds", str(DURATION), "--policy", policy],
                             owner_env), "Scoped STS session")
        creds, expected = validate_token(response, account, name)
        scoped_env = session_env(creds)
        results["session_issued"] = True
        results["expiration"] = creds["Expiration"]
        save()
        current = result_json(aws(["sts", "get-caller-identity"], scoped_env), "Scoped identity")
        require(current.get("Account") == account and current.get("Arn") == expected,
                "AWS CLI did not use the new scoped session")
        results["federated_identity"] = True
        print("15-minute federated session identity: PASS")
        target = ["ecr", "describe-repositories", "--registry-id", account, "--repository-names", REPO]
        scope.verify_repository(result_json(aws(target, scoped_env), "Named repository read"), account)
        results["named_read"] = True
        print("Exact Project 1 repository read: PASS")
        probe = "project1-denied-probe-" + uuid.uuid4().hex[:12]
        denied(aws(["ecr", "describe-repositories", "--registry-id", account,
                    "--repository-names", probe], scoped_env), "Out-of-scope repository probe")
        denied(aws(["ec2", "describe-regions"], scoped_env, region="us-west-2"), "Wrong region probe")
        results["recipient_boundary_probes"] = True
        print("Out-of-scope repository and wrong-region denial: PASS")
        region_names = result_json(aws(["ec2", "describe-regions"], scoped_env), "Region metadata")
        require(any(r.get("RegionName") == REGION for r in region_names.get("Regions", [])),
                "Expected region not returned")
        registry = result_json(aws(["ecr", "get-registry-scanning-configuration"], scoped_env),
                               "Registry scanning metadata")
        require(registry.get("registryId") == account and isinstance(registry.get("scanningConfiguration"), dict),
                "Registry scanning metadata mismatch")
        results["metadata_reads"] = True
        print("Required region/registry read-only metadata: PASS")
        discovery = result_json(aws(["ecr", "describe-repositories", "--max-items", "2",
                                    "--page-size", "2"], scoped_env), "Bounded filtered-permission discovery")
        verify_discovery(discovery, account)
        results["exact_discovery"] = True
        print("Unfiltered request returned only the exact allowed repository: PASS")
        print("STAGE 6.4c RESTRICTED SESSION TEST VERIFIED. No Prowler AWS scan.")
    finally:
        save()
        # Credentials never written or printed; the issued STS token cannot be individually
        # revoked here. The test process drops references and the token expires naturally.
        if scoped_env:
            for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
                scoped_env.pop(key, None)
        if creds:
            creds.clear()
        if response:
            response.clear()
        print("Temporary session material not saved; if issued, expires within 15 minutes.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 4, "Usage: stage6-prowler-session.py STAGE5_PLAN PREFLIGHT_DIR SCOPE_DIR")
        main(*sys.argv[1:])
    except (ValueError, OSError, KeyError, TypeError, EOFError, subprocess.TimeoutExpired) as error:
        if type(error) is ValueError:
            print("BLOCKED:", error, file=sys.stderr)
        else:
            print("BLOCKED: Invalid evidence, cancellation or AWS CLI failure.", file=sys.stderr)
        sys.exit(1)
