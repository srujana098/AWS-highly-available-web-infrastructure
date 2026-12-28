"""Stage 6.4e: bounded live adapted Prowler ECR assessment, no normal keys in Docker."""
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("session", HERE / "stage6-prowler-session.py")
session = importlib.util.module_from_spec(spec)
spec.loader.exec_module(session)
scope = session.scope
ADAPTER_SHA = "8c78d92c8440d8248abbf885b0da81f56cb04227385b5f01a5730293dc256b13"
TIMEOUT = 360
MARKER = "PROJECT1_RESULT_JSON:"
EXPECTED_OPERATIONS = {"ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:DescribeImageScanFindings",
    "ecr:GetRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:ListTagsForResource",
    "ecr:GetRegistryScanningConfiguration", "ec2:DescribeRegions", "sts:GetCallerIdentity"}
REQUIRED_OPERATIONS = EXPECTED_OPERATIONS - {"ecr:DescribeImageScanFindings", "ecr:DescribeImages"}
KNOWN_ERRORS = {
    ("ecr:GetRepositoryPolicy", "RepositoryPolicyNotFoundException"),
    ("ecr:GetLifecyclePolicy", "LifecyclePolicyNotFoundException"),
    ("ecr:DescribeImageScanFindings", "ImageNotFoundException"),
    ("ecr:DescribeImageScanFindings", "ScanNotFoundException"),
}
KNOWN_WARNINGS = ("Project 1 scope excludes optional Organizations metadata",
                  "RepositoryPolicyNotFoundException", "LifecyclePolicyNotFoundException",
                  "ImageNotFoundException", "ScanNotFoundException")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def prior_evidence(root, plan_arg, preflight_arg, scope_arg, session_arg, adapter_arg):
    folder = scope.safe_input(preflight_arg, root, "stage6-prowler-preflight-", directory=True)
    scope.verify_preflight(folder)
    plan = scope.safe_input(plan_arg, root, "stage5-iam-plan-")
    require(plan.name == "plan.json", "Expected reviewed Stage 5 plan JSON")
    account = json.loads(plan.read_text())["variables"]["expected_account_id"]["value"]
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account), "Invalid account")
    arn = f"arn:aws:ecr:{scope.REGION}:{account}:repository/{scope.REPOSITORY}"
    target = scope.safe_input(scope_arg, root, "stage6-prowler-scope-", directory=True)
    require(json.loads(scope.read_file(target, "scope.json")) == {
        "version": scope.VERSION, "pin": scope.PIN, "region": scope.REGION, "repository_arn": arn,
        "principal_type": "IAM user", "checks": list(scope.CHECKS), "live_prowler_scan": False},
        "Scope evidence mismatch")
    prior = scope.safe_input(session_arg, root, "stage6-prowler-session-", directory=True)
    policy = session.compact_policy(arn)
    require(scope.read_file(prior, "session-policy.json").decode().strip() == policy, "Session policy changed")
    results = json.loads(scope.read_file(prior, "results.json"))
    require(all(results.get(k) is True for k in ("policy_saved", "session_issued", "federated_identity",
                 "named_read", "recipient_boundary_probes", "metadata_reads"))
            and results.get("duration_requested_seconds") == 900
            and results.get("pin") == scope.PIN and results.get("checks") == list(scope.CHECKS)
            and results.get("live_prowler_scan") is False, "Session boundary not proven")
    af = scope.safe_input(adapter_arg, root, "stage6-prowler-adapter-", directory=True)
    data = scope.read_file(af, "test.log")
    manifest = scope.read_file(af, "checksums.txt").decode().strip()
    require(manifest == hashlib.sha256(data).hexdigest() + "  test.log"
            and b"STAGE 6.4d OFFLINE ADAPTER PREFLIGHT: PASS. No AWS connection or live scan." in data,
            "Adapter preflight evidence mismatch")
    adapter = (HERE / "stage6-prowler-adapter.py").read_bytes()
    require(hashlib.sha256(adapter).hexdigest() == ADAPTER_SHA, "Offline-tested adapter changed")
    return account, arn, policy, adapter.decode()


def verify_report(envelope, account, arn):
    require(envelope.get("exception") is None and envelope.get("exit_code") in (0, 3),
            "Prowler CLI failed; inspect private result")
    adapt = envelope.get("adapter", {})
    require(adapt == {"exact_discovery_responses": 1, "discovery_violations": 0}, "Discovery coverage mismatch")
    api = envelope.get("api", {})
    require(api.get("violations") == 0 and api.get("verified_identity_calls", 0) >= 1
            and api.get("optional_org_denial") in (0, 1), "Live API boundary failed")
    calls = api.get("calls", {})
    require(isinstance(calls, dict) and REQUIRED_OPERATIONS <= set(calls) <= EXPECTED_OPERATIONS
            and all(type(n) is int and n > 0 for n in calls.values())
            and calls.get("ecr:DescribeRepositories") == 1, "Expected API coverage missing or extra calls")
    errors = api.get("errors", [])
    require(isinstance(errors, list) and all(tuple(x) in KNOWN_ERRORS for x in errors),
            "Unexpected AWS API errors")
    for line in envelope.get("log", "").splitlines():
        if '"level": "ERROR"' in line or '"level": "CRITICAL"' in line:
            raise ValueError("Unexpected Prowler error log")
        if '"level": "WARNING"' in line:
            require(any(w in line for w in KNOWN_WARNINGS), "Unexpected Prowler warning")
    rows = list(csv.DictReader(io.StringIO(envelope.get("csv", "")), delimiter=";"))
    require(len(rows) == len(scope.CHECKS), "Missing or extra Prowler findings")
    observed = {}
    for row in rows:
        check = row.get("CHECK_ID")
        status = row.get("STATUS")
        require(check in scope.CHECKS and check not in observed and status in ("PASS", "FAIL")
                and row.get("MUTED", "").lower() == "false" and row.get("PROVIDER") == "aws"
                and row.get("ACCOUNT_UID") == account and row.get("REGION") == scope.REGION
                and row.get("RESOURCE_UID") == arn and row.get("RESOURCE_NAME") == scope.REPOSITORY
                and row.get("SERVICE_NAME") == "ecr" and row.get("PROWLER_VERSION") == "5.55.0",
                "Unexpected check, resource, muted status or version")
        observed[check] = status
    require(set(observed) == set(scope.CHECKS), "Exact check set missing")
    require((envelope["exit_code"] == 3) == ("FAIL" in observed.values()), "Exit code/finding mismatch")
    if observed["ecr_repositories_scan_images_on_push_enabled"] == "PASS":
        require("ecr:DescribeImages" in calls, "Expected repository image metadata missing")
    return observed, errors


def clean_container(name, token):
    try:
        result = subprocess.run(["docker", "inspect", "--type", "container", "--format",
                                 '{{ index .Config.Labels "project1.prowler.session" }}', name],
                                capture_output=True, timeout=20, check=False)
        if result.returncode != 0:
            return b"no such" in result.stderr.lower()
        if result.stdout.decode().strip() != token:
            return False
        removed = subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30, check=False)
        if removed.returncode != 0:
            return False
        confirm = subprocess.run(["docker", "inspect", "--type", "container", name],
                                 capture_output=True, timeout=20, check=False)
        return confirm.returncode != 0 and b"no such" in confirm.stderr.lower()
    except (OSError, subprocess.TimeoutExpired):
        return False


def redact(text, creds):
    for k in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        if creds.get(k):
            text = text.replace(creds[k], "[REDACTED]")
    return text


def main(plan_arg, preflight_arg, scope_arg, session_arg, adapter_arg):
    os.umask(0o077)
    root = Path.home() / ".local/share/project1-security"
    account, arn, policy, adapter = prior_evidence(root, plan_arg, preflight_arg, scope_arg, session_arg, adapter_arg)
    owner = session.base_env()
    who = session.result_json(session.aws(["sts", "get-caller-identity"], owner), "Owner identity")
    require(scope.identity_kind(who, account) == "IAM user", "Expected IAM user")
    v = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", scope.PIN],
                       capture_output=True, timeout=30, check=False)
    require(v.returncode == 0 and v.stdout.strip().startswith(b"sha256:"), "Pinned Docker image unavailable")
    out = Path(tempfile.mkdtemp(prefix="stage6-prowler-live-", dir=root))
    print("Private evidence directory:", out, flush=True)
    (out / "session-policy.json").write_text(policy + "\n")
    print("Exact evidence, adapter hash, AWS identity and pinned Docker image: PASS")
    print("Four ECR checks, one named repository, us-east-1; 15-minute restricted session.")
    print("Only read-only AWS API calls; existing registry/region metadata and selected repository image scan metadata.")
    print("No image-layer downloads, AWS resource changes, automatic remediation or credentials in Docker metadata.")
    print("Native CLI uses explicit check IDs and the tested request adapter; no broad discovery."
          " Temporary credentials delivered to its process via stdin; no host mounts.")
    require(input("Type RUN-PROWLER-PROJECT1 to approve: ").strip() == "RUN-PROWLER-PROJECT1",
            "Owner did not approve scan")
    name = "project1-prowler-" + uuid.uuid4().hex[:12]
    token = uuid.uuid4().hex
    container = "project1-prowler-live-" + token[:12]
    creds = None
    temp_env = None
    response = None
    launched = False
    cleanup_ok = True
    result = None
    try:
        response = session.result_json(session.aws(["sts", "get-federation-token", "--name", name,
           "--duration-seconds", str(session.DURATION), "--policy", policy], owner), "Scoped STS session")
        creds, expected = session.validate_token(response, account, name)
        temp_env = session.session_env(creds)
        identity = session.result_json(session.aws(["sts", "get-caller-identity"], temp_env), "Scoped identity")
        require(identity.get("Account") == account and identity.get("Arn") == expected, "Wrong scoped identity")
        named = ["ecr", "describe-repositories", "--registry-id", account, "--repository-names", scope.REPOSITORY]
        scope.verify_repository(session.result_json(session.aws(named, temp_env), "Named read"), account)
        session.denied(session.aws(["ecr", "describe-repositories", "--registry-id", account,
                    "--repository-names", "project1-denied-" + token[:12]], temp_env), "Other repository denial")
        session.denied(session.aws(["ec2", "describe-regions"], temp_env, region="us-west-2"), "Wrong region denial")
        print("Fresh restricted session, target read and denial probes: PASS", flush=True)
        runner = (HERE / "stage6-prowler-container.py").read_text()
        bootstrap = ("import json,sys; p=json.load(sys.stdin); code=p.pop('code'); "
                     "ns={'__name__':'project1_runtime'}; exec(compile(code,'<project1-runtime>','exec'),ns); ns['live_scan'](p)")
        payload = json.dumps({"code": adapter + "\n" + runner, "account": account, "identity": expected,
                              "credentials": {k: creds[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")}})
        args = ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "bridge", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--name", container, "--label",
                "project1.prowler.session=" + token, "--entrypoint", "/home/prowler/.venv/bin/python",
                scope.PIN, "-c", bootstrap]
        launched = True
        proc = subprocess.run(args, input=payload, text=True, capture_output=True, timeout=TIMEOUT, check=False)
        stdout = redact(proc.stdout, creds)
        stderr = redact(proc.stderr, creds)
        (out / "container.stderr.txt").write_text(stderr)
        lines = [l[len(MARKER):] for l in stdout.splitlines() if l.startswith(MARKER)]
        (out / "container.stdout.txt").write_text("\n".join(l for l in stdout.splitlines() if not l.startswith(MARKER)))
        require(proc.returncode == 0 and len(lines) == 1, "Container execution or result envelope failed")
        envelope = json.loads(lines[0])
        for k, filename in (("csv", "prowler.csv"), ("log", "scan.log"), ("console", "scan-console.txt")):
            (out / filename).write_text(envelope.get(k, ""))
        (out / "api-summary.json").write_text(json.dumps({k: envelope.get(k) for k in
             ("exit_code", "exception", "adapter", "api")}, indent=2) + "\n")
        result = verify_report(envelope, account, arn)
    finally:
        if launched:
            cleanup_ok = clean_container(container, token)
        if temp_env:
            for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
                temp_env.pop(k, None)
        if creds:
            creds.clear()
        if response:
            response.clear()
        print("Temporary container cleanup:", "PASS" if cleanup_ok else "REVIEW REQUIRED")
        print("Temporary credentials not saved; session expires naturally.")
    require(cleanup_ok and result is not None, "Cleanup or live report not verified")
    findings, errors = result
    for k in scope.CHECKS:
        print(k + ": " + findings[k])
    summary = {"version": "5.55.0", "pin": scope.PIN, "checks": findings,
               "known_optional_errors": errors, "container_cleanup": True,
               "adapted_native_scan": True, "aws_mutation": False}
    (out / "results.json").write_text(json.dumps(summary, indent=2) + "\n")
    files = sorted(p for p in out.iterdir() if p.is_file())
    (out / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n" for p in files))
    if "FAIL" in findings.values():
        print("STAGE 6.4e LIVE ASSESSMENT VERIFIED; FINDINGS REQUIRE REVIEW. Stage 6 acceptance pending.")
    else:
        print("STAGE 6.4e FOUR EXACT ECR CHECKS PASS. Stage 6 acceptance pending.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 6, "Usage: STAGE5_PLAN PREFLIGHT_DIR SCOPE_DIR SESSION_DIR ADAPTER_DIR")
        main(*sys.argv[1:])
    except (ValueError, OSError, KeyError, TypeError, EOFError, subprocess.TimeoutExpired) as error:
        if type(error) is ValueError:
            print("BLOCKED:", error, file=sys.stderr)
        else:
            print("BLOCKED: invalid evidence, interrupted execution or runtime failure; keep evidence private.",
                  file=sys.stderr)
        sys.exit(1)
