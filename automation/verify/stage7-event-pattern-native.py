"""Consent-gated native EventBridge filter evaluation, no rule or event publishing."""
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("design", Path(__file__).with_name("stage7-alert-event-design.py"))
design = importlib.util.module_from_spec(spec)
spec.loader.exec_module(design)
require = design.require
REGION = design.REGION
MAX_CALLS = 9


def cases(pattern):
    account = pattern["account"][0]
    base = {
        "version": "0", "id": "00000000-0000-4000-8000-000000000001",
        "source": "aws.ecs", "detail-type": "ECS Deployment State Change",
        "account": account, "region": REGION,
        "time": "2026-12-28T00:00:00Z",
        "resources": list(pattern["resources"]),
        "detail": {"eventName": "SERVICE_DEPLOYMENT_FAILED", "eventType": "ERROR"},
    }
    variants = (
        ("wrong-source", "source", "aws.ec2"),
        ("wrong-detail-type", "detail-type", "ECS Task State Change"),
        ("wrong-account", "account", "111122223333" if account != "111122223333" else "222233334444"),
        ("wrong-region", "region", "ap-south-1"),
        ("wrong-service", "resources", [base["resources"][0] + "-other"]),
        ("deployment-completed", "detail", {"eventName": "SERVICE_DEPLOYMENT_COMPLETED", "eventType": "INFO"}),
        ("missing-event-name", "detail", {"eventType": "ERROR"}),
    )
    result = [("project-deployment-failed", base, True)]
    for label, key, value in variants:
        event = copy.deepcopy(base)
        event[key] = value
        result.append((label, event, False))
    return result


def commands(account, pattern):
    require(pattern.get("account") == [account] and pattern.get("region") == [REGION],
            "Native pattern account or region scope differs")
    return [("sts", "get-caller-identity", "--query", "Account")] + [
        ("events", "test-event-pattern", "--event-pattern", json.dumps(pattern, separators=(",", ":")),
         "--event", json.dumps(event, separators=(",", ":")), "--query", "Result")
        for _, event, _ in cases(pattern)]


class Reader:
    def __init__(self, account, pattern):
        self.allowed = commands(account, pattern)
        self.calls = 0
        require(len(self.allowed) == MAX_CALLS, "Unexpected native test call count")

    def __call__(self, command):
        require(self.calls < MAX_CALLS and command == self.allowed[self.calls], "Native test allowlist or call limit")
        self.calls += 1
        env = dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION, AWS_PAGER="",
                   AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="1",
                   AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
        argv = ["aws", *command, "--region", REGION, "--output", "json", "--no-paginate",
                "--no-cli-pager", "--cli-connect-timeout", "10", "--cli-read-timeout", "20"]
        result = subprocess.run(argv, env=env, capture_output=True, timeout=45)
        require(result.returncode == 0, "Native pattern evaluation failed; raw response kept private")
        return json.loads(result.stdout)


def review(read, account, pattern):
    allowed = commands(account, pattern)
    require(read(allowed[0]) == account, "AWS identity mismatch")
    records = []
    for (label, _, expected), command in zip(cases(pattern), allowed[1:]):
        actual = read(command)
        require(type(actual) is bool and actual is expected, "Native EventBridge mismatch: " + label)
        records.append({"case": label, "expected_match": expected, "actual_match": actual})
    return records


def main():
    require(len(sys.argv) == 2, "Usage: stage7-event-pattern-native.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, n = design.monitor.archive.read_archive(Path(sys.argv[1]), root)
    proposal = design.design(plan, result)
    account = plan["variables"]["expected_account_id"]["value"]
    pattern = proposal["event_pattern"]
    require(design.fixtures(pattern) == 7, "Offline fixture baseline differs")
    print(f"Archived checksums verified: {n}; exact project ECS event filter: PASS")
    print("Nine single-attempt AWS calls: identity and eight TestEventPattern evaluations.")
    print("AWS evaluates synthetic JSON only. No PutEvents, rule/target creation, log writing or notification.")
    print("API usage may be metered; no new AWS resources or changes.")
    require(input("Type TEST-STAGE7-EVENT-PATTERN to approve: ").strip() == "TEST-STAGE7-EVENT-PATTERN",
            "Owner did not approve native pattern tests")
    reader = Reader(account, pattern)
    records = review(reader, account, pattern)
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage7-event-pattern-native-", dir=root))
    report = {"checked_at_utc": datetime.now(timezone.utc).isoformat(), "api_calls": reader.calls,
              "native_pattern_cases": records, "aws_mutations": False, "event_published": False,
              "rule_created": False, "delivery_verified": False, "formal_acceptance": False}
    raw = (json.dumps(report, indent=2) + "\n").encode()
    (out / "results.json").write_bytes(raw)
    (out / "checksums.txt").write_text(hashlib.sha256(raw).hexdigest() + "  results.json\n")
    print("Private evidence directory:", out)
    for record in records:
        print(f"{record['case']}: {'MATCH' if record['actual_match'] else 'NO MATCH'} as expected")
    print("AWS calls:", reader.calls, "; AWS changes: none")
    print("STAGE 7.5b NATIVE EVENT PATTERN TEST PASS. No deployed rule or real target delivery.")
    print("Billing, policy, deployment and actual delivery verification remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private evidence or AWS response error.",
              file=sys.stderr)
        sys.exit(1)
