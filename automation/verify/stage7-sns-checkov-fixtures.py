"""Synthetic offline CKV_AWS_385 diagnostics; never an acceptance or IAM test."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

spec = importlib.util.spec_from_file_location("review", Path(__file__).with_name("stage7-checkov-review.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
scan = review.scan
require = scan.require
CHECK = "CKV_AWS_385"
ACCOUNT = "123456789012"  # illustrative fixture only; never an authenticated identity
OTHER = "210987654321"
NAMES = ("scoped_reference", "scoped_literal", "owner_only", "unscoped_service",
         "other_account", "wildcard_principal")
# Scanner expectations from upstream 3.4.16, not expected IAM authorization.
CONDITION_EXPECTED = {
    "original_owner_only": "FAIL",
    "revised_scoped_reference": "PASS",
    "revised_scoped_literal": "PASS",
    "isolated_other_account": "FAIL",
    "isolated_conditioned_other_account": "PASS",
    "isolated_wildcard": "PASS",
    "isolated_unscoped_service": "PASS",
}


def build_fixtures(condition_review=False):
    topic = f"arn:aws:sns:{scan.combined.REGION}:{ACCOUNT}:project1-monitoring-alerts"
    owner = {"Sid": "OwnerManagement", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
             "Action": ["sns:GetTopicAttributes", "sns:SetTopicAttributes", "sns:Subscribe",
                        "sns:ListSubscriptionsByTopic", "sns:DeleteTopic", "sns:TagResource",
                        "sns:UntagResource", "sns:ListTagsForResource"],
             "Resource": topic}
    scoped = {"Sid": "Project1AlarmPublish", "Effect": "Allow",
              "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish",
              "Resource": topic, "Condition": {"ArnEquals": {"aws:SourceArn": [
                  f"arn:aws:cloudwatch:{scan.combined.REGION}:{ACCOUNT}:alarm:{n}"
                  for n in scan.combined.m.alerts.ALARM_NAMES]},
                  "StringEquals": {"aws:SourceAccount": ACCOUNT}}}
    def doc(*rows):
        return json.dumps({"Version": "2012-10-17", "Statement": rows}, separators=(",", ":"))
    # Reuse the established exact literal-policy check on the synthetic original.
    baseline = doc(owner, scoped)
    review.sns_scope_review({"provider": {"aws": {"allowed_account_ids": [ACCOUNT]}},
        "resource": {"aws_sns_topic_policy": {"stage7_alerts": {"policy": baseline}}}})
    unscoped = copy.deepcopy(scoped)
    del unscoped["Condition"]
    other = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"},
             "Action": "sns:Publish", "Resource": topic}
    wildcard = {**other, "Principal": "*"}
    variants = {
        "scoped_reference": ("aws_sns_topic.fixture.arn", baseline),
        "scoped_literal": (json.dumps(topic), baseline),
        "owner_only": (json.dumps(topic), doc(owner)),
        "unscoped_service": (json.dumps(topic), doc(owner, unscoped)),
        "other_account": (json.dumps(topic), doc(owner, other)),
        "wildcard_principal": (json.dumps(topic), doc(owner, wildcard)),
    }
    if condition_review:
        # An explicit same-account constraint is a candidate for later owner review.
        # Keep the original CloudWatch statement, actions, principal and resource unchanged.
        owner_checked = copy.deepcopy(owner)
        owner_checked["Condition"] = {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}
        conditioned_other = copy.deepcopy(other)
        conditioned_other["Condition"] = {"StringEquals": {"aws:PrincipalAccount": OTHER}}
        variants = {
            "original_owner_only": (json.dumps(topic), doc(owner)),
            "revised_scoped_reference": ("aws_sns_topic.fixture.arn", doc(owner_checked, scoped)),
            "revised_scoped_literal": (json.dumps(topic), doc(owner_checked, scoped)),
            # Isolate each intentionally unacceptable fixture. The original owner
            # statement must not mask the scanner's actual handling of these cases.
            "isolated_other_account": (json.dumps(topic), doc(other)),
            "isolated_conditioned_other_account": (json.dumps(topic), doc(conditioned_other)),
            "isolated_wildcard": (json.dumps(topic), doc(wildcard)),
            "isolated_unscoped_service": (json.dumps(topic), doc(unscoped)),
        }
        require(set(variants) == set(CONDITION_EXPECTED), "Unexpected condition fixture names")
    # Separate hypothetical policy examples. Never plan/apply this fixture file.
    source = ['resource "aws_sns_topic" "fixture" {', '  name = "project1-monitoring-alerts"', '}']
    for name, (arn, policy) in variants.items():
        source.extend([f'resource "aws_sns_topic_policy" "{name}" {{',
                       f'  arn = {arn}', f'  policy = {json.dumps(policy)}', '}'])
    return ("\n".join(source) + "\n").encode()


def parse(report, rc, names=NAMES):
    if isinstance(report, list):
        require(len(report) == 1, "Expected one report")
        report = report[0]
    require(report["check_type"] == "terraform", "Unexpected framework")
    s, r = report["summary"], report["results"]
    passed, failed = r["passed_checks"], r["failed_checks"]
    require(s["checkov_version"] == scan.VERSION and rc in (0, 1)
            and rc == int(bool(failed)) and s["passed"] == len(passed)
            and s["failed"] == len(failed) and s["skipped"] == s["parsing_errors"] == 0
            and not r.get("skipped_checks") and not r.get("parsing_errors"),
            "Unexpected scanner report counts/version")
    mapping = {}
    for rows, status in ((passed, "PASS"), (failed, "FAIL")):
        for row in rows:
            address = row.get("resource")
            require(row.get("check_id") == CHECK and address in
                    {"aws_sns_topic_policy." + n for n in names}, "Unexpected fixture/check")
            name = address.split(".", 1)[1]
            require(name not in mapping, "Duplicate fixture")
            mapping[name] = status
    require(set(mapping) == set(names), "Missing fixture coverage")
    return mapping


def main():
    require(sys.argv[1:] in ([], ["--account-condition-review"]),
            "Usage: stage7-sns-checkov-fixtures.py [--account-condition-review]")
    condition_review = bool(sys.argv[1:])
    names = tuple(CONDITION_EXPECTED) if condition_review else NAMES
    docker = shutil.which("docker")
    require(docker is not None, "Docker unavailable")
    source = build_fixtures(condition_review)
    image = scan.IMAGE
    inspect = subprocess.run([docker, "image", "inspect", image, "--format", "{{json .RepoDigests}}"],
                             capture_output=True, timeout=30)
    require(inspect.returncode == 0 and any(r in (image, "docker.io/" + image)
            for r in json.loads(inspect.stdout)), "Pinned local image unavailable")
    root = Path.home() / ".local/share/project1-security"
    os.umask(0o077)
    prefix = "stage7-sns-account-condition-" if condition_review else "stage7-sns-checkov-fixtures-"
    folder = Path(tempfile.mkdtemp(prefix=prefix, dir=root))
    name = "project1-stage7-sns-fixtures-" + uuid.uuid4().hex[:12]
    print("Private synthetic evidence directory:", folder, flush=True)
    print(f"{len(names)} dummy SNS policies, one pinned Checkov rule, no AWS or Docker network.", flush=True)
    try:
        command = [docker, "run", "--rm", "--pull=never", "--network", "none", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--name", name, "-i", "--entrypoint", "/bin/sh", image,
                   "-c", "set -eu; umask 077; mkdir -p /tmp/sns-fixtures; cat > /tmp/sns-fixtures/fixture.tf; "
                   "exec checkov --skip-download --download-external-modules false --framework terraform "
                   "--directory /tmp/sns-fixtures --check CKV_AWS_385 --output json"]
        p = subprocess.run(command, input=source, capture_output=True, timeout=180)
        (folder / "fixture.tf").write_bytes(source)
        (folder / "checkov.json").write_bytes(p.stdout)
        (folder / "checkov-stderr.txt").write_bytes(p.stderr)
        (folder / "metadata.json").write_text(json.dumps({"image": image, "exit_code": p.returncode,
            "input_sha256": hashlib.sha256(source).hexdigest(), "synthetic_only": True,
            "aws_calls": 0, "condition_review": condition_review, "security_gate_pass": False}, indent=2) + "\n")
        result = parse(json.loads(p.stdout), p.returncode, names)
        controls = (result == CONDITION_EXPECTED if condition_review else
                    result["owner_only"] == "PASS" and result["other_account"] == result["wildcard_principal"] == "FAIL")
        (folder / "results.json").write_text(json.dumps({"fixture_results": result,
            "control_expectations_met": controls, "actual_finding_closed": False,
            "effective_policy_verified": False}, indent=2) + "\n")
        for key in names:
            print(key + ":", result[key])
        if condition_review:
            print("Upstream rule behavior reproduced:", "YES" if controls else "NO; further review required")
            print("Unsafe isolated examples may PASS this rule; no security or IAM claim.")
        else:
            print("Control expectations:", "MET" if controls else "NOT MET; scanner behavior needs review")
        print("SYNTHETIC CHECKOV DIAGNOSTIC COLLECTED. Actual CKV_AWS_385 remains open.")
        print("No actual policy, credential, key, notification, Terraform or AWS change.")
    finally:
        try:
            (folder / "checksums.txt").write_text("".join(
                hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
                for p in sorted(folder.iterdir()) if p.is_file() and p.name != "checksums.txt"))
        finally:
            subprocess.run([docker, "rm", "-f", name], capture_output=True, timeout=30)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("BLOCKED: local image, scanner or exact fixture report. Keep raw evidence private.", file=sys.stderr)
        sys.exit(1)
