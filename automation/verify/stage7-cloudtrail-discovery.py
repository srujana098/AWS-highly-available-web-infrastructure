"""Stage 7.6: exact archive, offline candidate, two consented metadata reads."""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

spec = importlib.util.spec_from_file_location("archive", Path(__file__).with_name("stage7-archive-preflight.py"))
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)
require = archive.require
REGION = "us-east-1"
TRAIL_FIELDS = ("HomeRegion", "IsMultiRegionTrail", "IsOrganizationTrail", "LogFileValidationEnabled")
QUERY = "trailList[].{HomeRegion:HomeRegion,IsMultiRegionTrail:IsMultiRegionTrail,IsOrganizationTrail:IsOrganizationTrail,LogFileValidationEnabled:LogFileValidationEnabled}"
COMMANDS = (
    ("sts", "get-caller-identity", "--query", "Account"),
    ("cloudtrail", "describe-trails", "--include-shadow-trails", "--query", QUERY),
)


def candidate(plan, result):
    archive.inspect(plan, result)
    account = plan["variables"]["expected_account_id"]["value"]
    buckets = [r["change"]["after"] for r in plan["resource_changes"]
               if r["mode"] == "managed" and r["address"] == "aws_s3_bucket.access_logs"]
    require(len(buckets) == 1, "Expected one exact archived workload log bucket")
    bucket = buckets[0]
    name = bucket.get("bucket")
    require(isinstance(name, str) and re.fullmatch(r"project1-web-logs-[a-z0-9-]+", name)
            and bucket.get("arn") == "arn:aws:s3:::" + name and bucket.get("force_destroy") is False,
            "Archived log bucket scope differs")
    prefix = bucket["arn"] + "/"
    selector = {
        "Name": "Project1AccessLogObjects",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": [prefix]},
        ],
    }
    return account, selector


class Reader:
    def __init__(self):
        self.calls = 0

    def __call__(self, command):
        require(self.calls < len(COMMANDS) and command == COMMANDS[self.calls],
                "CloudTrail read allowlist or call limit")
        self.calls += 1
        env = dict(os.environ, AWS_REGION=REGION, AWS_DEFAULT_REGION=REGION,
                   AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_MAX_ATTEMPTS="1",
                   AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")
        args = ["aws", *command, "--region", REGION, "--output", "json",
                "--no-cli-pager", "--no-paginate", "--cli-connect-timeout", "10",
                "--cli-read-timeout", "20"]
        p = subprocess.run(args, env=env, capture_output=True, timeout=45)
        require(p.returncode == 0, "Bounded AWS read failed; details remain private")
        return json.loads(p.stdout)


def review(read, account):
    require(read(COMMANDS[0]) == account, "AWS identity mismatch")
    rows = read(COMMANDS[1])
    require(isinstance(rows, list), "Unexpected trail metadata response")
    for row in rows:
        require(isinstance(row, dict) and set(row) == set(TRAIL_FIELDS)
                and isinstance(row["HomeRegion"], str)
                and re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[0-9]+", row["HomeRegion"])
                and all(type(row[k]) is bool for k in TRAIL_FIELDS[1:]),
                "Unexpected trail metadata shape; do not infer coverage")
    return {
        "region": REGION,
        "regional_associated_trail_count": len(rows),
        "multiregion_count": sum(r["IsMultiRegionTrail"] for r in rows),
        "organization_count": sum(r["IsOrganizationTrail"] for r in rows),
        "digest_validation_enabled_count": sum(r["LogFileValidationEnabled"] for r in rows),
        "other_home_region_count": sum(r["HomeRegion"] != REGION for r in rows),
        "coverage_verified": False,
        "data_event_selectors_verified": False,
        "state_bucket_scope_verified": False,
        "aws_mutations": False,
        "formal_acceptance": False,
    }


def main():
    require(len(sys.argv) == 2, "Usage: stage7-cloudtrail-discovery.py STAGE6_FINAL_AUDIT_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, checksums = archive.read_archive(Path(sys.argv[1]), root)
    account, selector = candidate(plan, result)
    require(len(selector["FieldSelectors"][2]["StartsWith"]) == 1, "Candidate must be one exact bucket")
    print(f"Archive checksums verified: {checksums}; exact workload access-log bucket candidate: PASS")
    print("Two single-attempt reads only: identity and regional CloudTrail metadata, including shadow trails.")
    print("This is regional account-level trail metadata. No names, ARNs, log contents or event lookups saved.")
    print("No new trail, S3 bucket, data events or configuration changes. API usage may be metered.")
    require(input("Type READ-STAGE7-TRAILS to approve: ").strip() == "READ-STAGE7-TRAILS",
            "Owner did not approve AWS reads")
    reader = Reader()
    report = review(reader, account)
    report["checked_at_utc"] = datetime.now(timezone.utc).isoformat()
    report["api_reads"] = reader.calls
    os.umask(0o077)
    out = Path(tempfile.mkdtemp(prefix="stage7-cloudtrail-discovery-", dir=root))
    raw = (json.dumps(report, indent=2) + "\n").encode()
    (out / "results.json").write_bytes(raw)
    (out / "checksums.txt").write_text(hashlib.sha256(raw).hexdigest() + "  results.json\n")
    print("Private evidence directory:", out)
    print("Associated trails in us-east-1 (including shadow):", report["regional_associated_trail_count"])
    print("Multi-region trails:", report["multiregion_count"])
    print("Organization trails:", report["organization_count"])
    print("Log-file validation configured:", report["digest_validation_enabled_count"])
    print("Trails with home region elsewhere:", report["other_home_region_count"])
    print("AWS reads:", reader.calls, "; AWS changes: none")
    print("STAGE 7.6a BOUNDED TRAIL METADATA DISCOVERY PASS. No logging or data-event coverage guarantee.")
    print("Exact state-bucket scope, existing selector/logging review as applicable, costs and approval pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, EOFError, subprocess.SubprocessError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive or AWS response error.",
              file=sys.stderr)
        sys.exit(1)
