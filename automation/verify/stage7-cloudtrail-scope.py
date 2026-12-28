"""Offline exact two-bucket CloudTrail candidate; not a live trail or policy test."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location("discovery", Path(__file__).with_name("stage7-cloudtrail-discovery.py"))
discovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(discovery)
require = discovery.require
REGION = discovery.REGION
PROJECT = "secure-container-infrastructure"
BOOTSTRAP_TYPES = {
    "aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning",
    "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_ownership_controls",
    "aws_s3_bucket_policy", "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_notification",
}


def checked_folder(folder, root, prefix):
    require(folder.is_dir() and not folder.is_symlink(), "Missing or invalid private folder")
    folder = folder.resolve(strict=True)
    require(folder.parent == root.resolve(strict=True) and folder.name.startswith(prefix),
            "Unexpected private evidence directory")
    return folder


def digest_entry(folder, filename, manifest):
    path = folder / filename
    manifest_path = folder / manifest
    require(all(p.is_file() and not p.is_symlink() for p in (path, manifest_path)),
            "Missing or invalid private checksum evidence")
    matches = []
    for line in manifest_path.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})\s+\*?(.+)", line)
        if match and Path(match[2]).name == filename:
            matches.append(match[1])
    require(len(matches) == 1, "Missing or ambiguous archived checksum")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == matches[0], "Archived checksum mismatch")
    return json.loads(raw)


def discovery_evidence(report):
    require(report.get("region") == REGION and report.get("api_reads") == 2
            and all(type(report.get(k)) is int and report[k] == 0 for k in (
                "regional_associated_trail_count", "multiregion_count", "organization_count",
                "digest_validation_enabled_count", "other_home_region_count"))
            and all(report.get(k) is False for k in ("coverage_verified", "data_event_selectors_verified",
                "state_bucket_scope_verified", "aws_mutations", "formal_acceptance")),
            "Archived trail discovery differs; review before proposing a new trail")


def state_identity(state):
    require(state.get("version") == 4, "Unexpected archived Terraform state format")
    resources = state["resources"]
    managed = [r for r in resources if r.get("mode") == "managed"]
    require(len(managed) == 8 and {r.get("type") for r in managed} == BOOTSTRAP_TYPES
            and all(not r.get("module") and len(r.get("instances", [])) == 1 for r in managed),
            "Archived bootstrap scope differs")
    attrs = {r["type"]: r["instances"][0]["attributes"] for r in managed}
    bucket = attrs["aws_s3_bucket"]
    name = bucket.get("bucket")
    require(isinstance(name, str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", name)
            and bucket.get("arn") == "arn:aws:s3:::" + name and bucket.get("force_destroy") is False
            and bucket.get("tags_all", {}).get("Project") == PROJECT
            and bucket.get("tags_all", {}).get("ManagedBy") == "Terraform",
            "Archived bootstrap bucket identity or tags differ")
    require(all(attrs[t].get("bucket") == name for t in BOOTSTRAP_TYPES - {"aws_s3_bucket"}),
            "Archived bootstrap controls do not all reference the same bucket")
    return name, bucket["arn"]


def backend_identity(metadata, bucket):
    backend = metadata.get("backend") or {}
    config = backend.get("config") or {}
    require(backend.get("type") == "s3" and config.get("bucket") == bucket
            and config.get("region") == REGION
            and config.get("key") == "project1/workload/terraform.tfstate"
            and config.get("encrypt") is True and config.get("use_lockfile") is True,
            "Local configured workload backend differs from archived protected state bucket")


def selector(state_arn, log_arn):
    require(state_arn != log_arn and all(re.fullmatch(r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", x)
                                       for x in (state_arn, log_arn)), "Two distinct exact bucket ARNs required")
    return {"Name": "Project1S3ObjectAccess",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "resources.ARN", "StartsWith": [state_arn + "/", log_arn + "/"]},
            ]}


def fixture_matches(candidate, category, kind, arn):
    """Only this literal selector subset; not an AWS policy evaluator."""
    fields = {f["Field"]: f for f in candidate["FieldSelectors"]}
    return (category in fields["eventCategory"]["Equals"]
            and kind in fields["resources.type"]["Equals"]
            and any(arn.startswith(p) for p in fields["resources.ARN"]["StartsWith"]))


def fixtures(candidate, state_arn, log_arn):
    positive = [state_arn + "/project1/workload/terraform.tfstate", log_arn + "/web/example"]
    negative = [state_arn, log_arn, state_arn + "-other/key", log_arn + "-other/key",
                "arn:aws:s3:::unrelated-example-bucket/key"]
    require(all(fixture_matches(candidate, "Data", "AWS::S3::Object", arn) for arn in positive),
            "Expected project object fixture rejected")
    require(not any(fixture_matches(candidate, "Data", "AWS::S3::Object", arn) for arn in negative)
            and not fixture_matches(candidate, "Management", "AWS::S3::Object", positive[0])
            and not fixture_matches(candidate, "Data", "AWS::S3::Bucket", positive[0]),
            "Unexpected broad selector fixture match")
    return len(positive), len(negative) + 2


def main():
    require(len(sys.argv) == 4, "Usage: stage7-cloudtrail-scope.py STAGE6_FINAL_AUDIT_DIR STAGE3_DRIFT_DIR STAGE7_TRAIL_DIR")
    root = Path.home() / ".local/share/project1-security"
    plan, result, checksums = discovery.archive.read_archive(Path(sys.argv[1]), root)
    _, log = discovery.candidate(plan, result)
    log_arn = log["FieldSelectors"][2]["StartsWith"][0].removesuffix("/")
    drift = checked_folder(Path(sys.argv[2]), root, "final-drift-")
    state = digest_entry(drift, "bootstrap-before.tfstate", "state-checksums.txt")
    state_bucket, state_arn = state_identity(state)
    backend = Path(__file__).resolve().parents[1] / "terraform/workload/.terraform/terraform.tfstate"
    require(backend.is_file() and not backend.is_symlink(), "Local workload backend metadata missing; no Terraform invoked")
    backend_identity(json.loads(backend.read_text()), state_bucket)
    trail = checked_folder(Path(sys.argv[3]), root, "stage7-cloudtrail-discovery-")
    discovery_evidence(digest_entry(trail, "results.json", "checksums.txt"))
    candidate = selector(state_arn, log_arn)
    yes, no = fixtures(candidate, state_arn, log_arn)
    print(f"Stage 6 archive checksums verified: {checksums}")
    print("Historical bootstrap state checksum, exact eight resource types, project tags: PASS")
    print("Local workload backend matches archived state bucket, region, key, encryption and lock setting: PASS")
    print("Archived regional trail discovery checksum and zero associated trails: PASS (historical read)")
    print("Candidate: read and write object data events on two exact project bucket prefixes only")
    print(f"Offline literal-selector fixtures: {yes} expected matches, {no} expected rejections: PASS")
    print("STAGE 7.6b OFFLINE TWO-BUCKET SCOPE PASS. No AWS calls, writes, Terraform operations or data events.")
    print("Fresh live identity/scope, separate delivery bucket, policy, costs and actual logging test remain pending.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as error:
        print("BLOCKED:", str(error) if type(error) is ValueError else "Private archive/structure error.",
              file=sys.stderr)
        sys.exit(1)
