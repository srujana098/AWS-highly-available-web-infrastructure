"""Offline Checkov pre-review of the exact schema-validated conditional Stage 7 draft."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

spec = importlib.util.spec_from_file_location("combined", Path(__file__).with_name("stage7-combined-draft.py"))
combined = importlib.util.module_from_spec(spec)
spec.loader.exec_module(combined)
require = combined.require
EXPECTED = combined.rehearsal.NEW
EXTRA = {"provider.aws"} | {"variable." + k for k in combined.VARIABLES}
IMAGE = "bridgecrew/checkov@sha256:760dcad40676ef6f792317bbbbb4cc2558b423c81e2189cc4cbbfbb513d75030"
VERSION = "3.4.16"
# Checkov's default provider address, confirmed by owner's pinned raw scan.
# Only this exact check/address pair is recognized; never count it as a
# managed resource or suppress a failed record.
DEFAULT_PROVIDER_ALIAS = ("CKV_AWS_41", "aws.default")

# The candidate JSON has known Terraform blocks, distinct from object-valued
# attributes (tags, dimensions). Convert only this fixed configuration subset
# to ordinary HCL for Checkov's Terraform source runner; no variable resolution.
BLOCKS = {
    "required_providers", "validation", "lifecycle", "rule",
    "apply_server_side_encryption_by_default", "versioning_configuration", "filter",
    "expiration", "noncurrent_version_expiration", "abort_incomplete_multipart_upload",
    "advanced_event_selector", "field_selector", "cost_filter", "cost_types", "notification",
}


def hcl_value(value):
    if isinstance(value, str) and value.startswith("${") and value.endswith("}") and value.count("${") == 1:
        return value[2:-1]
    if isinstance(value, list):
        return "[" + ", ".join(hcl_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(json.dumps(k) + " = " + hcl_value(v) for k, v in value.items()) + "}"
    return json.dumps(value, ensure_ascii=True)


def body(values, depth):
    lines = []
    indent = "  " * depth
    for k, v in values.items():
        require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) is not None, "Unexpected HCL key")
        if k in BLOCKS and isinstance(v, (dict, list)):
            for b in v if isinstance(v, list) else [v]:
                require(isinstance(b, dict), "Invalid HCL block")
                lines.append(indent + k + " {")
                lines.extend(body(b, depth + 1))
                lines.append(indent + "}")
        elif k == "type":
            require(v in ("string", "number"), "Unexpected variable type")
            lines.append(indent + k + " = " + v)
        elif k == "depends_on":
            require(isinstance(v, list) and all(x in EXPECTED for x in v), "Unexpected draft dependency")
            lines.append(indent + k + " = [" + ", ".join(v) + "]")
        else:
            lines.append(indent + k + " = " + hcl_value(v))
    return lines


def render_hcl(config):
    require(set(config) == {"terraform", "provider", "variable", "resource"}, "Unexpected draft root")
    require({f"{k}.{n}" for k, rows in config["resource"].items() for n in rows} == EXPECTED,
            "Unexpected resource set")
    lines = []
    def block(header, values):
        lines.append(header + " {")
        lines.extend(body(values, 1))
        lines.extend(["}", ""])
    block("terraform", config["terraform"])
    for key, rows in (("provider", config["provider"]), ("variable", config["variable"])):
        for name, values in rows.items():
            block(key + " " + json.dumps(name), values)
    for kind, rows in config["resource"].items():
        for name, values in rows.items():
            block("resource " + json.dumps(kind) + " " + json.dumps(name), values)
    return "\n".join(lines).encode()


def schema_evidence(folder, config):
    report = combined.scope.digest_entry(folder, "results.json", "checksums.txt")
    validation = combined.scope.digest_entry(folder, "validate.stdout", "checksums.txt")
    raw = (json.dumps(config, indent=2) + "\n").encode()
    require(report.get("draft_sha256") == hashlib.sha256(raw).hexdigest()
            and report.get("provider_version") == "6.75.0"
            and report.get("terraform_version") == "1.17.2"
            and report.get("candidate_resources") == 20 and report.get("required_inputs") == 7
            and report.get("groups") == {k: len(v) for k, v in combined.rehearsal.GROUPS.items()}
            and report.get("valid") is True and report.get("warning_count") == 0
            and all(report.get(k) is False for k in ("actions_enabled", "rule_enabled",
                "trail_logging_enabled", "real_plan", "aws_mutations", "formal_acceptance"))
            and validation.get("valid") is True and validation.get("error_count") == 0
            and validation.get("warning_count") == 0,
            "Exact previously validated draft or schema evidence differs")
    return report["draft_sha256"]


def scan_report(report, rc, *, extra_addresses=()):
    allowed_extra = EXTRA | set(extra_addresses)
    require(set(extra_addresses) <= {"variable.stage7_cloudtrail_kms_key_arn"}, "Unexpected scan scope extension")
    if isinstance(report, list):
        require(len(report) == 1, "Expected one Terraform report")
        report = report[0]
    require(report["check_type"] == "terraform" and rc in (0, 1), "Unexpected scan framework or exit code")
    summary, results = report["summary"], report["results"]
    passed, failed = results["passed_checks"], results["failed_checks"]
    require(str(summary["checkov_version"]) == VERSION and summary["passed"] == len(passed) > 0
            and summary["failed"] == len(failed) and summary["skipped"] == 0
            and summary["parsing_errors"] == 0 and not results.get("skipped_checks")
            and not results.get("parsing_errors") and rc == int(bool(failed)),
            "Invalid Checkov counts, skipped checks, parsing errors or exit code")
    seen = set()
    alias_count = 0
    for row in passed + failed:
        address, check_id = row.get("resource"), row.get("check_id")
        alias = (check_id, address) == DEFAULT_PROVIDER_ALIAS
        require(isinstance(address, str) and isinstance(check_id, str)
                and (address in EXPECTED | allowed_extra or alias)
                and re.fullmatch(r"CKV[0-9]*_[A-Z0-9_]+", check_id),
                "Unexpected resource/check in scanner output")
        alias_count += int(alias)
        seen.add("provider.aws" if alias else address)
    require(alias_count <= 1 and not (alias_count and any(
        row.get("check_id") == DEFAULT_PROVIDER_ALIAS[0] and row.get("resource") == "provider.aws"
        for row in passed + failed)), "Duplicate default AWS provider check")
    require(type(summary["resource_count"]) is int and 0 < summary["resource_count"] <= len(EXPECTED | allowed_extra)
            and seen & EXPECTED, "No valid resource coverage")
    findings = sorted({(f["check_id"], f["resource"]) for f in failed})
    require(len(findings) == len(failed), "Duplicate findings; review raw report")
    return {"passed": len(passed), "failed": len(failed), "reported_resource_count": summary["resource_count"],
            "resources_with_checks": len(seen & EXPECTED),
            "extra_addresses_checked": sorted(seen & allowed_extra), "default_provider_alias_count": alias_count,
            "no_check_addresses": sorted(EXPECTED - seen),
            "findings": [{"check_id": k, "resource": v} for k, v in findings],
            "security_gate_pass": False, "formal_acceptance": False, "aws_mutations": False}


class ScannerPreflightError(ValueError):
    """Sanitized local Docker prerequisite failure; never expose engine stderr."""


def local_scanner():
    docker = shutil.which("docker")
    if docker is None:
        raise ScannerPreflightError("Docker client unavailable in this terminal.")
    # No pull or registry fallback. No credential or project folder is mounted.
    inspect = subprocess.run([docker, "image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}"],
                             capture_output=True, timeout=30)
    if inspect.returncode != 0:
        err = inspect.stderr.lower()
        if any(marker in err for marker in (
                b"failed to connect to the docker api", b"cannot connect to the docker daemon",
                b"error during connect", b"dockerdesktoplinuxengine", b"connection refused",
                b"docker daemon is not running", b"the system cannot find the file specified")):
            raise ScannerPreflightError("Local Docker engine unavailable. Start Docker Desktop and wait until Server is ready.")
        if any(marker in err for marker in (b"no such image", b"no such object", b"image not known")):
            raise ScannerPreflightError("Exact pinned Checkov image not present in local cache. No image pulled.")
        raise ScannerPreflightError("Docker image inspection failed. Review local engine access/cache; no image pulled.")
    try:
        digests = json.loads(inspect.stdout)
    except (ValueError, UnicodeError):
        raise ScannerPreflightError("Docker image inspection returned invalid digest metadata.") from None
    if not isinstance(digests, list) or not any(x in (IMAGE, "docker.io/" + IMAGE) for x in digests):
        raise ScannerPreflightError("Cached image does not match the exact pinned Checkov digest. No image pulled.")
    return docker


def run_scan(hcl, root, draft_sha, *, extra_addresses=()):
    docker = local_scanner()
    os.umask(0o077)
    folder = Path(tempfile.mkdtemp(prefix="stage7-draft-checkov-", dir=root))
    print("Private scan evidence directory:", folder, flush=True)
    name = "project1-stage7-checkov-" + uuid.uuid4().hex[:12]
    # Explicit local scanner only. Stdin is reconstructed candidate HCL, not AWS state/credentials.
    command = [docker, "run", "--rm", "--pull=never", "--network", "none", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--name", name, "-i", "--entrypoint", "/bin/sh", IMAGE,
        "-c", "set -eu; umask 077; mkdir -p /tmp/stage7scan; cat > /tmp/stage7scan/candidate.tf; "
        "exec checkov --skip-download --download-external-modules false --framework terraform "
        "--directory /tmp/stage7scan --output json"]
    try:
        p = subprocess.run(command, input=hcl, capture_output=True, timeout=240)
        (folder / "checkov.json").write_bytes(p.stdout)
        (folder / "checkov-stderr.txt").write_bytes(p.stderr)
        # Keep factual provenance even if a later integrity check blocks.
        (folder / "scan-metadata.json").write_text(json.dumps({
            "scanner_exit_code": p.returncode, "draft_sha256": draft_sha,
            "scanner_input_sha256": hashlib.sha256(hcl).hexdigest(), "image": IMAGE,
            "source_representation": "generated_HCL", "docker_network": "none",
            "image_pull": False, "real_plan": False, "aws_mutations": False,
            "formal_acceptance": False}, indent=2) + "\n")
        report = scan_report(json.loads(p.stdout), p.returncode, extra_addresses=extra_addresses)
        report.update(draft_sha256=draft_sha, scanner_input_sha256=hashlib.sha256(hcl).hexdigest(),
                      checkov_version=VERSION, image=IMAGE, source_representation="generated_HCL",
                      docker_network="none", image_pull=False, real_plan=False)
        (folder / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    finally:
        try:
            files = sorted(p for p in folder.iterdir() if p.is_file() and p.name != "checksums.txt")
            if files:
                (folder / "checksums.txt").write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()
                    + "  " + p.name + "\n" for p in files))
        finally:
            # --rm normally removes the container; cleanup is name-scoped on error/timeout.
            subprocess.run([docker, "rm", "-f", name], capture_output=True, timeout=30)
    return report


def main():
    require(len(sys.argv) == 6, "Usage: stage7-draft-checkov.py STAGE6_DIR DRIFT_DIR TRAIL_DIR BUDGET_DIR COMBINED_DRAFT_DIR")
    root = Path.home() / ".local/share/project1-security"
    config, _, n = combined.archived_config(root, *sys.argv[1:5])
    folder = combined.scope.checked_folder(Path(sys.argv[5]), root, "stage7-combined-draft-")
    digest = schema_evidence(folder, config)
    hcl = render_hcl(config)
    print(f"Stage 6 archive: {n} checksums; exact schema-validated JSON draft SHA256: PASS", flush=True)
    print("Generate equivalent HCL source representation of the 20 conditional draft addresses for Checkov.", flush=True)
    print("Local pinned scanner only; no image pull, Docker network, host mounts, AWS or Terraform calls.", flush=True)
    result = run_scan(hcl, root, digest)
    print(f"Checkov {VERSION}: checks passed={result['passed']}, findings={result['failed']}, no skips/parsing errors")
    print(f"Candidate addresses with reported checks: {result['resources_with_checks']}/20")
    print("Recognized exact CKV_AWS_41 aws.default provider check (not a managed resource):",
          result["default_provider_alias_count"])
    for address in result["no_check_addresses"]:
        print("NO REPORTED CHECK:", address)
    for finding in result["findings"]:
        print("REVIEW:", finding["check_id"], finding["resource"])
    print("STAGE 7.8a DRAFT SECURITY SCAN COLLECTED. Findings and uncovered addresses require review.")
    print("No security gate acceptance, live IAM/KMS proof, plan, apply or AWS changes.")


if __name__ == "__main__":
    try:
        main()
    except ScannerPreflightError as error:
        print("BLOCKED: " + str(error), file=sys.stderr)
        sys.exit(1)
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        print("BLOCKED: private draft evidence, Docker cache, scanner execution or report integrity. Keep raw evidence private.",
              file=sys.stderr)
        sys.exit(1)
