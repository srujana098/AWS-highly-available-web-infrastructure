"""Stage 6.4b: read-only scope verification, no Prowler AWS credentials or scan."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

PIN = "prowlercloud/prowler@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f"
VERSION = "Prowler 5.55.0"
REGION = "us-east-1"
REPOSITORY = "project1-secure-apache"
FILES = {"image-pin.txt", "version.txt", "aws-help.txt", "aws-checks.txt"}
CHECKS = (
    "ecr_repositories_lifecycle_policy_enabled",
    "ecr_repositories_not_publicly_accessible",
    "ecr_repositories_scan_images_on_push_enabled",
    "ecr_repositories_tag_immutability",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def safe_input(path, root, prefix, directory=False):
    p = Path(path).expanduser()
    require(not p.is_symlink(), "Symlinked evidence path")
    p = p.resolve()
    folder = p if directory else p.parent
    require(folder.parent == root.resolve() and folder.name.startswith(prefix)
            and (p.is_dir() if directory else p.is_file()), "Unexpected private evidence path")
    return p


def read_file(folder, name):
    p = folder / name
    require(p.is_file() and not p.is_symlink(), "Missing or symlinked preflight artifact")
    return p.read_bytes()


def verify_preflight(folder):
    seen = set()
    for line in read_file(folder, "checksums.txt").decode().splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch(r"[0-9a-f]{64}", digest)
                and name in FILES and name not in seen, "Invalid preflight manifest")
        require(hashlib.sha256(read_file(folder, name)).hexdigest() == digest,
                "Preflight checksum mismatch")
        seen.add(name)
    require(seen == FILES, "Incomplete preflight manifest")
    require(read_file(folder, "image-pin.txt").decode().strip() == PIN,
            "Unexpected Prowler digest")
    require(read_file(folder, "version.txt").decode().strip() == VERSION,
            "Unexpected Prowler version")
    catalogue = read_file(folder, "aws-checks.txt").decode()
    require(all(re.search(r"(?<![a-z0-9_])" + re.escape(c) + r"(?![a-z0-9_])", catalogue)
                for c in CHECKS), "A required Prowler check is missing")


def identity_kind(identity, account):
    require(identity.get("Account") == account, "AWS account differs from reviewed Stage 5 plan")
    arn = identity.get("Arn", "")
    if arn.startswith(f"arn:aws:iam::{account}:user/"):
        return "IAM user"
    if arn.startswith(f"arn:aws:sts::{account}:assumed-role/"):
        return "Assumed role"
    if arn.startswith(f"arn:aws:sts::{account}:federated-user/"):
        return "Federated user"
    raise ValueError("Root or unsupported principal; stop before scope checks")


def verify_repository(response, account):
    expected = f"arn:aws:ecr:{REGION}:{account}:repository/{REPOSITORY}"
    repos = response.get("repositories", [])
    require(len(repos) == 1, "Named ECR lookup did not return exactly one repository")
    repo = repos[0]
    require(repo.get("repositoryArn") == expected and repo.get("repositoryName") == REPOSITORY
            and repo.get("registryId") == account, "ECR target mismatch")
    return expected


def call(args, label, out):
    env = os.environ.copy()
    env.update(AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
               AWS_MAX_ATTEMPTS="2")
    p = subprocess.run(["aws", *args, "--region", REGION, "--output", "json", "--no-cli-pager"],
                       env=env, capture_output=True, timeout=60, check=False)
    # Never write credential material or the environment to Git or the console.
    (out / (label + ".stderr")).write_bytes(p.stderr)
    require(p.returncode == 0, label + " query failed; keep raw stderr private")
    return json.loads(p.stdout)


def main(plan_arg, preflight_arg):
    os.umask(0o077)
    root = Path.home() / ".local/share/project1-security"
    folder = safe_input(preflight_arg, root, "stage6-prowler-preflight-", directory=True)
    plan_path = safe_input(plan_arg, root, "stage5-iam-plan-")
    require(plan_path.name == "plan.json", "Expected reviewed Stage 5 plan JSON")
    verify_preflight(folder)
    print("Pinned Prowler 5.55.0 and four exact check IDs: PASS", flush=True)
    plan = json.loads(plan_path.read_text())
    account = plan["variables"]["expected_account_id"]["value"]
    require(isinstance(account, str) and re.fullmatch(r"[0-9]{12}", account),
            "Invalid account in private Stage 5 plan")
    out = Path(tempfile.mkdtemp(prefix="stage6-prowler-scope-", dir=root))
    print("Private evidence directory:", out, flush=True)
    identity = call(["sts", "get-caller-identity"], "identity", out)
    kind = identity_kind(identity, account)
    print("Intended account and supported principal: PASS")
    print("Principal type:", kind)
    repo = call(["ecr", "describe-repositories", "--registry-id", account,
                 "--repository-names", REPOSITORY], "named-repository", out)
    arn = verify_repository(repo, account)
    print("Exact Project 1 ECR repository in us-east-1: PASS")
    (out / "scope.json").write_text(json.dumps({
        "version": VERSION, "pin": PIN, "region": REGION, "repository_arn": arn,
        "principal_type": kind, "checks": list(CHECKS),
        "live_prowler_scan": False,
    }, indent=2) + "\n")
    print("STAGE 6.4b TARGET AND LOCAL CATALOGUE VERIFIED. No Prowler connection or AWS mutations.")
    print("Read-only session permissions and discovery isolation still need approval/verification.")


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3, "Usage: stage6-prowler-scope.py STAGE5_PLAN PROWLER_PREFLIGHT_DIR")
        main(*sys.argv[1:])
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        # The messages above are controlled. Avoid emitting exception data with private names.
        if type(error) is ValueError and not isinstance(error, json.JSONDecodeError):
            print("BLOCKED:", error, file=sys.stderr)
        else:
            print("BLOCKED: Invalid evidence or AWS CLI failure; keep private evidence local.", file=sys.stderr)
        sys.exit(1)
