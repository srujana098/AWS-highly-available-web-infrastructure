#!/usr/bin/env bash
# Stage 6.4a: local Prowler CLI preflight only. No AWS calls or credential mounts.
set -euo pipefail
umask 077

root="$HOME/.local/share/project1-security"
mkdir -p "$root"
evidence="$(mktemp -d "$root/stage6-prowler-preflight-XXXXXXXX")"
printf 'Private evidence directory: %s\n' "$evidence"
trap 'printf "BLOCKED: Prowler local preflight failed at script line %s. Keep the evidence private.\n" "$LINENO" >&2' ERR

tag='docker.io/prowlercloud/prowler:stable'
printf 'Downloading official Prowler CLI image (local Docker only)...\n'
docker pull "$tag" >"$evidence/pull.log" 2>&1
docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag" >"$evidence/repo-digests.txt"
mapfile -t pins < <(grep -E '^(docker\.io/)?prowlercloud/prowler@sha256:[0-9a-f]{64}$' "$evidence/repo-digests.txt" | sort -u)
if [[ ${#pins[@]} -ne 1 ]]; then
  printf 'BLOCKED: expected exactly one official repository digest.\n' >&2
  exit 1
fi
pin="${pins[0]}"
printf '%s\n' "$pin" >"$evidence/image-pin.txt"
printf 'Pinned image: %s\n' "$pin"

# No host mounts, no host AWS environment, no container network.
opts=(--rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges -e AWS_EC2_METADATA_DISABLED=true)
docker run "${opts[@]}" "$pin" --version >"$evidence/version.txt" 2>"$evidence/version-stderr.txt"
docker run "${opts[@]}" "$pin" aws --help >"$evidence/aws-help.txt" 2>"$evidence/aws-help-stderr.txt"
docker run "${opts[@]}" "$pin" aws --list-checks >"$evidence/aws-checks.txt" 2>"$evidence/aws-checks-stderr.txt"
test -s "$evidence/version.txt"
grep -Fq -- '--resource-arn' "$evidence/aws-help.txt"
grep -Fq -- '--checks' "$evidence/aws-help.txt"
grep -Eq -- '--(filter-region|region)([[:space:],=]|$)' "$evidence/aws-help.txt"
grep -Eq 'ecr_[a-z0-9_]+' "$evidence/aws-checks.txt"
grep -Eq 'ecs_[a-z0-9_]+' "$evidence/aws-checks.txt"
cat "$evidence/version.txt"
printf 'CLI option discovery (resource ARN, checks, region): PASS\n'
printf 'Offline ECR and ECS check catalogue: PASS\n'
(
  cd "$evidence"
  sha256sum image-pin.txt version.txt aws-help.txt aws-checks.txt > checksums.txt
)
printf 'STAGE 6.4a LOCAL PROWLER PREFLIGHT: PASS. No AWS scan or AWS changes.\n'
printf 'Report this summary only. Scope and permissions must be reviewed before a live scan.\n'
