#!/usr/bin/env bash
# Stage 6.4d: run real SDK stub tests inside the pinned Prowler image.
set -euo pipefail
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$HOME/.local/share/project1-security"
mkdir -p "$root"
out="$(mktemp -d "$root/stage6-prowler-adapter-XXXXXXXX")"
printf 'Private evidence directory: %s\n' "$out"
pin='prowlercloud/prowler@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f'
if docker run --rm -i --pull never --network none --cap-drop ALL \
  --security-opt no-new-privileges -e AWS_EC2_METADATA_DISABLED=true \
  --entrypoint /home/prowler/.venv/bin/python "$pin" - --offline-self-test \
  < "$here/stage6-prowler-adapter.py" > "$out/test.log" 2>&1; then
  grep -Fxq 'STAGE 6.4d OFFLINE ADAPTER PREFLIGHT: PASS. No AWS connection or live scan.' "$out/test.log"
  cat "$out/test.log"
  (cd "$out" && sha256sum test.log > checksums.txt)
else
  printf 'BLOCKED: Offline adapter container preflight failed. Keep full log private.\n' >&2
  grep -E '^BLOCKED:' "$out/test.log" >&2 || true
  exit 1
fi
