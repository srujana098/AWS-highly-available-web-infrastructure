#!/usr/bin/env bash
# Owner's local, pre-first-release check. Run from an initialized workload clone.
# Argument: the private plan.json from the approved Stage 5.6 IAM plan.
set -euo pipefail
umask 077
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
unset TF_CLI_ARGS TF_CLI_ARGS_plan

root=$(git rev-parse --show-toplevel)
cd "$root"
tf="$root/automation/terraform/workload"
base="$HOME/.local/share/project1-security"
out=$(mktemp -d "$base/stage5-handoff-XXXXXX")
echo "Evidence directory: $out"
step="original branch and clean checkout"
trap 'echo "STOP: $step. No deployment requested." >&2' ERR
test "$(git branch --show-current)" = "feature/terraform-docker-automation"
test -z "$(git status --porcelain)"
git rev-parse HEAD > "$out/commit.txt"

step="AWS account and saved certificate input"
account=$(aws sts get-caller-identity --query Account --output text)
cert=$(python3 -I - "$1" "$account" <<'PY'
import json, re, sys
from pathlib import Path
values = json.loads(Path(sys.argv[1]).read_text())["variables"]
account = sys.argv[2]
if not re.fullmatch(r"[0-9]{12}", account) or values["expected_account_id"]["value"] != account:
    sys.exit("AWS account differs from the approved plan.")
arn = values["certificate_arn"]["value"]
if not arn.startswith(f"arn:aws:acm:us-east-1:{account}:certificate/"):
    sys.exit("Unexpected certificate account or region.")
print(arn)
PY
)
export TF_VAR_expected_account_id="$account" TF_VAR_certificate_arn="$cert"
echo "Account and certificate input: PASS"

step="Terraform validation"
terraform -chdir="$tf" validate -no-color > "$out/validate.log" 2>&1
echo "Terraform validation: PASS"
step="Terraform plan"
rc=0
terraform -chdir="$tf" plan -input=false -no-color -lock-timeout=60s -detailed-exitcode \
    > "$out/plan.log" 2>&1 || rc=$?
printf '%s\n' "$rc" > "$out/plan-exit.txt"
if [ "$rc" -ne 0 ]; then
    if [ "$rc" -eq 2 ]; then
        echo "STOP: Terraform proposes changes. Nothing applied."
        grep -E '^Plan: [0-9]+ to add, [0-9]+ to change, [0-9]+ to destroy\.' "$out/plan.log" || true
    else
        echo "STOP: Terraform plan error (exit $rc). Private log saved locally."
    fi
    exit 1
fi
echo "Terraform plan: 0 proposed changes"

# Independently check the runtime fields ignored by Terraform.
step="current ECS service"
aws ecs describe-services --cluster project1-container-cluster --services project1-secure-apache \
    --output json > "$out/service.json"
python3 -I - "$out/service.json" "$account" <<'PY'
import json, sys
from pathlib import Path
response = json.loads(Path(sys.argv[1]).read_text())
if response.get("failures") or len(response["services"]) != 1:
    sys.exit("Service lookup failed.")
s = response["services"][0]
arn = f"arn:aws:ecs:us-east-1:{sys.argv[2]}:task-definition/project1-secure-apache:1"
if not (s["status"] == "ACTIVE" and s["taskDefinition"] == arn
        and 2 <= s["desiredCount"] == s["runningCount"] <= 4
        and s["pendingCount"] == 0 and len(s["deployments"]) == 1
        and s["deployments"][0]["taskDefinition"] == arn
        and s["deployments"][0]["rolloutState"] == "COMPLETED"):
    sys.exit("Original revision or service stability check failed.")
print("ECS revision 1 stable, running tasks:", s["runningCount"])
PY
echo "STAGE 5.7 PLAN CHECK PASSED"
echo "No apply or release requested."
