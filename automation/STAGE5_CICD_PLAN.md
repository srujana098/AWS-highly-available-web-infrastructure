# Stage 5 — Secure CI/CD implementation plan

Status: **ACCEPTED within tested scope on 2026-12-27.** The owner confirmed a zero-change Terraform handoff plan at 1ef2bbf. [The first attempt](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/51998231086) stopped before publication at the rollback check. The [owner-approved retry](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52075663462) at 03c2b23 passed on 2026-12-27. The job verified AWS authentication, both rollback protection flags, ECR publication and scan, and a stable ECS rollout with 12 successful HTTPS samples. The owner verified revision 6 and the post-release checks at 63ce66c. [Step 5.10 evidence review](PROJECT_TRACKER.md#stage-5-final-review) is recorded. The owner directed the start of Stage 6. [Ten Checkov findings and actual billing](PROJECT_TRACKER.md#stage-5-follow-up) remain open for Stage 9.

## Goal and constraints

Build, test, scan, publish and deploy the existing Apache application using GitHub Actions and short-lived AWS OIDC credentials. Keep the original main branch unchanged until separately approved. Scope remains 31 items and six security tools: Trivy, Checkov, Gitleaks, Hadolint and Zizmor in CI; Prowler scoped read-only in Stage 6. Preserve Project 2, current private Fargate networking, verified 50% CPU target and 2–4 desired capacity, circuit breaker rollback and the INR 500 planning target. No long-lived AWS access keys in GitHub, private Terraform state/plan files in Git, or new unapproved remediations.

## Ten implementation steps

| Step | Work | Acceptance evidence |
|---|---|---|
| 5.1 | Read-only repository/account/identity/ECR/ECS preflight | Exact branch and main baseline, original healthy service, OIDC inventory and tool versions |
| 5.2 | Lock design and scanner policy | Approved existing Checkov exception set; pinned scanner versions/digests, supported command inputs and action SHA verification |
| 5.3 | Implement credential-free CI | Build and local hardened runtime smoke test, five security gates, no AWS permissions on PR/CI jobs |
| 5.4 | Verify CI and safe negative gates | Green clean candidate; synthetic insecure fixture is blocked, no actual secret or AWS deployment |
| 5.5 | Configure protected GitHub release environment and verify OIDC subject | Exact branch restriction, required owner reviewer, safe token-claim probe without printing JWT, no AWS credentials yet |
| 5.6 | Terraform OIDC provider and minimal release role | Preserve existing account-wide provider if present; exact aud/sub, repository/role/service scope; reviewed non-destructive saved plan, simulation, owner approval before provisioning |
| 5.7 | CI/CD release implementation | Same scanned image artifact, unique immutable release tag, digest-pinned ECS registration, protected environment job, rollback and drift guard |
| 5.8 | First approved release | Verify OIDC exchange, ECR push and fresh scan, deployment history, HTTPS and healthy tasks; preserve previous image and revision |
| 5.9 | Release regression and blocking behavior | Verify failure blocks release, no cloud credentials on PR, zero unintended drift, original capacity and security, Project 2 remains preserved |
| 5.10 | Ten formal audit reviews and owner acceptance | Requirements/config/dependencies/functionality/negative/security/reliability/cost/regression/final acceptance |

## Architecture and safety decisions

- **CI:** GitHub-hosted Linux runner; exact feature-branch pushes and PRs as appropriate. No `id-token: write`, AWS role, cloud secrets, or write permissions for PR/CI. Checkout with full commit SHA, no persisted credentials; pin third-party actions to verified upstream commit SHAs. No `pull_request_target` for untrusted PR code. Concurrency prevents competing release deployments.
- **Scan gates:** Hadolint warning-or-higher gate; Gitleaks redacted Git history scan; Zizmor workflow scan; Checkov pinned offline raw JSON with exact resource/check exception comparison, no blanket skips (nine original approved findings plus one separately approved exact OIDC compatibility finding); Trivy image scan with current vulnerability database, explicit blocking on HIGH/CRITICAL including unfixed issues. Scanner/tool errors fail closed. Confirm thresholds and exact pinned dependencies before implementation. Do not publish raw secrets, state, or sensitive scan findings.
- **Build once:** build Linux AMD64 image with existing pinned base and hardened runtime. Smoke test using read-only filesystem, writable task-style /tmp, nonroot user and dropped capabilities. Export the exact tested image and checksum from the trusted same-run CI job; verify checksum/identity on release runner. Use a unique immutable ECR release tag and deploy ECR manifest digest, not a mutable tag. Confirm retention policy preserves current and previous known-good images before publishing.
- **Release gate:** GitHub environment `project1-release`, exact feature branch restriction and required owner review; no release job can access OIDC until environment protections are verified. The repository is public, supporting environment approval. Single-owner review is an explicit limitation, not independent two-person review. Until main is separately approved, use a controlled feature-branch push trigger (not a workflow-dispatch-only feature workflow, which requires the file on the default branch).
- **OIDC:** derive actual subject using protected environment diagnostic workflow (output only intended non-secret claim fields; never JWT). GitHub documentation describes immutable owner/repository-ID subjects for newer repositories; do not assume legacy subject syntax. AWS trust uses StringEquals exact verified `sub` and `aud=sts.amazonaws.com` on existing/new intended GitHub OIDC provider; no wildcard subject. Only release job gets `id-token: write`.
- **IAM:** release role has scoped ECR upload/read to this repository, ECS describe/update only target service where API supports resource scoping, task-definition registration permissions only as required by AWS, iam:PassRole limited to existing execution role and ECS service condition. No administrator, state-bucket, network, IAM creation, other-service mutation, or task stop rights in release role. Review unavoidable wildcard API resources explicitly; simulate allowed and denied paths before approval.
- **Terraform ownership:** infrastructure remains Terraform-owned, application releases own ECS service task-definition revision after explicitly reviewed narrow `ignore_changes = [desired_count, task_definition]` ownership handoff. Terraform-managed revision 1 remains bootstrap baseline. A separate release script uses current known-good task definition, clones only image field and validates security settings; no Terraform state access from GitHub. Recheck future Terraform recreation/release recovery implications and rollback image retention; no lifecycle change or IAM apply until reviewed.
- **Failure policy:** fail closed on scanner failures, missing metadata, incorrect AWS account, unexpected revision or unhealthy service; no force-push or main edits. Preserve current and previous image/revision. Verify AWS automatic rollback evidence and healthy website; manual fallback is explicitly distinguishable from automatic rollback.

## Source references

- GitHub OIDC AWS: https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws
- GitHub environments: https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments
- GitHub workflow triggers: https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows
- GitHub secure action usage: https://docs.github.com/en/actions/reference/security/secure-use
- AWS ECS IAM actions: https://docs.aws.amazon.com/service-authorization/latest/reference/list_ecs.html
- Terraform lifecycle: https://developer.hashicorp.com/terraform/language/meta-arguments/lifecycle

Implementation must stay in the feature branch and begin credential-free. The tracker records the ten formal reviews and the owner’s direction to proceed.

## Release operation after Stage 5.6

- The protected environment lists the two expected **environment secrets**: `AWS_ACCOUNT_ID` and `AWS_RELEASE_ROLE_ARN`. The first approved run verified the configured account and assumed role via AWS STS. No long-lived AWS access keys.
- A feature-branch push changing `automation/release/request.json` triggers the release workflow. The owner authorized the first request at 68f257f. The protected environment requires a separate deployment review. Ordinary branch CI never assumes AWS credentials.
- Release reuses same-commit CI using GitHub's recommended self-repository syntax. After successful Trivy scan, CI uploads the Linux AMD64 tar archive, SHA-256 checksum and image ID for the same run, retained for one day. Release verifies the artifact before obtaining temporary OIDC credentials. Re-run all jobs if the artifact has expired or the run attempt changes.
- The workflow uses exact upstream action commits for checkout, artifact upload/download and AWS OIDC; no secret values in Git. The script preserves the bootstrap and current known-good image digests with a conservative five-release retention guard, and refuses to deploy if either could expire. Further release retention changes require review.
- ECR scan must be COMPLETE within 24 hours with no HIGH/CRITICAL findings. A previously completed scan of the same digest may be reused within that limit; the same-run Trivy scan is fresh. The script confirms the ECR manifest config digest is the scanned image ID.
- ECS update changes only the task-definition pointer after preflight and image-only registration verification. Native deployment circuit breaker remains enabled. No scripted manual rollback. A timeout or failed HTTPS sample is not reported as success; inspect service state before retry.
- Terraform service lifecycle ignores only desired count and task-definition pointer. The owner verified the zero-change pre-release plan. No Terraform apply is required for this configuration-only handoff. Recreating the service would start the original Terraform-managed revision, so preserve its image and document recovery.
- Source: https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax ; https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-circuit-breaker.html ; https://github.com/actions/upload-artifact ; https://github.com/actions/download-artifact ; https://github.com/aws-actions/configure-aws-credentials .

The owner can run `bash automation/verify/stage5-plan.sh /path/to/approved/plan.json` from the clean, synchronized feature branch in the initialized Terraform clone. Use the private Stage 5.6 IAM plan JSON as input. The helper checks the active AWS account, validates the Terraform configuration, requires a no-change plan, and separately checks the original service revision and running count. Only the short terminal summary should be shared. Keep the plan, state and logs private.

## First live release evidence

Run 52075663462, attempt 1, tag `release-52075663462-1-03c2b238368f`. The workflow confirmed the ECR image config matched the tested image and deployed its manifest digest. The deployment completed with two running tasks. All 12 sampled website checks passed. This evidence covers sampled availability only.

The owner completed the independent check from the initialized clone using `python3 -IB automation/verify/stage5-post-release.py /path/to/approved/plan.json release-52075663462-1-03c2b238368f`. It reads the current service, both task definitions, running tasks, targets, images, scaling and selected Project 2 status, then runs Terraform plan without applying. Keep the private evidence and state local. The Stage 5.7 helper intentionally checks revision 1 and is only for the pre-release baseline.

The 2026-12-27 owner terminal result confirmed two healthy targets across availability zones matching revision 6, the release digest and retained rollback image, hardened task settings, CPU 50%, capacity 2–4, HTTPS and zero proposed Terraform changes. The Project 2 knowledge base and stack status checks passed. Actual billing reconciliation remains deferred to project close. No repeat deployment or Terraform apply is required for these results.
