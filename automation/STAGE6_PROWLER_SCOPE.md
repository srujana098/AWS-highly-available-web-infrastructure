# Stage 6.4 — Prowler scoped assessment

## Verified so far
Owner preflight at 25dabe5: Docker client/server 29.10.2, official CLI image `prowlercloud/prowler@sha256:04538c3d4e52f7ec31317ed4f6e3869ab497a0ab8145ec76c480b25a0ab4f86f`, Prowler 5.55.0, ARN, checks and region option discovery and ECR/ECS catalogue PASS. No AWS credentials provided to Docker. The initial Docker connection failure was resolved by starting the engine. Evidence remains private. Registry digest pin is not publisher-signature verification.

## Version-specific scope discovery
- [Official release 5.55.0](https://github.com/prowler-cloud/prowler/releases/tag/5.55.0)
- [ECR service source](https://github.com/prowler-cloud/prowler/blob/5.55.0/prowler/providers/aws/services/ecr/ecr_service.py): regional repository discovery does not supply repositoryNames; results are filtered in memory. The selected repository's policies, lifecycle, tags, image and scan metadata are retrieved during initialization, as is regional registry scanning configuration. Image-layer secret inspection is separate and excluded.
- [ECS service source](https://github.com/prowler-cloud/prowler/blob/5.55.0/prowler/providers/aws/services/ecs/ecs_service.py): lists clusters and task definition ARNs before filtering. Selected clusters are described and their services enumerated. Do not assume this is a project-only API boundary.
- [AWS provider](https://github.com/prowler-cloud/prowler/blob/5.55.0/prowler/providers/aws/aws_provider.py): preliminary identity, Organizations and enabled-region discovery may occur ahead of resource filtering.
- [Resource matching](https://github.com/prowler-cloud/prowler/blob/5.55.0/prowler/lib/scan_filters/scan_filters.py) uses exact membership; the filter is not an IAM permission boundary.
- [AWS DescribeRepositories](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositories.html): supplies a names parameter for an exact named lookup. Do not issue an unfiltered lookup in the scope helper.

## First bounded assessment candidate
Project 1 ECR repository `project1-secure-apache` in us-east-1 only. Four real 5.55.0 check IDs:
- ecr_repositories_tag_immutability
- ecr_repositories_scan_images_on_push_enabled
- ecr_repositories_lifecycle_policy_enabled
- ecr_repositories_not_publicly_accessible

The [scope helper](verify/stage6-prowler-scope.py) verifies the private checksum manifest, exact image/version and four catalogue identifiers, expected account from the reviewed Stage 5 plan, supported non-root principal type, and exact named repository with two read-only AWS CLI requests. No ARN or raw AWS records appear in the console summary. Ten mocked tests passed; owner retest required. This is a scope preflight, not a Prowler AWS assessment.

## Mandatory gate before a native scan
Inspect the actual principal type/credential path; use only a separately bounded temporary read-only session with exact repository resources and region restrictions. Do not mount or pass the user's existing AWS credentials, grant broad security-audit roles, attach permissions to existing identities or create access keys. If discovery is denied by strict scoping, stop and document the limitation; do not loosen permissions silently. Explicit owner review is required for any incidental account-level discovery beyond the project and any new IAM role. AWS metadata/registry calls, runtime and usage implications must be reviewed; no absolute zero-cost claim. No image layer downloads, scanning trigger, automatic remediation, changes to Project 2, or broad account scan.

Expected evidence: selected check list, intended resource ARN, short-lived credential type/scope with no credential values, exact results per check and ARN, exit code, error/skip review, cleanup and post-scan service/drift verification. Every expected check must return one interpretable result; zero results or silent access errors are not a pass. Decide ECS/other relevant scope and document exclusions before formal Stage 6 acceptance. All existing Checkov findings and prior-stage follow-ups remain tracked.
