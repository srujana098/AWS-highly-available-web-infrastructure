# Batch 3 security control review

Status: proposed dispositions, not approved exceptions. No scan suppression.

| Check | Resource | Proposed disposition |
|---|---|---|
| CKV_AWS_18 | State and access-log buckets | Review dedicated S3 server access logging destination, delivery policy, retention and cost. Avoid recursive logging. |
| CKV_AWS_144 | State and access-log buckets | Single-region scope exception candidate; versioning is not cross-region disaster recovery. |
| CKV_AWS_145 | State bucket | Review in-place KMS migration, backend permissions, recovery and separate bootstrap plan. Existing objects are not automatically re-encrypted. |
| CKV_AWS_145 | Access-log bucket | Retain SSE-S3 for load balancer access-log delivery compatibility, subject to official documentation verification. |
| CKV_AWS_136 | ECR | Retain existing AES256 repository pending encryption migration review; do not replace repository or lose release image. |
| CKV_AWS_260 | Public HTTP listener | Intentional redirect to HTTPS only; verify HTTP 301 and no plaintext application response. |

## Acceptance gates

- Rescan all authored Batch 3 changes before accepting any finding as resolved.
- Verify official AWS requirements and current prices before accepting exceptions.
- Obtain explicit owner approval for residual exceptions and any existing-resource changes.
- No destructive actions, scanner suppression, or AWS apply while deployment gate remains open.
- Preserve 31 features, six security tools, ten stages and 100 minimum audits.

## Batch 4 proposed final dispositions (owner approval pending)

- CKV2_AWS_76: pinned graph policy requires AnonymousIpList in addition to KnownBadInputs. Retain KnownBadInputs; avoid blocking legitimate VPN/proxy users solely for a scanner score.
- CKV_AWS_18 (two buckets): prefer scoped CloudTrail S3 object data events in the planned audit stage rather than recursive server-access-log buckets. Data events are chargeable and not equivalent to server access logs; verify coverage, including denied requests, before accepting residual risk.
- CKV_AWS_145 (state): retain SSE-S3 until a separately reviewed KMS migration and backend recovery test are approved. Existing state versions remain protected by versioning and access controls; SSE-S3 is not customer-managed key control.
- Remaining dispositions above are unchanged. No exceptions approved, no suppressions, nine static failures remain.

Before deployment: verify Fargate writable /tmp mount permissions with read-only root, WAF log delivery permissions, current pricing, and separate bootstrap plan. No resource replacement or apply authorized by this document.

## Owner-approved scoped dispositions — 2026-12-25

Owner approved proceeding with the preservation-first alternatives. The nine findings remain visible in raw Checkov reports; no scanner suppression or blanket bypass is authorized. This approval is limited to the listed resources and controls, not future findings.

| Check | Scope | Accepted disposition |
|---|---|---|
| CKV2_AWS_76 | aws_lb.app | Retain CommonRuleSet and KnownBadInputsRuleSet; anonymous IP blocking remains absent. |
| CKV_AWS_136 | aws_ecr_repository.app | Preserve AES256 and existing releases. |
| CKV_AWS_144 | aws_s3_bucket.state and aws_s3_bucket.access_logs | Single-region scope; no regional disaster recovery claim. |
| CKV_AWS_145 | aws_s3_bucket.state and aws_s3_bucket.access_logs | Retain SSE-S3; no customer-managed key claim. |
| CKV_AWS_18 | aws_s3_bucket.state and aws_s3_bucket.access_logs | Server access logging absent; scoped CloudTrail data events planned for Stage 7, not equivalent coverage. |
| CKV_AWS_260 | `aws_vpc_security_group_ingress_rule.web["80"]` | Public port 80 ingress intentionally supports the HTTP listener redirect only; verify live HTTP 301 and HTTPS. |

Deployment remains gated on fresh raw scan review, pricing, state backup, bucket configuration recheck, cleanup procedure and plan integrity. No changes to Project 2. No AWS apply performed by this update.

## Final scan evidence — 2026-12-25

Offline scan of 16 tracked Terraform files returned 163 passed, 9 failed, 0 skipped, 0 parsing errors, 64 resources, exit 1. BUG-017 zero-resource scan symptom resolved using isolated tracked source and offline mode. Final assertion failed because expected CKV_AWS_260 resource was incorrectly recorded as listener rather than ingress rule. Corrected above; exact evidence revalidation and checksum pending. No AWS changes.

## Stage 5 — owner-approved checker compatibility disposition (2026-12-26)

- `CKV_AWS_393`, only `aws_iam_role.github_release`, `workload/release-iam.tf`: Checkov 3.4.16's repository regex excludes `@` in the owner name but GitHub's verified immutable OIDC subject includes permanent numeric owner and repository IDs. [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc), [pinned Checkov regex](https://github.com/bridgecrewio/checkov/blob/3.4.16/checkov/common/util/oidc_utils.py), [proposed upstream fix](https://github.com/bridgecrewio/checkov/pull/7610).
- The verified exact immutable subject, audience and federated principal are unchanged; no wildcard subject or scanner suppression. Owner approved this one specific compatibility finding. Raw reports retain it. The gate additionally blocks any change to the reviewed IAM file SHA-256 `719442c097ec1425ee7ef095683ed4c07bdbf46cf9a971039799c67903773d21`, with negative tests; the saved-plan gate separately checks exact resolved trust and permissions and simulates allowed and denied actions before provisioning. Revisit the disposition when a fixed Checkov release is available.
- [CI 51936166114](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/51936166114) passed: 170 checks passed, 10 exact approved findings (9 existing + this compatibility finding), 69 resources, zero skips/parsing errors. That run was credential-free. The later [owner-approved release](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52075663462) verified the intended AWS identity and deployed the scanned image. The independent post-release check at 63ce66c verified revision 6 and its running image digest. The existing approved Checkov findings remain visible.

## Stage 6 formatting-only review — 2026-12-27

Terraform 1.17.2 identified two alignment differences in `workload/release-iam.tf` ([format output](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52108190771)). The exact diff changes spaces before two assignment operators only. OIDC subject, trust, permissions, resources and all condition values remain byte-for-byte identical apart from those spaces. The reviewed source SHA-256 is now `fd8d5ed07ba327535d3fa6dfcb8c41896e8ebeebc8183894b8e40acb4c4a2bf9`. The gate still requires the exact reviewed source hash and the same ten findings. The earlier checksum records the pre-format source; no cloud permission change is authorized by formatting.
