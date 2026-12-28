# Stage 7 — draft Checkov finding register (all open)

Owner run at 4bddf7c: prior schema SHA256 and 71 archive checksums PASS, actual Checkov 3.4.16 Terraform report contains 21 passed, 14 failed, zero skipped/parsing errors, 20 reported resources; stderr empty. Raw archive stage7-draft-checkov-fciaffaj. The strict report verifier rejected an unexpected resource/check row; all fourteen failed-check identities were owner-confirmed. Scanner exit code and input hash were not persisted before the rejection, so no independent original provenance or security gate acceptance. CI 52305095711 passed for the code branch, not for actual draft findings.

Added archived exact 14-finding inventory review, current-read raw hash, literal SNS policy shape check, privacy-filtered diagnostics of rejected passed-check rows. No AWS, Docker, Terraform, rescan or file mutation from this review helper. Future scanner runs now preserve exit-code/input-hash metadata and evidence checksums even if guard rejects. The guard has not been relaxed. Six additional local unit tests PASS (114 Stage 7 total). Owner archive review pending. All 14 findings open; no inherited exceptions, skipped findings or AWS changes. Existing 34 bug closures unchanged; separate new scanner-report scope rejection under investigation (not yet classified as a verifier defect).

## Review and proposed dispositions (not approvals)

The explanations below use the Checkov policy index; the pinned scanner rule implementation, actual provider values and effective permissions still require review. No check is marked passed or suppressed. The 14 rows include 4 disabled controls, 1 SNS policy check, and 9 retention, encryption, logging or coverage design decisions. All apply/live tests remain blocked on the Stage 6 project-cost and acceptance gates.

| Check | Count | Draft condition | Next gate |
|---|---:|---|---|
| CKV_AWS_319 | 3 | Alarm actions deliberately disabled in schema draft | Enable only in approved actual configuration, confirmed SNS recipient/keys and successful delivery test |
| CKV_AWS_251 | 1 | Trail logging deliberately disabled in draft | Enable only in approved actual object-audit configuration; verify delivery and lifecycle |
| CKV_AWS_385 | 1 | SNS policy cross-account check | Offline exact two-statement scope review; AWS documentation recommends source ARN/account restriction; actual pinned check semantics and effective policy/KMS/delivery still need review. Not yet classified false positive |
| CKV_AWS_338 | 1 | Event log retention seven days, check requests at least one year | Review owner-approved longer retention and incremental storage cost |
| CKV_AWS_252 | 1 | No CloudTrail SNS delivery topic | Separate notification scope and delivery/key policy, possible additional resource/cost; do not reuse alarm-only policy without review |
| CKV_AWS_35 | 1 | Trail log KMS key unset | Propose scoped key and policy only after cost/key selection approval |
| CKV_AWS_67 | 1 | Single-region trail candidate | Regional scope limitation vs multi-region data/management exposure and costs; owner decision |
| CKV2_AWS_10 | 1 | No CloudTrail-to-CloudWatch Logs delivery | Additional log group/role/policy and ingestion/retention cost review; no unrelated existing log group writes |
| CKV_AWS_144 | 1 | No S3 destination replication | Cross-region replication scope, bucket/key/transfer and recurring costs; review explicit residual limitation if appropriate |
| CKV2_AWS_62 | 1 | No S3 destination event notifications | Need explicit intended consumer/use, existing event rules collision and cost/scope review; no arbitrary notification or logging loop |
| CKV_AWS_18 | 1 | No server access logging for delivery bucket | Separate safe destination/permissions, retention and logging-loop avoidance; cost review |
| CKV_AWS_145 | 1 | Delivery bucket SSE-S3 AES256, not SSE-KMS | Review scoped KMS key policy/usage and cost; existing separate bucket exceptions do not carry over |

No default budget amount, recipient, retention expansion, extra cloud services, KMS key or additional AWS resources approved. A successful archival diagnostic cannot substitute for real scanner report provenance, full policy review, the actual active-code Checkov gate, or production acceptance. No existing IAM/WAF/workload/bootstrap changes. No scan rerun required to identify the rejected record.

References: [Checkov Terraform policy index](https://www.checkov.io/5.Policy%20Index/terraform.html); [AWS CloudWatch notification policy guidance](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html).