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

## Archived result and BUG-035 verifier correction

Owner archive review at 893aabb: same 71 Stage 6 checksums and exact schema draft SHA256 PASS; raw report current-read SHA256 5cdba50cf29ae4931f3f7a42afba353ec9bff22698672d017aaecc343c256ad5; 21 passed, 14 exact findings, zero skipped/parsing errors, 20 reported resources. Exactly one passed-check row rejected: CKV_AWS_41 aws.default (resource label absent from verifier allowance; check ID format valid). Literal SNS policy scope PASS; effective IAM/KMS and CKV_AWS_385 review still pending. Original exit code and scanner input hash independently unavailable. No AWS calls/writes/rescan. CI 52308356530 passed.

BUG-035 confirmed as draft Checkov report verifier default-provider label mismatch, not an AWS defect. Fix recognizes only exact pair CKV_AWS_41/aws.default, maps auxiliary provider coverage to provider.aws without counting a managed resource, preserves failed provider rows as findings, rejects duplicate aliases and other provider/check combinations. No changes to existing active Checkov gate, candidate source/values, disabled controls, finding allowlist or AWS. Four new tests PASS, 118 total Stage 7 local tests. Fresh pinned offline scan must confirm actual exit code, metadata and checksums plus exact finding set and coverage; bug remains open pending owner retest. All 14 finding dispositions and Stage 6/7 formal signoffs remain pending.


## Fresh Checkov report retest and uncovered-address review

Owner actual pinned retest at 0d46a97: 71 archive checksums and exact schema draft SHA256 PASS; Checkov 3.4.16 21 passed/14 exact findings, zero skipped or parsing errors; recognized exactly one CKV_AWS_41 aws.default provider alias; reported checks for 12/20 candidate addresses, eight unreported; report collection successful. Private directory stage7-draft-checkov-yv_geuid. No AWS, Terraform plan/apply or active configuration changes. CI 52308976044 passed. BUG-035 CLOSED within tested verifier-label scope; does not resolve any finding. 35/35 recorded bugs resolved within tested scope, separate client timeout observation unclassified. Fresh saved metadata/checksum replay is a distinct archival check.

Independent eight-address source coverage review prepared: check the four fresh raw/result/stderr/metadata manifest entries, regenerate exact schema/HCL hashes, replay actual scanner exit and all 14 findings, exact 12/20 coverage and one provider alias; inspect eight unreported addresses (exact budget charge filter/thresholds/unset inputs, dashboard metric scope, disabled event rule, exact target, exact log-write policy, candidate SSE-S3 not KMS, versioning and exact unsubscribed email). No actual scan, Docker, Terraform/AWS calls or file mutations. Explicitly not a Checkov finding closure, effective policy verification, budget coverage/enforcement, active configuration, or formal acceptance. Six additional unit tests PASS (124 local Stage 7 total); owner archive/source review pending.
