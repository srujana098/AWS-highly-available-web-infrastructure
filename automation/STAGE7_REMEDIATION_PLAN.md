# Stage 7 remediation — January 2, 2027 IST

Owner rejected conditional Stage 7 closure: fix all remaining listed Stage 7 limitations before formal acceptance. No new exception, skipped finding, broader AWS mutation, new cost allowance, or Project 2 change is implied. Existing Stage 6 conditional dispositions remain tracked and must not be represented as clean scans. Stage 7 formal acceptance remains 0/10 and overall 70/100.

## Verified baseline

Latest historical regression: 90 managed workload resources, two approved-image healthy tasks in two AZs, scaling, three enabled OK alarms, WAF, REJECT flow logging, HTTPS. EventBridge is enabled, exact synthetic delivery verified; no induced real ECS deployment failure. CloudTrail logging enabled; three encrypted files with nine unique real data events matched both approved bucket scopes. Protected state version unchanged at regression. Current state and current billing not yet reverified.

## Required remediation order

| Work | Required outcome / guard |
|---|---|
| CI history | Exact two newly established public Git object IDs (not secrets), plus original public source checksum, are the only Gitleaks fingerprint exceptions. Full history scanner remains active. Checkov and Prowler not weakened. |
| Fresh billing | One bounded Cost Explorer group-by-Project query for Jan 1 UTC excluding credits/refunds, live exact budget and four configured subscribers, regional detector metadata and cluster scope. Preserve only sanitized totals/statuses. Current billing is asynchronous, incomplete/estimated; actual email receipt requires owner evidence, not an SNS-only test. Never spend deliberately to force a threshold. |
| Deployment-event logs | Retention 365 days (CKV_AWS_338), exact existing encrypted log group; preserve existing log delivery. |
| VPC logging | Add exact ACCEPT coverage alongside existing REJECT flow log; verify delivery, storage/retention and cost before declaring both covered. |
| CloudTrail | Add multi-region scope (CKV_AWS_67), encrypted CloudWatch log integration (CKV2_AWS_10), SNS delivery notification (CKV_AWS_252), exact sink notification (CKV2_AWS_62), access logging (CKV_AWS_18) and approved cross-region replication (CKV_AWS_144). Preserve two exact data-event source scopes without broad management-event activation, unrelated bucket selectors or audit loops. Check encrypted real delivery and no-op. |
| Bootstrap audit sink | CKV2_AWS_62 notifications, CKV_AWS_144 replication and CKV_AWS_145 encryption. Native S3 server-access-log destination requires compatible SSE-S3; switching it blindly to SSE-KMS risks breaking current delivery. Evaluate KMS-capable CloudWatch Logs S3 access log delivery and migration, with proof of new delivery before altering the old native sink. No destructive change or old log deletion. |
| Runtime detection | GuardDuty foundational detector observes regional account activity; selective ECS Fargate monitoring requires explicit scope, cost review and exact Project 1 tag/configuration (no account-wide automated agent enrollment). Application deployment/replacement requires separately approved controlled rollout and sidecar-aware health checks; do not assume existing tasks gain an agent. |
| Final | Verify scanner deltas, no unexpected resource changes, actual delivery/health, budget scope and owner receipt; retest Stage 6 outstanding conditional audit findings and document their disposition separately. Do not assert 100% or formal Stage 7 closure before evidence. |

All plan/apply changes will use exact saved-plan approval, pinned provider, protected state, separate source reconciliation and final no-op. New recurring or cross-region costs require explicit review and consent. No new paid resources or AWS writes in this preparation. Deadline desired EOD January 2 IST; delayed AWS billing or log delivery can prevent evidence-based acceptance regardless of urgency.

AWS references for design constraints:
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-server-access-logging.html
- https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring-ecs-fargate.html
- https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/ce-what-is.html
- https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/
- https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html

## Current prepared step

`stage7-remediation-discovery.py` first verifies the full offline historical archive chain and exact Terraform source baseline. Only after fresh interactive approval, checks exact state HEAD before/after, exact original operator, budget configuration/subscribers, ECS cluster tags, regional GuardDuty detector metadata and one Cost Explorer request. No account identifiers, unrelated tag groups, raw billing or email data persisted. No Terraform operations, state downloads, new service, deployment, AWS writes, or acceptance. One permanent attempt marker. The prior 4,000 INR estimate remains an estimate, not hard cap or confirmed actual spend; one CE read at listed USD 0.01 rate. January 2 IST read-only approval expires at midnight or one hour after approval, whichever occurs first.

629 Python unit tests passed locally (including six new focused tests); actual CI, private offline archive and AWS discovery pending.

## January 2 IST — interrupted GuardDuty lookup, scoped diagnosis prepared

Owner terminal at 07ed36e verified 862 checksummed files; exact budget/subscriber and ECS cluster checks preceded failure of ListDetectors. The original read stderr was not retained, so no root cause established: do not infer missing permissions or a missing detector. No AWS mutations, cost query, or final state check occurred. Preserve interrupted archive and its marker. CI run 53260157432: Gitleaks fixed (PASS), formatting, guards, Hadolint, Zizmor, image build/smoke and Trivy PASS; both Checkov gates still FAIL. No new Checkov allowances. Prepared separately authorized recovery pinned to exact failed archive, same historical evidence/current source, original budget and cluster summaries, protected state metadata before/after; at most six direct reads (one fresh GuardDuty lookup, optional exact detector metadata, one not-yet-executed CE query, identity and two state HEADs). Fixed allowlisted error category only; no raw AWS stderr or private identifiers; cost read can proceed independently after GuardDuty permission/lookup failure. No IAM changes, new service or other AWS write. Actual discovery/recovery pending, no Stage 7 signoff. 631 local Python tests PASS.

## January 2 IST — bounded recovery and first retention remediation preview

Owner output at b57710e, private recovery stage7-remediation-recovery-ndssq7fv: protected state unchanged, no AWS writes, original 862 files verified. Jan 1 UTC cost sample estimated before credit/refund: account USD 1.6995499864, Project 1 tagged USD 1.320076514, untagged USD 0.1101160032; not current final invoice, no verified remaining INR headroom. Budget four configured notifications state OK, actual USD 1.32, forecast unavailable, email receipt not proven. ECS cluster active with GuardDutyManaged tag absent; second GuardDuty read failed with OTHER_AWS_READ_ERROR, exact reason still unknown, no runtime security claim. No third automatic retry. Continue independent retention remediation: existing encrypted /aws/events/project1-deployment-failures log group only, 7 to 365 days, one exact update and 89 no-ops, no create/delete/replace. Plan-only with separate terminal consent for four direct reads, two protected state pulls, pinned provider refresh/temporary lock; private candidate source and saved plan, no live change, no new recurring cost authorization. Longer retained logs can increase storage cost when later enabled; separate review/apply required. 634 local Python tests PASS, actual plan pending. Checkov and GuardDuty remain open; Stage 7 formal 0/10, overall 70/100. No Project 2 changes.

## January 2 IST — exact 365-day retention preview PASS, saved-plan apply prepared

Owner output at a900ad9, evidence stage7-deployment-retention-plan-wfwfsyb4: preview exact one existing log group retention 7 to 365 days, 89 no-ops, zero creates/deletes/replacements, current stored bytes 0, protected state unchanged. No setting applied. Prepare one separately interactive approved exact saved-plan apply (original 60-minute freshness with ten minutes remaining before starting, no replan); verify original complete manifest, saved binary and private candidate, live 7-day encrypted group with unchanged stored bytes zero, two state pulls, six direct metadata reads, protected old state version, all 90 identities and exact 365-day group state/live response after apply. Future storage may increase charges; same INR 4,000 estimated allowance, not a cap or new allowance, actual current headroom unknown. Permanent attempt marker; never reapply if uncertain. Tracked source remains seven days until separate exact reconciliation; no other Terraform operation, forced deployment or Project 2. 637 local Python tests PASS. Actual apply, source reconciliation, final no-op, scanner fixes and formal acceptance pending.
