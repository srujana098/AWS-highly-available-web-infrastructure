# Stage 7.3 — Project 1 monitoring design candidate (not deployed)

## Existing evidence
Stage 7.2 owner run at 3ffda52: two current healthy service targets, Container Insights enabled, all four metrics returned 12 samples with recent timestamps, three exact log groups and recent application stream metadata, 14 read calls, no AWS changes. Generated scaling alarms were reported as ALARM and OK without their directional identity. The current diagnosis cannot assume which alarm is active. Terraform target tracking policy has CPU target 50%, minimum two and maximum four tasks. AWS manages the high/low scaling alarms; do not edit, delete, or duplicate those alarms. The five-read opt-in helper checks the exact live scaling target/policy, classifies high/low direction and current task capacity, and stops on mismatched details or unresolved states. No state override. Even a low alarm at minimum is a sampled capacity explanation, not an unconditional health guarantee.

## First alarm review result

Owner alarm review at 662dadf stopped with `Generated alarm action differs or disabled`: current account, scaling target/policy and exact alarm metric guards preceded the action check, but which alarm and which action field differed was not printed. Cause unclassified; do not assume damaged scaling or a verifier-only mismatch. No AWS mutation. Diagnostic retest retains a fail-closed action gate, keeps exact action ARNs private, reports enabled flag, count and exact policy/resource/account comparisons for each alarm, and blocks on disabled, missing, additional or nonmatching actions. Three added synthetic cases passed (33 Stage 7 tests total); actual diagnostic and CI pending. No formal acceptance or new monitoring resources.

## Second diagnostic and exact ARN replay

Owner diagnostic at 34812c9: high alarm OK at 50%, low alarm ALARM at 45%, both enabled with one action each, account/region/autoscaling service/project resource all matched; exact policy ARN and literal terminal policy-name comparison did not match. Desired/running 2/2 at minimum; private evidence stage7-scaling-alarms-zo42vzp5; five reads, no mutation. Published ECS examples show target tracking action ARNs may append :createdBy/<UUID> to the base ARN (https://stackoverflow.com/questions/67335419/cloudformation-ecs-fargate-autoscaling-target-tracking-1-custom-alarm-in-1-minu); official AWS service-managed policy example documents that shape for Keyspaces (https://docs.aws.amazon.com/aws-managed-policy/latest/reference/KeyspacesReplicationServiceRolePolicy.html), not definitive proof for this ECS instance. Added exact full base ARN comparison allowing only one trailing createdBy UUID, with malformed suffix, other base ID, extra, disabled or missing action still rejected. Offline replay of the existing diagnostic must confirm both exact bases; no additional AWS calls needed. Five added tests PASS (38 Stage 7 total); CI and owner archived reconciliation pending; do not claim closure yet.

## Candidate operational monitoring (requires owner/cost review, not implemented)
A small incremental design rather than many redundant alarms. Existing target tracking controls scaling; the proposed operational alarms only notify, later through an exact project SNS topic subject to owner approval. The values below are proposed, not production-approved thresholds.

| Proposed alarm | Exact metric and scope | Evaluation | Missing data | Intent |
|---|---|---|---|---|
| Healthy target count | AWS/ApplicationELB HealthyHostCount with exact LoadBalancer and TargetGroup dimensions from Project 1 archive, Minimum | below 2, 2 of 3 one-minute periods | breaching | Alert when the expected minimum redundancy is unavailable, including no datapoints; investigate deploy/metric delays |
| High memory | AWS/ECS MemoryUtilization with project cluster and service dimensions, Average | at least 80%, 3 of 3 five-minute periods | missing | Alert on sustained memory pressure; distinguish insufficient data |
| Target errors | AWS/ApplicationELB HTTPCode_Target_5XX_Count with same project LB/target group dimensions, Sum | at least 5, 2 of 3 five-minute periods | notBreaching | Alert on repeated target HTTP errors; sparse no-error data is not equivalent to website health |

One proposed dashboard: CPU (existing scaling metric), memory, RunningTaskCount, HealthyHostCount, target 5xx and load-balancer-generated 5xx (separate metrics), with correct project resource dimensions. Dashboard is visibility, not a website uptime guarantee. No custom metric, anomaly detection, high-resolution alarm, automatic remediation or unnecessary duplicate CPU alarm proposed. Exact names, policies, retention and an independent test schedule remain to be reviewed.

## Cost
AWS documentation lists standard resolution alarms at illustrative USD 0.10 per alarm metric per month and CloudWatch dashboards at USD 3.00 per dashboard per month beyond applicable allowances. Three single-metric alarms plus one dashboard therefore give a planning figure of USD 3.30/month if the published example rate applies and no applicable allowance remains. Does not include SNS, API, logs, data, taxes, existing alarm/metrics charges, or any other service. Verify account eligibility and regional pricing, project gross usage, and owner budget approval before creating anything. No cost gate waiver.

## Evidence required for approval
- Exact existing scaling alarm map, action targets and live desired/running capacity; no modifications to AWS-managed alarms.
- Review proposed metric scopes and missing-data handling; confirm thresholds/cost with owner.
- Offline tests of threshold and identity guards; any live functional alert tests later require bounded approval, cleanup and health/drift regression.
- Stage 6 formal acceptance remains required before Stage 7 live implementation. Stage 7.3 design readiness does not equal live functionality or any formal signoff.

References: [AWS managed target-tracking alarms](https://docs.aws.amazon.com/autoscaling/application/userguide/target-tracking-scaling-policy-overview.html); [ECS metrics](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/available-metrics.html); [load-balancer metrics](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-metrics.html); [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/); [AWS published example pricing](https://docs.aws.amazon.com/solutions/latest/automated-security-response-on-aws/cost.html).

## Owner archive reconciliation outcome

Owner archive replay at 06c66d9: both generated alarm actions matched the exact full policy ARN base with one createdBy UUID suffix; enabled single action per alarm. Archived high=OK, low=ALARM with 2/2 running/desired at the minimum of 2. BUG-034 (verifier exact-string mismatch, not AWS configuration fault) CLOSED within the verified archived scope. No additional AWS requests, mutations or claims of current health. Proposed alarm/dashboard thresholds, cost and approval remain pending.

See [SNS and EventBridge candidate](STAGE7_ALERT_EVENT_DESIGN.md) for offline preparation of Steps 7.4–7.5.

## Dependency-independent Terraform draft step (7.3b)

Stage 7.3b independent real Terraform monitoring draft prepared (outside active workload): three exact project alarms with approved-design-candidate thresholds/dimensions and disabled actions referencing only candidate SNS ARN, one six-widget dashboard, no duplicate CPU scaling alarm. Builds Terraform JSON from private archive in temporary local directory, pinned Terraform >=1.17.2,<1.18.0 and AWS 6.75.0, copy existing lock, explicit local filesystem mirror only and no inherited AWS credentials/CLI flags, terraform version/init -backend=false -lockfile=readonly/validate -json only. No remote state, plan, apply, active workload file changes or registry fallback; validate schema without deploying. Removes temporary configuration, private logs/results/checksums retained; warnings separately reported. Eight new local unit tests PASS (94 Stage 7 total), mocked subprocess only locally; actual owner Terraform schema validation pending. Cost, alarm activation, SNS encryption/recipient, name collisions, policy, actual config/plan and delivery remain pending.

Native provider validation checks schema/internal consistency, not real metric existence, alarm delivery or runtime AWS permission. Dashboard CPU widget only; no CPU alarm duplicate. Candidate names/disabled actions and dashboard lacking tag support need deployment/cost review. [Terraform validate reference](https://developer.hashicorp.com/terraform/cli/commands/validate); [filesystem mirror reference](https://developer.hashicorp.com/terraform/cli/commands/providers/mirror).

## Actual owner 7.3b schema result

Owner run at c35a439: 71 Stage 6 archive checksums; three alarms, one six-widget dashboard, disabled actions; actual isolated Terraform 1.17.2/AWS 6.75.0 schema validation PASS with zero warnings. Private evidence stage7-monitoring-draft-_n6vttg6. No actual plan, apply, active configuration or AWS changes.
