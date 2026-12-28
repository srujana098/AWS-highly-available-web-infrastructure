# Stage 7 — Monitoring, events, audit and budgets

## Parallel offline preparation (owner requested while Stage 6 billing refresh is pending)

Stage 6 remains technically passed but formally unaccepted (0/10 Stage 6 signoffs, 60/100 cumulative). The owner requested to start Stage 7 rather than waste the waiting period. To preserve the mandatory acceptance rule, begin only offline preparation and scope review. This is not a waiver of Stage 6 scope/cost/final approval or authorization for an AWS mutation, billable monitoring feature, notification, release or new workload. Stage 7 formal signoffs remain 0/10.

| Step | Scope | Evidence/acceptance criteria | Status |
|---|---|---|---|
| 7.1 | Saved baseline inventory | Recheck Stage 6 archive manifest; expected 63 no-op resources, zero drift, exact ECS identity and Container Insights; count existing managed monitoring objects without assuming missing types are absent in AWS | PASS (offline only); owner verified 71 checksums at 6bbd9af; 63 no-op, zero drift, exact identity and Container Insights/log group |
| 7.2 | Current monitoring discovery | After separate owner consent, exact Project 1 cluster/service/target/log identities, generated scaling-alarm states and recent metric/log-stream metadata without collecting log contents; distinguish missing data from failure | PASS within bounded discovery scope: owner run at 3ffda52, two healthy targets, four recent 12-sample metrics, three log groups, recent app-log metadata; generated CPU low ALARM at min 2; high OK (subsequent archived reconciliation) |
| 7.3 | Alarm and dashboard design | Review existing autoscaling alarms first; propose only necessary scoped operational alarms and dashboard, explicit dimensions, thresholds, missing data and cost estimates; no production alert mutation | [Candidate design](STAGE7_MONITORING_DESIGN.md) drafted; 9 synthetic classification tests PASS; existing archived alarm action reconciliation PASS at 06c66d9; candidate and owner/cost review remain pending |
| 7.4 | SNS notifications | Dedicated project topic, reviewed policy, owner-approved subscription/recipient, confirmation and one bounded delivery test only after approval | [Offline candidate](STAGE7_ALERT_EVENT_DESIGN.md) verified on owner archive at b68e660; no subscription or delivery | 
| 7.5 | EventBridge | Exact Project 1 service or cluster event scope, negative pattern tests for unrelated projects, scoped target; no account-wide rule | [Offline candidate](STAGE7_ALERT_EVENT_DESIGN.md) owner archive at b68e660: one match and seven rejections PASS; no native AWS test | 
| 7.6 | CloudTrail | Review existing trails and scope/cost first; avoid duplicate or account-wide modifications; optional tightly scoped S3 data events and access-log evidence, with explicit cost approval; no audit logging loops | [7.6a bounded metadata review](STAGE7_CLOUDTRAIL_REVIEW.md) PASS: zero associated trails in us-east-1 (sampled metadata only); 7.6b owner offline two-bucket scope PASS; live logging and cost approval pending |
| 7.7 | Budget | Reconcile project tag and usage, forecast recurring costs, propose suitable notification thresholds; alert is not a spending cap; no automatic stop/remediation | [7.7a metadata discovery](STAGE7_BUDGET_REVIEW.md) PASS within metadata-only scope: two existing monthly budgets; scope and costs pending |
| 7.8 | Plan review | Only approved monitoring changes, no deletes/replacements, no changes to Project 2, no new permissions beyond required scope, state backup and reviewed cost ceiling | [7.8a synthetic action-shape rehearsal](STAGE7_IMPLEMENTATION_REHEARSAL.md) prepared; actual plan blocked |
| 7.9 | Controlled verification | Owner-approved apply and bounded metrics/alarm/event/notification evidence; verify website, security, scaling, no drift, preserve original main and Project 2 | Pending |
| 7.10 | Formal acceptance | Requirements, configuration, dependencies, functionality, negative testing, security, reliability, cost, regression and final acceptance all explicitly evidenced or approved scoped residual limitations | Pending |

## First offline checkpoint

Run the helper against the private Stage 6 final-audit directory. The archive checksum manifest protects against accidental changes but is not independent cryptographic attestation. Counts cover only managed resources in the saved workload plan, not automatically generated or out-of-state resources. No AWS CLI, Terraform invocation, network call, disk write or raw evidence disclosure. Existing private evidence stays local. The helper cannot validate live metrics, real SNS delivery, CloudTrail records or project costs.

## Stage 7.1 actual archived baseline

Owner terminal output at 6bbd9af: 71 archived checksums verified, 63 unique managed no-op resources, zero drift, ECS identity and Container Insights/app log group PASS. Archived workload plan counts: three log groups, two autoscaling targets/policies combined (one each per prior live evidence), zero separately managed CloudWatch alarms/dashboards, EventBridge rules/targets, SNS topics/subscriptions, CloudTrail trails and AWS Budgets. Zero is not evidence of account-wide absence; autoscaling-generated alarms may exist outside Terraform. No AWS calls or changes. This passes one offline checkpoint, not formal stage acceptance.

## Stage 7.2 separate live-read gate

`verify/stage7-monitoring-read.py` checks the same archive, derives the exact project cluster, service, LB, target group and three log groups, and requires explicit terminal owner consent `READ-STAGE7` before AWS access. Up to 14 API reads, one attempt each: identity, ECS cluster/service, target health, exact autoscaling policy and its two generated alarms, four 5-minute metric series over a bounded hour, three exact log-group retention checks and up to five application log-stream metadata records. No log payloads, Cost Explorer API calls, account-wide scan, new monitoring, notifications, service deployments or write operations. API reads may be metered. The private result summarizes recent metric samples and log metadata; it is not proof that every alarm delivered or log content was correct. Missing data means review required. Stage 6 formal approval is still required for live implementation, separately from consent for reads; Stage 7 formal signoffs remain 0/10.

## Stage 7.2 actual live-read result and next checkpoint

Owner at 3ffda52 ran the expressly consented 14 calls and no AWS changes. Exact service/two healthy targets, Container Insights, CPU/memory/running tasks/healthy targets each 12 recent samples, three log groups and recent application stream metadata passed. Private evidence stage7-monitoring-read-2pg8ixgj. Generated alarms ALARM and OK were discovered but their direction was not identified in the summary. Do not treat this discovery as proof all alarms are healthy. Stage 7.3 has an opt-in five-call read-only classifier, no state changes and a [draft design](STAGE7_MONITORING_DESIGN.md); actual classification and approval pending.

## Stage 7.3 first read stopped at safety guard

Owner alarm review at 662dadf stopped with `Generated alarm action differs or disabled`: current account, scaling target/policy and exact alarm metric guards preceded the action check, but which alarm and which action field differed was not printed. Cause unclassified; do not assume damaged scaling or a verifier-only mismatch. No AWS mutation. Diagnostic retest retains a fail-closed action gate, keeps exact action ARNs private, reports enabled flag, count and exact policy/resource/account comparisons for each alarm, and blocks on disabled, missing, additional or nonmatching actions. Three added synthetic cases passed (33 Stage 7 tests total); actual diagnostic and CI pending. No formal acceptance or new monitoring resources.

## Stage 7.3 second diagnostic and archive replay gate

Owner diagnostic at 34812c9: high alarm OK at 50%, low alarm ALARM at 45%, both enabled with one action each, account/region/autoscaling service/project resource all matched; exact policy ARN and literal terminal policy-name comparison did not match. Desired/running 2/2 at minimum; private evidence stage7-scaling-alarms-zo42vzp5; five reads, no mutation. Published ECS examples show target tracking action ARNs may append :createdBy/<UUID> to the base ARN (https://stackoverflow.com/questions/67335419/cloudformation-ecs-fargate-autoscaling-target-tracking-1-custom-alarm-in-1-minu); official AWS service-managed policy example documents that shape for Keyspaces (https://docs.aws.amazon.com/aws-managed-policy/latest/reference/KeyspacesReplicationServiceRolePolicy.html), not definitive proof for this ECS instance. Added exact full base ARN comparison allowing only one trailing createdBy UUID, with malformed suffix, other base ID, extra, disabled or missing action still rejected. Offline replay of the existing diagnostic must confirm both exact bases; no additional AWS calls needed. Five added tests PASS (38 Stage 7 total); CI and owner archived reconciliation pending; do not claim closure yet.

## Cost and isolation guardrails

The owner has an INR 500 project target; account-wide Dec 24–28 estimated cost before credits is USD 9.40, not the actual Project 1 cost. VPC endpoint and IPv4 charges continue while provisioned. Avoid new recurring usage while awaiting attribution. Before any new resource, review existing and proposed cost plus scope and rollback. Do not alter/delete existing endpoints, change account-wide audit services, configure notification recipients, or start a second project without approval. Stage 6 formal acceptance and explicit Stage 7 deployment approval remain necessary before live implementation.

Official references for the design review: [ECS EventBridge event types](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-ecs.html), [Container Insights lifecycle events](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/container-insights-ECS-lifecycle-events.html), [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/), [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html).

## Stage 7.3 owner archive reconciliation

Owner archive replay at 06c66d9: both generated alarm actions matched the exact full policy ARN base with one createdBy UUID suffix; enabled single action per alarm. Archived high=OK, low=ALARM with 2/2 running/desired at the minimum of 2. BUG-034 (verifier exact-string mismatch, not AWS configuration fault) CLOSED within the verified archived scope. No additional AWS requests, mutations or claims of current health. Proposed alarm/dashboard thresholds, cost and approval remain pending.

## Stage 7.4–7.5 offline candidate

[Design notes](STAGE7_ALERT_EVENT_DESIGN.md) and a private archive-based verifier specify one dedicated SNS topic, three exact CloudWatch alarm sources, one exact project ECS deployment-failure pattern and one log group target. Eight new local unit tests PASS (46 Stage 7 tests total); native AWS pattern/policy/delivery testing, owner archive run, encryption, permissions, cost and recipient approval remain pending. No new AWS resources or notifications.

## Stage 7.4–7.5 owner result

Owner run at b68e660: 71 archive checksums, exact SNS topic/three alarm source ARNs and source account, exact ECS event pattern, one expected match and seven expected rejections, one scoped log target PASS. No AWS calls, writes, notifications or mutations. Offline design verification only; actual native event match, policies/encryption, approvals, cost and delivery remain open.

## Stage 7.6a next gate

Stage 7.6a [CloudTrail review](STAGE7_CLOUDTRAIL_REVIEW.md) prepared: validates exact archived workload log bucket scope, then at most two consented reads (STS identity and regional DescribeTrails including shadows), metadata counts only, no event contents, no log delivery or data-event coverage claim. Eight new tests PASS (54 Stage 7 total); [CI 52292773167](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52292773167) passed on 8a8bcffa. Owner actual consented read, exact state-bucket scope, existing trail status/selectors as applicable, cost and approval pending.

## Stage 7.6a owner result and 7.6b next gate

Owner actual discovery at 94dc6e8: 71 Stage 6 archive checksums and exact workload log-bucket scope PASS; two explicitly consented reads, zero trails associated with us-east-1 including shadows (all projected counts zero), private evidence stage7-cloudtrail-discovery-acawf42h. No AWS mutations. This does not prove global trail absence, event-data-store absence or object access coverage.

Stage 7.6b [offline two-bucket scope](STAGE7_CLOUDTRAIL_REVIEW.md) prepared: recheck the historical bootstrap state against its archived checksum, exactly eight managed bootstrap resource types and project tags/bucket references, compare the local configured workload backend bucket/region/key/encrypt/use_lockfile, confirm the saved two-read trail summary checksum, and construct a literal S3 object data selector for exactly the two bucket-ARN prefixes with trailing slash. Two positive and seven negative synthetic fixtures; eight added local tests PASS (62 Stage 7 total). No AWS or Terraform invocations, disk writes, bucket identifiers printed or notifications from the helper. Actual owner private archive run, fresh live scope review, separate log-delivery bucket/policy design, costs and owner approval still pending.

## Stage 7.6b actual owner result and 7.7a next gate

Owner run at 24925af: 71 Stage 6 checksums, archived bootstrap checksum/eight resource types/tags, local workload backend bucket/region/key/encryption/lock, private trail-discovery checksum and sampled zero associated trails all PASS. Two exact bucket prefix candidate with two positive and seven negative literal-selector fixtures PASS. No AWS calls, Terraform operations, writes or data events. Stage 7.6b offline scope verified; dedicated delivery bucket/policy, fresh live ownership/scope, cost approval and real logging delivery remain pending.

Stage 7.7a [budget review](STAGE7_BUDGET_REVIEW.md) prepared: at most two separately consented reads (exact account identity and one up-to-20-record Budgets metadata page with filter expression), aggregate counts only, fail closed on pagination, no Cost Explorer API or mutation. Eight new local synthetic tests PASS (70 Stage 7 total). One monthly exact-tag before-credit notification-only budget candidate; INR 500 target lifetime tracking, monthly period/currency, exact tag propagation/untagged usage, existing budget scope, approvals and actual delivery pending. No duplicate budget, automatic action or reports authorized.

## Stage 7.7a actual owner result and 7.8a next gate

Owner run at c031607: 71 Stage 6 archive checksums and expected account guard PASS; two authorized AWS reads, complete metadata page of two monthly cost budgets, zero exact candidate-name matches and zero exact project-tag references, two budgets with no visible filter. Private evidence stage7-budget-discovery-_a32dz94. No AWS mutations or Cost Explorer API use. Existing budget scope remains unverified, tag availability and project cost still pending; preserve both existing budgets.

Stage 7.8a [offline implementation rehearsal](STAGE7_IMPLEMENTATION_REHEARSAL.md) prepared: 63 archived no-op resources plus 20 hypothetical candidate create addresses (7 monitoring/SNS, 4 events, 8 CloudTrail/delivery-bucket controls, 1 budget), exact action-shape isolation and nine unsafe synthetic rejections. Eight added local tests PASS (78 Stage 7 total); [CI 52296278570](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52296278570) passed on b5c4da1. Owner private archive run pending. This is not a real Terraform plan, config/permission validation, price forecast or apply authorization. Draft inventory may change after encryption, budget and remaining approvals; actual plan/apply/function tests remain blocked.
