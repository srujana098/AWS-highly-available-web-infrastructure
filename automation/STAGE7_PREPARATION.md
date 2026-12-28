# Stage 7 — Monitoring, events, audit and budgets

## Parallel offline preparation (owner requested while Stage 6 billing refresh is pending)

Stage 6 remains technically passed but formally unaccepted (0/10 Stage 6 signoffs, 60/100 cumulative). The owner requested to start Stage 7 rather than waste the waiting period. To preserve the mandatory acceptance rule, begin only offline preparation and scope review. This is not a waiver of Stage 6 scope/cost/final approval or authorization for an AWS mutation, billable monitoring feature, notification, release or new workload. Stage 7 formal signoffs remain 0/10.

| Step | Scope | Evidence/acceptance criteria | Status |
|---|---|---|---|
| 7.1 | Saved baseline inventory | Recheck Stage 6 archive manifest; expected 63 no-op resources, zero drift, exact ECS identity and Container Insights; count existing managed monitoring objects without assuming missing types are absent in AWS | Offline script authored and 13 synthetic tests PASS; owner archive run pending |
| 7.2 | Current monitoring discovery | After live-read gate, exact Project 1 cluster/service/target/log identities, recent metrics and log samples, no broad data collection; distinguish missing data from failure | Pending |
| 7.3 | Alarm and dashboard design | Review existing autoscaling alarms first; propose only necessary scoped operational alarms and dashboard, explicit dimensions, thresholds, missing data and cost estimates; no production alert mutation | Pending |
| 7.4 | SNS notifications | Dedicated project topic, reviewed policy, owner-approved subscription/recipient, confirmation and one bounded delivery test only after approval | Pending |
| 7.5 | EventBridge | Exact Project 1 service or cluster event scope, negative pattern tests for unrelated projects, scoped target; no account-wide rule | Pending |
| 7.6 | CloudTrail | Review existing trails and scope/cost first; avoid duplicate or account-wide modifications; optional tightly scoped S3 data events and access-log evidence, with explicit cost approval; no audit logging loops | Pending |
| 7.7 | Budget | Reconcile project tag and usage, forecast recurring costs, propose suitable notification thresholds; alert is not a spending cap; no automatic stop/remediation | Pending |
| 7.8 | Plan review | Only approved monitoring changes, no deletes/replacements, no changes to Project 2, no new permissions beyond required scope, state backup and reviewed cost ceiling | Pending |
| 7.9 | Controlled verification | Owner-approved apply and bounded metrics/alarm/event/notification evidence; verify website, security, scaling, no drift, preserve original main and Project 2 | Pending |
| 7.10 | Formal acceptance | Requirements, configuration, dependencies, functionality, negative testing, security, reliability, cost, regression and final acceptance all explicitly evidenced or approved scoped residual limitations | Pending |

## First offline checkpoint

Run the helper against the private Stage 6 final-audit directory. The archive checksum manifest protects against accidental changes but is not independent cryptographic attestation. Counts cover only managed resources in the saved workload plan, not automatically generated or out-of-state resources. No AWS CLI, Terraform invocation, network call, disk write or raw evidence disclosure. Existing private evidence stays local. The helper cannot validate live metrics, real SNS delivery, CloudTrail records or project costs.

## Cost and isolation guardrails

The owner has an INR 500 project target; account-wide Dec 24–28 estimated cost before credits is USD 9.40, not the actual Project 1 cost. VPC endpoint and IPv4 charges continue while provisioned. Avoid new recurring usage while awaiting attribution. Before any new resource, review existing and proposed cost plus scope and rollback. Do not alter/delete existing endpoints, change account-wide audit services, configure notification recipients, or start a second project without approval. Stage 6 formal acceptance and explicit Stage 7 deployment approval remain necessary before live implementation.

Official references for the design review: [ECS EventBridge event types](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-ecs.html), [Container Insights lifecycle events](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/container-insights-ECS-lifecycle-events.html), [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/), [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html).
