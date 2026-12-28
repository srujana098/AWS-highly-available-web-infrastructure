# Stage 7.8 — Implementation action-shape rehearsal, NOT a real Terraform plan

## Status and proposal

Stage 6 remains formally unaccepted (actual project costs/tag, scoped Prowler review, formal signoff). Stage 7.1–7.7a preparation/targeted evidence passed within their documented scopes; no new AWS resources created by Stage 7. Budget discovery owner run at c031607: two sampled monthly cost budgets in complete page, no exact proposed name or exact tag reference and neither had a visible filter. Existing budget scope is not verified; preserve both. No current cost or alert delivery conclusion.

The following candidate resource-address inventory is for a hypothetical combined first implementation, not a final design, approved Terraform config, saved plan or spending authorization. Addresses selected for this proposal only. Existing workload plan has 63 managed no-op resources; bootstrap resources are separate and must stay unchanged. If design changes (e.g. encryption key, staged application, existing budget reuse), revise the expected inventory and cost/approval gate before performing an actual plan.

| Proposed group | Terraform objects | Count |
|---|---|---:|
| CloudWatch + SNS | Three metric alarms, one dashboard, one SNS topic, one topic policy, one email subscription | 7 |
| Event capture | One EventBridge rule, one destination log group, one scoped log resource policy, one event target | 4 |
| Object audit | One separate CloudTrail destination S3 bucket plus six bucket controls (public access, ownership, SSE-S3, versioning, lifecycle, policy), one data-event trail | 8 |
| Cost alert | One exact Project tag, before-credit monthly budget, with embedded notifications | 1 |
| Total | Conditional proposed resource objects (not service count) | 20 |

The actual resource count may change on approval; no new KMS key or recipient assumed approved. Separate CloudTrail delivery bucket must not be either monitored bucket. Propose single-region, data-events-only trail, log-file validation enabled and distinct private, encrypted, versioned delivery bucket with explicit owner-approved retention and deletion protection. Exact ARN-restricted CloudTrail write/ACL permissions required; current CloudWatch/SNS encryption policy, event-log policy scope and Checkov findings must be independently reviewed. No scanner gate waivers. Existing CPU scaling alarms untouched. Candidate budget name is not a duplicate of the sampled names; existing budget reuse, actual filter scope and name collision must be reviewed live before creation.

## 7.8a local rehearsal

The script `verify/stage7-plan-rehearsal.py` reads/checks the existing private archive, exact stored budget discovery checksum/counts (not actual cost), and constructs in-memory synthetic Terraform-style action records: 63 unchanged resources and 20 placeholder creates. It rejects missing/duplicate/unexpected resources, old-resource updates/deletes/replacements/changed values, candidate updates, moves/deposed/imports, unexpected providers, data-source actions, false completeness, drift, deferred changes or action invocations. The nine example unsafe plan mutations are synthetic. Eight added local unit tests PASS (78 Stage 7 total). This is an action-shape rehearsal, deliberately not an evaluator of new resource arguments or actual Terraform JSON, provider schemas, IAM/KMS policy semantics, real drift, price or deployment readiness. It never invokes Terraform, AWS CLI, network or writes. No live implementation authorized.

## Actual plan gate 7.8b (blocked until prerequisites)

1. Obtain populated Project tag cost evidence plus any untagged/shared cost reconciliation and owner decision on INR 500 budget; accept Stage 6 scoped Prowler limitations and formal acceptance separately.
2. Agree dashboard/alarm thresholds, SNS email and encryption, EventBridge log target and permission constraints, CloudTrail data-event scope/retention/delivery policy and budget period, USD amount and recipient. Check new incremental costs vs existing ongoing service spend; no default spending approval.
3. Only then author final active Terraform for workload, with explicit variable values guarded for exact account/region, project tags and private recipient, and no changes to existing bootstrap or workload resources. Format, validate provider schema, review complete IAM/KMS policies, run the pinned Checkov and CI gates, negative tests and name/ownership/live collision review.
4. Obtain owner consent for actual refresh/plan. Backup and checksum both relevant states privately, compare live baseline drift and exact approved plan addresses/action counts and all configuration values. If change is staged, use a separately approved exact inventory per stage and fresh baseline. No delete, replacement, unexpected updates or unrelated scope. Actual plan must bind reviewed data to saved binary checksums. Independent apply consent only after exact plan, rollback/cleanup and cost review.

## 7.9 controlled verification design (not tested)

- CloudWatch: verify exact dimensions, evaluation periods, thresholds, missing-data disposition, dashboard scope and healthy existing website; verify alarm actions and confirmed SNS email with a bounded test approved by owner. No modification of target-tracking alarms for demonstration.
- EventBridge: run native positive/negative pattern tests, independently verify scoped target permissions and delivered ECS failure-event log if an actual safe scoped failure event occurs. Do not force a failure on the running project just to demonstrate; synthetic pattern tests alone are not proof of live delivery. If safe live delivery cannot be demonstrated, hold/review this criterion explicitly.
- CloudTrail: verify logging status, selectors, separate bucket controls, validation and actual narrowly scoped data event records with approved safe operations. Never overwrite/delete Terraform state for testing; do not print state objects, log contents or credentials. No logging loop.
- Budgets: verify exact filter, approved limit/period and notifications, compare pre-credit versus net and residual untagged/shared consumption. Never intentionally overspend to trigger a warning. Actual delivery evidence/limitation must be tracked explicitly.
- Final: website HTTPS, two healthy tasks, scaling/security/WAF/OIDC policies, original main and Project 2 unchanged, no unauthorized resources or drift; ten categories reviewed and owner acceptance explicitly recorded.

Formal Stage 6 and 7 still 0/10; 60/100 cumulative. No actual plan, apply, costs or notification test claimed from this rehearsal.

## Actual owner offline rehearsal result

Owner run at 3de00ca: 71 Stage 6 archive checksums, exact 63 managed baseline, prior budget metadata checksum/two unclassified monthly budgets, synthetic 63 unchanged + 20 conditional candidate creates (7/4/8/1), zero synthetic drift and all nine unsafe action cases rejected: PASS. No real Terraform plan, AWS calls, writes or apply. Stage 7.8a offline rehearsal verified; actual configuration, policy, freshness, costs, approvals and plan review 7.8b remain blocked. Stage 7.9 controlled verification design recorded but not tested; 7.10 not accepted.

Next gate returns to Stage 6 cost reconciliation. Official user-defined cost allocation tag documentation says reports refresh in up to 24 hours after activation; resource Project activation Dec 28 13:47 IST, so check around Dec 29 13:47 IST if the dropdown is still empty now (not an exact data-delivery guarantee). Backfill cannot assign a tag to previously untagged usage. Reuse existing activated resource tag and successful backfill; no repeated activation, mutation or paid Cost Explorer API. Check Dec 24–28 daily Unblended cost with exact Project=secure-container-infrastructure and Credit/Refund excluded (if Refund not offered, note it is unavailable), grouped by Service, with tax and discount treatment documented. Review untagged/shared usage independently; tagged figures alone are not proof of INR 500 lifetime target compliance. Earlier account-wide $9.40 screenshot was credits excluded, not a project total. Stage 6 scoped Prowler limitation and formal cost/acceptance still open. See https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/activating-tags.html and https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/cost-allocation-backfill.html.

## Actual owner 7.3b result and combined independent draft

Owner run at c35a439: 71 Stage 6 archive checksums; three alarms, one six-widget dashboard, disabled actions; actual isolated Terraform 1.17.2/AWS 6.75.0 schema validation PASS with zero warnings. Private evidence stage7-monitoring-draft-_n6vttg6. No actual plan, apply, active configuration or AWS changes.

Combined isolated draft prepared: 20 conditional resource addresses (7 monitoring/SNS, 4 EventBridge/logs, 8 CloudTrail/delivery-bucket controls, 1 cost budget), matching the prior rehearsal. Seven owner inputs have no defaults (two scoped KMS key ARNs, two private email inputs, separate delivery bucket, retention days, and monthly USD limit). Alarm actions, event rule and trail logging remain disabled in the draft; the budget and subscription are only schema candidates, not safe-to-apply resources. No actual key/bucket/recipient/price selection, live policy compatibility, Checkov gate, name collision, cost attribution, plan or deployment approved. The draft is generated from private archives into a disposable root with a local provider mirror only, not stored as active Terraform. Eight new local tests PASS (102 Stage 7 total); actual owner provider validation pending. Prior Stage 6/7 acceptance and costs remain pending; 60/100 historical formal signoffs.
