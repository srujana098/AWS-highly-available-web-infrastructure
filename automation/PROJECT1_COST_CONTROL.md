# Project 1 — cost-control decision before Stage 6/7 deployment

Date: 2026-12-29 IST. Project: secure-container-infrastructure, us-east-1. Owner limit: INR 1,000 total including previously incurred cost. Project 2 and the main branch are excluded. This is a source-based decision worksheet: no AWS API, deployment, configuration mutation, account discovery or new formal stage signoff.

## Existing architecture and recurring cost

Verified committed workload source on the feature branch:
- [endpoints.tf](terraform/workload/endpoints.tf): three interface endpoints (ECR API, ECR Docker registry, CloudWatch Logs), each in both private AZ subnets; one S3 gateway endpoint. No NAT gateway.
- [network.tf](terraform/workload/network.tf) and [security.tf](terraform/workload/security.tf): private task subnets have no internet default route; task egress explicitly permits endpoint security group and S3 prefix list. The interface endpoints provide required image authentication/pull/logging connectivity, not idle optional resources.
- [service.tf](terraform/workload/service.tf): two private Fargate tasks (public IP disabled), public ALB in two AZs, HTTPS and HTTP redirect; ALB deletion protection enabled.
- [ecs.tf](terraform/workload/ecs.tf): Linux x86 Fargate 0.25 vCPU, 0.5 GB RAM per task; Container Insights enabled.
- [scaling.tf](terraform/workload/scaling.tf): min 2/max 4, CPU target tracking; desired count is ignored by Terraform because scaling owns it.
- [waf.tf](terraform/workload/waf.tf): one regional ACL with two standard AWS managed rule groups.

Illustrative gross on-demand pricing in N. Virginia for December 2026, before credits, discounts, tax, storage, traffic, LCU, endpoint bytes, logs, alarms, requests, key charges and any other usage. Not a billing forecast, live inventory, quote, or hard ceiling. Existing resource counts are source configuration, not a fresh live read; assume two tasks continuously running, no additional capacity, and (for an explicitly conditional estimate) two in-use public IPv4 addresses for the public ALB. Actual public IPv4 count and billing attribution have not been verified. WAF prorated across 31 days in December.

| Item | Rate × count | USD / 24h |
|---|---|---:|
| ECR API, ECR DKR, CloudWatch Logs interface endpoints | $0.01 × 6 endpoint-AZ-hours per hour × 24 | 1.4400 |
| S3 gateway endpoint | no additional endpoint hourly charge | 0 |
| ALB base | $0.0225/hour × 24 | 0.5400 |
| Public IPv4 (illustrative two only) | $0.005 × 2 × 24 | 0.2400 |
| Two Fargate tasks | 2 × (0.25 × $0.04048 + 0.5 × $0.004445) × 24 | 0.5924 |
| WAF | ($5 ACL + 2 × $1 rule group) / 31 days | 0.2258 |
| Subtotal (excludes public IPv4 estimate) | | 2.7982 |
| Subtotal (includes two assumed public IPv4 addresses) | | 3.0382 |

The owner’s Dec 1–29 screenshot is USD 8.45 tagged, credits excluded, with ECS tagging historical gap and delayed data. At an *illustrative*, not quoted, INR 90/USD: INR 760.50 tagged, INR 239.50 nominal remaining. At USD 3.0382/day the illustrative subtotal consumes about INR 273/day, so nominal headroom would last about 21 hours if that usage had not already accrued; actual headroom could be smaller or exhausted, and extras/tax/FX could increase cost. Do not use this calculation to approve new spend. The previous full-day account screenshots and tagged snapshots are not all matched date windows, so no subtraction of unlike periods or attribution of unrelated RDS/Project 2 spending. No further billing API calls necessary to establish the urgency.

## Choices: owner decision required

| Choice | What remains available | Relative effect on cost and architecture |
|---|---|---|
| A: Keep architecture live unchanged | public HTTPS, 2–4 private tasks, two-AZ endpoint resilience, existing security controls | recurring subtotal above; strict total INR 1,000 cannot be guaranteed |
| B: Single-AZ interface endpoint candidate, keep app tasks in both AZs | private service access via one endpoint AZ, subject to DNS/network verification | saves about $0.72/day endpoint hours; adds inter-AZ traffic cost and endpoint failure-domain dependency; still not enough for sustained operation on current budget; not recommended as an unreviewed shortcut |
| C: Temporarily stop ECS tasks only | load balancer without healthy targets, not a working demo | removes approximately $0.59/day compute for two tasks; endpoints, ALB, IP, WAF remain chargeable. Existing minimum two means a naive desired-count edit will not suffice. Not a complete pause |
| D: Controlled Project 1-only pause of cost-driving resources | demo temporarily offline; preserve source and recoverable evidence | strongest cost-reduction option; requires explicit downtime consent, current scoped inventory, exact dependency-safe saved plans, verified exclusions and restore procedure. Residual KMS/storage/log/ECR charges may remain. No generic destroy or manual drift |

Recommendation when INR 1,000 is a hard total cap: D, only after explicit user authorization. If the website must stay available, choose A with explicit revised budget and a fixed demo window; neither B nor C is a safe budget guarantee. Do not remove endpoints from a running private Fargate service or move tasks to public subnets simply to pass a cost target. No commitments, Savings Plans, NAT redesign, security weakening or cross-project changes in this decision.

## Project 1-only pause design (not executable or approved)

1. Obtain explicit downtime consent. Preserve current code, exact released digest, local/private evidence, backend state and key access, state versions, ECR image, ACM certificate and DNS ownership. Verify current identities independently; never assume stale archive = current live state.
2. Check exact workload root and backend, exact Terraform provider account/region and source/state hashes. Determine precise dependencies, lifecycle protections (including ALB deletion protection) and current autoscaling/release settings. No bootstrap destroy, no broad account inventory, no Project 2.
3. Prepare separate reviewed Terraform plans for a reversible demo-off configuration: safely suspend the exact ECS scaling/release workflow and drain app tasks, then remove only approved managed cost-driving resources and dependent associations/listeners/rules as appropriate. Protect state bucket, key(s), logs, ECR, IAM identities and unrelated resources. Any change to existing protection, including ALB deletion protection, needs its own explicit plan review. No unreviewed target/destroy or delete command.
4. Verify exact intended post-pause resource inventory, no unapproved deletes/updates, no unexpected drift, restore plan and DNS effect. The project domain may be unavailable; never change the root domain, Project 2 DNS or shared certificate to pause Project 1. Do not assume eliminating current costs eliminates final/lagged charges.
5. Restore only for an approved short testing window, from pinned source and approved release digest; verify HTTPS, private task launch, health across two AZs, scaling, logs, security policies, cost and Terraform drift before declaring accepted. Retain historical evidence and clearly distinguish paused from live results.

## Continue without new AWS usage

- Preserve completed Stage 6 selected Prowler results (58 PASS/5 FAIL) and Stage 7 latest draft Checkov result (25 PASS/10 open); no repeated scans for unchanged code and no waivers.
- Stage 6 KMS creation/backend transition and S3 access logging remain pending owner cost/policy/retention choice; historical one-key plan review is not authorization.
- Stage 7 remaining checks: 3 alarm actions and trail enablement intentionally disabled in schema draft; CloudTrail delivery SNS/CloudWatch, multi-region, S3 replication, event notifications, access logging require genuine scope/cost/function decisions. Keep disabled draft safe; do not enable switches solely to raise a local scanner result or broaden auditing to Project 2.
- No new paid resources while strict remaining headroom is unknown. Do not count documentation as an accepted audit. Formal progress remains 60/100.

## Official pricing and architecture references

- [PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/) and [AWS private connectivity cost example](https://aws.amazon.com/blogs/machine-learning/securing-quick-access-from-corporate-networks-with-aws-privatelink/)
- [VPC public IPv4 pricing](https://aws.amazon.com/vpc/pricing/)
- [AWS N. Virginia Fargate/ALB pricing example](https://docs.aws.amazon.com/solutions/latest/prebid-server-deployment-on-aws/cost1.html), [Fargate pricing](https://aws.amazon.com/fargate/pricing/)
- [WAF pricing, current pricing through Jan 31 2027](https://aws.amazon.com/waf/pricing/)
- [Fargate platform networking/AWS ECR endpoint dependencies](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/platform-version-migration.html)
- [ALB IP types](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html)
- [Cost Explorer refresh](https://docs.aws.amazon.com/cost-management/latest/userguide/ce-enable.html)

## Updated owner decision — 2026-12-29 IST

Owner explicitly increased total lifetime Project 1 budget from INR 1,000 to INR 1,500 and requested urgent Stage 6 completion followed by Stage 7. Earlier INR 1,000 choice is historical, not current. Latest visible relevant-service account proxy USD 11.47 at illustrative INR90/USD is INR 1032.30; an illustrative planning estimate INR 1,250 allows INR 217.70 uncertainty for FX/tax/delayed charges, not a verified bill or upper bound. Owner should use newer estimate if available; if uncertainty exceeds reserve or gross estimate above INR 1,450, do not create key. INR 50 near-term reserve and explicit fresh key-only approval retained; ongoing workload costs and KMS/S3 subsequent charges remain. Do not interpret INR 1,500 as authorization to exceed it or create all Stage 7 resources without assessing costs. No pause action authorized. Project 2 stays untouched.

## 2026-12-30 IST — owner approved INR 2,000 total, website remains live

Owner chose Option 2 (keep Project 1 running) and explicitly approved INR 2,000 total including earlier charges, not INR 2,000 additional. Prior INR 1,500 is historical. Remaining workload-only S3 helper now uses independent INR 2,000 ceiling and INR 50 near-term reserve; rejects UNKNOWN and estimates over INR 1,950, records estimate/ceiling/reserve in private new workload journal. Original key-apply evidence and its INR 1,500 budget semantics remain untouched. Same exact one-logging-resource plan, explicit plan/apply confirmation, account/KMS/backend/state/health protections and Project 2 exclusion; no new key, no forced restart or unrelated changes. 315 local tests PASS on available source mirror. The last screenshot overlapping-service proxy USD 12.36 at illustrative INR90/USD and 18% tax if not included gives INR 1,312.63 before delayed usage. INR 1,900 is a conservative planning scenario only (about INR 587 allowance, equivalent to about 39 hours at the existing illustrative INR15/hour allowance), not verified incurred cost or an upper bound. Owner should use it only if satisfied it covers current gross usage and no contrary information; otherwise use an updated conservative estimate or UNKNOWN. Do not falsify spend to pass gate. Stage 7 live resources still need separate design/cost approval; no formal signoff or new cloud changes from this update.
