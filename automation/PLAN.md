# Terraform and Docker upgrade

Status: repository audit completed; live AWS inventory pending. Original main branch and existing deployment are unchanged.

| Stage | Acceptance gate |
|---|---|
| 0 | Confirm AWS identity, region us-east-1, existing resource inventory, DNS ownership, budget and tool versions. |
| 1 | Isolated Terraform configuration; state excluded from Git; fmt and validate pass. |
| 2 | Apache container builds and returns HTTP 200 locally. |
| 3 | Dedicated ECR repository; immutable image reference; scan reviewed. |
| 4 | Reviewed plan creates only isolated resources; two healthy targets across two AZs; IAM scoped to image pulls. |
| 5 | Monitoring and SNS tested; HTTPS certificate and DNS dependencies verified before any cutover. |
| 6 | Controlled instance replacement, CPU scale-out and scale-in, repeat plan without unexpected changes. |
| 7 | Evidence, README, cleanup plan and final review before merge. |

Preserve Apache, existing domain and original evidence. Do not import, replace, destroy or change DNS for existing resources without a reviewed plan. Never commit credentials, state or sensitive plan output. Budget alerts are not spending caps. Use an isolated deployment and explicitly approve chargeable resources before apply.
