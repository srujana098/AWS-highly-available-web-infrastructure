# Stage 6 — targeted AWS native security audit

Owner requested an alternative to omitted Prowler service checks. Keep the four
actual historical Prowler ECR PASS results. This is an additional set of
project-specific AWS API configuration checks, **not equivalent to Prowler's
full check catalogue, Security Hub standards, or an account-wide assessment**.

## Scope and controls

| Area | Current metadata controls | Known boundaries |
|---|---|---|
| ECS | Cluster Insights, healthy Fargate service, private network, breaker/rollback, ECS Exec disabled, tag propagation, approved digest, execution role, container UID/root filesystem/capabilities, no plaintext env entries, log driver, running task digest and Project tags | No forced replacement, task exec, layer secret scan, or historical cost claim |
| IAM | Three exact roles' trust/inline policies, absence of extra attachments/inline policies, exact GitHub OIDC provider issuer/audience | No account users/root/MFA/SCP/effective policy evaluation |
| VPC | Four SGs including empty default, exact seven rules, four subnets/two AZs, private routes, four scoped endpoints, S3 endpoint policy and rejected-flow log | No unrelated VPCs, NACL analysis, or accepted-flow logging requirement claim |
| S3 | Exact state/access-log buckets: owner-scoped public blocks/status, exact reviewed access/TLS policy, SSE-S3, versioning, ownership enforcement | No bucket/object listing or content, no KMS or object access audit claim |
| WAF | Actual association, reviewed rules/default/visibility, log destination/filter/redaction | No new blocked request or log contents |
| ELB | Exact ALB network and state, HTTP redirect, HTTPS certificate/TLS/target, deletion protection, invalid header protection, access-log config and target health | No active TLS probe, traffic or failover test |
| CloudWatch | Three project log groups, retention (365+ days), exact KMS key | No log contents, new operational alarms/dashboard/alert delivery |
| CloudTrail | Checksummed **historical** Stage 7 regional metadata discovery and exact project scope | PENDING until project trail deployment and actual delivery; not a current no-trail/account coverage claim |
| KMS | Exact log key enabled/customer-managed/symmetric, automatic rotation and reviewed key policy | No key use/rotation mutation, effective authorization or unrelated keys |
| ECR | Exact private registry/repo, immutability, scan on push configuration, SSE-S3, lifecycle policy equality, no repository resource policy, stored approved digest | No new scan, image-layer download, registry-wide permissions determination or vulnerability result claim |

## Execution

Use the existing Stage 6 final audit, successful cost-tag apply, historical
bootstrap state, and Stage 7 trail-discovery evidence. All files in the two
main archives must match their complete checksum manifests. No state refresh
or Terraform execution. AWS account must match before configuration reads.
At most **53** single-attempt AWS CLI requests; explicit owner consent
`READ-PROJECT1-SECURITY-AUDIT`. Exact archived resource identifiers and
bounded live task listing; fixed read-only API allowlist; reject incomplete
responses rather than following pagination. CloudWatch log prefixes are
checked for an exact single match. No broader account discovery, object or
log contents, new scans, calls to Cost Explorer, image downloads, notifications,
configuration writes, or new service activation. Existing API usage may be
metered. Request targeting is not an IAM permission boundary; this uses the
owner's existing credentials without creating new ones. AWS responses remain
in process memory (including task-definition/policy metadata); only sanitized
control labels/statuses, call counts and a summary checksum are retained
locally with restricted permissions.

PASS = named condition observed. FAIL = condition not satisfied. BLOCKED =
missing/denied/unexpected response; remaining controls in that area are not
tested, and other independent areas continue. REVIEW = known coverage/design
boundary. PENDING = separate not-yet-verified work. No automatic remediation
or acceptance. A missing ECR policy is recognized only by the exact AWS
RepositoryPolicyNotFoundException, never by access denial.

Official CLI/API reference:
- https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-security-group-rules.html
- https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-flow-logs.html
- https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-policy-status.html
- https://docs.aws.amazon.com/cli/latest/reference/logs/describe-log-groups.html
- https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetRepositoryPolicy.html

Local mocked/offline tests only; actual owner execution and GitHub CI pending.
Stage 6 cost attribution/natural replacement-tag proof/acceptance and Stage 7
design findings/cost approval/implementation still pending. No actual cloud
audit results are claimed by adding this script.

## Owner-run result and isolated follow-up

Owner reported 53 live reads at 27ef5be, 55 PASS, 1 FAIL, 4 REVIEW, 3 PENDING,
0 BLOCKED, no AWS mutations. The one FAIL was the compound ECS setting check.
Since raw current responses were not retained, the original evidence cannot
identify which setting was responsible. Do not assume failure is either actual
drift or a verifier defect. All other PASS rows remain historical observations.
A dedicated `stage6-native-ecs-recheck.py` checksums the original report and
uses the exact archived final post-tag-apply service response as a historical
comparison. At most two fresh read-only calls after explicit owner approval:
STS identity and exact DescribeServices with TAGS. The four fields are evaluated
independently, including explicit BLOCKED for absent or unsupported metadata.
The full audit now also uses this field-wise evaluation. The follow-up links
the prior report's SHA256 without editing it. No re-run of all native reads,
no Terraform runs, no task restart or remediation, and no new live results
claimed until the owner executes the targeted check. See
https://docs.aws.amazon.com/cli/latest/reference/ecs/describe-services.html .

### Targeted ECS follow-up: actual owner result (2026-12-29 IST)

Owner-reported `stage6-native-ecs-recheck-xy7ca3as` at 9de0f07: original report checksum verified, two read-only calls after consent, historical post-tag-apply snapshot and fresh service metadata individually match all four ECS settings (breaker enabled, rollback enabled, Exec disabled, propagation SERVICE). The prior compound FAIL is resolved for the current targeted sample; the historical raw response is unavailable, so its underlying cause cannot be determined. Preserve the old report and carry forward 55 earlier PASS plus four current individual PASS, no unresolved observed native FAIL/BLOCKED, four REVIEW and three PENDING. No cloud changes; no new full scan, formal acceptance or wider coverage claim. Cost/INR 500 and natural task-tag acceptance plus Stage 7 actual deployment/delivery remain outstanding. Do not rerun the complete audit solely to clear the historical combined FAIL.
