# Stages 0–5 — independent re-audit register (2026-12-28 IST)

## What was actually checked

Reviewed the current repository source inventory, project tracker, recorded acceptance reviews, change log, Stage 5 plan, security exceptions and earlier workflow result. Historical evidence is reported as recorded, not independently rerun. Private AWS/terminal files are not accessible from GitHub. This document does not establish 60 new audit passes, change the owner's historical approvals, or authorize AWS mutations.

**Historical status:** Stages 0–5 accepted within recorded scope (60/100 formal reviews). **Re-audit status:** 6/6 stage records reviewed; 22/22 named evidence directories located per owner terminal at 1d5149e (11 Stage 3, 7 Stage 4, 3 Stage 5, 1 Stage 6 plan). Initial selected archived checks: 3/5 passed (Stage 5 release snapshots and no-change plan log, Stage 6 checksums/plan); Stage 3–4 Checkov archive checks require diagnosis. Eight possible early-stage evidence directories found. Further content verification and current billing remain pending. Stage 6.3 plan verified, not applied; Stage 6 formal audits 0/10. No advance to Stage 7 until all Stage 6 requirements and acceptance gates are satisfied. No change to Project 2.

Legend: **R** = recorded evidence (not independently replayed); **L** = documented scope limitation / deferred check; **P** = additional verification/evidence needed. The original ten audit categories are preserved.

## All 60 historical audit categories reviewed

| Review | Stage 0 — preflight | Stage 1 — Terraform backend | Stage 2 — Docker/ECR | Stage 3 — infrastructure | Stage 4 — scaling/recovery | Stage 5 — CI/CD |
|---|---|---|---|---|---|---|
| Requirements | R: scope, region, budget | R: isolated state | R: build, registry, lifecycle | R: 31 items, core scope | R: 2–4 capacity, CPU 50% | R: protected release |
| Configuration | R: environment and provider | R: six bootstrap resources | R: fmt/validate; ECR reconciliation | R: fmt/validate, drift | R: no-change plan | R: IAM plan, handoff |
| Dependencies | R: tools, identity, inventory | R: backend ownership and init | R: engine, pinned scanner images | R: network, cert, IAM, image | R: tasks/network/targets | R: verified image and OIDC |
| Functionality | R: preflight queries | R: isolated state round trip | R: local HTTP 200, push/pull | R: DNS/TLS, healthy tasks | R: scaling 2→4→3→2 | R: protected revision 6 release |
| Negative testing | R: wrong-region guard | R: lock contention, unsigned HTTP rejected; L: TLS cause not isolated | R: immutable-tag rejection; L: pipeline tests Stage 8 | R: WAF 403/log correlation | R: deadline rejection and deliberate rollback | R: unsafe fixture and malformed guards; L: actual adversarial PR not tested |
| Security | R: inventory, preliminary IAM simulation | R: encryption, access block, ownership, TLS policy; L: direct authenticated insecure-transport enforcement not isolated | R: Trivy/ECR scan and nonroot; L: signature and coverage caveats | R: security/runtime/log verification; L: nine approved findings | R: runtime, same nine accepted findings | R: CI and ECR scan; L: ten approved findings |
| Reliability | R: architecture review only | R: state version retrieval; L: full restoration and independent backup not demonstrated | R: lifecycle and pull; L: cold pull not established | R: stable two-AZ service; later recovery Stage 4 | R: self-healing and automatic rollback; L: sampled availability only | R: sampled rollout stability; L: rollback not repeated after release |
| Cost | L: initial estimate only | L: account-wide estimates; actual project costs P | L: estimates; actual project costs P | L: owner-approved estimate, actual costs P | L: owner-approved deferral, actual costs P | L: planning-only; actual costs P |
| Regression | R: region guard and original inventory | R: no-change backend, preservation | R: inventory and no-change plan | R: website, original main and resource preservation | R: website, cleanup and drift | R: image, scaling, website and drift |
| Final acceptance | R: recorded owner DNS deferral and preflight acceptance; P: raw review evidence | R: recorded acceptance and explicit Stage 2 start; P: raw review evidence | R: recorded acceptance and explicit Stage 3.1 start; P: raw review evidence | R: early acceptance revoked, later explicit approval after review | R: explicit owner approval with cost deferral | R: scoped acceptance with tracked follow-up |

Sources: [tracker and change log](PROJECT_TRACKER.md), [Stage 5 plan](STAGE5_CICD_PLAN.md), [security review](SECURITY_CONTROL_REVIEW.md), [successful Stage 5 release](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52075663462), [successful current CI](https://github.com/srujana098/AWS-highly-available-web-infrastructure/actions/runs/52109536380).

## Outstanding register — do not call the project fully complete

| ID | Work or limitation | Next action / owner gate |
|---|---|---|
| RA-01 | Stage 0–2: ten reviews per stage recorded in summaries and chronological entries, but no complete individual evidence index | Locate private records; if required evidence is unavailable, repeat the applicable safe checks or explicitly reopen the affected review. |
| RA-02 | Stage 1: version retrieval and same-machine checksum-backed backup tested, full restoration/independent backup not demonstrated; unsigned HTTP rejection does not isolate TLS enforcement | Review backup/recovery requirement; design isolated restore drill and safe TLS test without touching real workload state. No production-state overwrite. |
| RA-03 | Stage 2: cached layers possible, signature/scanner coverage limitations, exact earlier ECR provisioning execution unconfirmed | Review historical scan/registry/pull records and current applicable evidence. Cold pull, independent publisher verification or acceptance of limits must be documented, not assumed. Stage 3 private Fargate startup is separately recorded. |
| RA-04 | Stage 3: nine scoped Checkov findings remained; DNS bug closed later, not waived | Verify actual recorded DNS/TLS, security, drift and runtime evidence. Continue individual finding dispositions in Stage 9. |
| RA-05 | Stage 4: a client timeout remains unclassified | Examine available sampling/log evidence; if unavailable state the limitation, retain it for Stage 8 repeat testing. No universal zero-downtime claim. |
| RA-06 | Stage 5: ten exact scanner findings remain, five medium and five low project priorities; no live adversarial PR test | Stage 8 controlled negative pipeline tests; Stage 9 disposition each finding, with retest or owner-approved residual risk. |
| RA-07 | Actual bill and INR 500 target unverified; running resources may continue charging | **Priority:** review current billing now, not just before project close. Historic estimate INR 13.45/hour is not actual billing; approximately 37 hours at that estimated rate consumes the target before variable costs. Review credits and shared costs without exposing account details. |
| RA-08 | Full current private evidence archive not independently accessed | Inventory completed: 22/22 named directories found. Initial [archived content verifier](verify/reaudit-contents.py) returned 3/5 PASS; two historical Checkov checks require review. Run [deeper archive checks](verify/reaudit-deep.py) next and reconcile each mismatch. FOUND means located, not that content proves acceptance; NOT FOUND means not found in searched locations, not deletion. Reconcile missing and ambiguous evidence individually. |
| RA-09 | Stage 6.3 IAM hardening planned but not applied, then bounded fresh-task validation and Prowler remain | Hold chargeable or mutating work pending billing review, scoped approval and evidence checks. |

## Acceptance rule

Do not overwrite historic approvals; keep historical sign-off separate from the new verification. Reopen a stage review if a required acceptance criterion is actually missing or fails, record the cause and evidence, fix/retest and obtain owner acceptance. Do not treat later-stage requirements as completed just because an earlier stage was scoped and accepted. Only test Project 1; existing Project 2 preservation checks are not a claim of chatbot end-to-end testing.
