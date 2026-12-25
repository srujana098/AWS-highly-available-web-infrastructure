# Batch 3 security control review

Status: proposed dispositions, not approved exceptions. No scan suppression.

| Check | Resource | Proposed disposition |
|---|---|---|
| CKV_AWS_18 | State and access-log buckets | Review dedicated S3 server access logging destination, delivery policy, retention and cost. Avoid recursive logging. |
| CKV_AWS_144 | State and access-log buckets | Single-region scope exception candidate; versioning is not cross-region disaster recovery. |
| CKV_AWS_145 | State bucket | Review in-place KMS migration, backend permissions, recovery and separate bootstrap plan. Existing objects are not automatically re-encrypted. |
| CKV_AWS_145 | Access-log bucket | Retain SSE-S3 for load balancer access-log delivery compatibility, subject to official documentation verification. |
| CKV_AWS_136 | ECR | Retain existing AES256 repository pending encryption migration review; do not replace repository or lose release image. |
| CKV_AWS_260 | Public HTTP listener | Intentional redirect to HTTPS only; verify HTTP 301 and no plaintext application response. |

## Acceptance gates

- Rescan all authored Batch 3 changes before accepting any finding as resolved.
- Verify official AWS requirements and current prices before accepting exceptions.
- Obtain explicit owner approval for residual exceptions and any existing-resource changes.
- No destructive actions, scanner suppression, or AWS apply while deployment gate remains open.
- Preserve 31 features, six security tools, ten stages and 100 minimum audits.
