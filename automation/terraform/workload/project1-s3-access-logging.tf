# Exact separate Project 1 audit sink, created in the bootstrap root.
variable "project1_s3_audit_bucket_name" {
  type = string
  validation {
    condition     = can(regex("^project1-s3-access-audit-[0-9a-f]{16}$", var.project1_s3_audit_bucket_name))
    error_message = "Supply the exact reviewed Project 1 S3 access-log sink."
  }
}

resource "aws_s3_bucket_logging" "access_logs" {
  bucket        = aws_s3_bucket.access_logs.id
  target_bucket = var.project1_s3_audit_bucket_name
  target_prefix = "alb-logs/"
  lifecycle {
    precondition {
      condition     = aws_s3_bucket.access_logs.id != var.project1_s3_audit_bucket_name
      error_message = "The access-log source cannot log to itself."
    }
  }
}
