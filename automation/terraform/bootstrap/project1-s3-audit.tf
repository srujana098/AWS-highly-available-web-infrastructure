# Project 1 only: separate S3 server-access-log destination owned by bootstrap.
# Retention and the exact workload log bucket are supplied by the guarded helper.
variable "project1_alb_log_bucket_name" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.project1_alb_log_bucket_name))
    error_message = "Supply the exact reviewed Project 1 load balancer log bucket."
  }
}
variable "project1_s3_audit_retention_days" {
  type = number
  validation {
    condition     = var.project1_s3_audit_retention_days >= 30 && var.project1_s3_audit_retention_days <= 365 && floor(var.project1_s3_audit_retention_days) == var.project1_s3_audit_retention_days
    error_message = "Retention must be a whole number from 30 to 365 days."
  }
}
locals {
  project1_audit_bucket = "project1-s3-access-audit-${substr(sha256(var.state_bucket_name), 0, 16)}"
  project1_audit_arn    = "arn:aws:s3:::${local.project1_audit_bucket}"
}
resource "aws_s3_bucket" "project1_s3_audit" {
  bucket        = local.project1_audit_bucket
  force_destroy = false
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = var.state_bucket_name != var.project1_alb_log_bucket_name && local.project1_audit_bucket != var.state_bucket_name && local.project1_audit_bucket != var.project1_alb_log_bucket_name
      error_message = "Source and audit destination buckets must be distinct."
    }
  }
}
resource "aws_s3_bucket_public_access_block" "project1_s3_audit" {
  bucket                  = aws_s3_bucket.project1_s3_audit.bucket
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_ownership_controls" "project1_s3_audit" {
  bucket = aws_s3_bucket.project1_s3_audit.bucket
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
resource "aws_s3_bucket_versioning" "project1_s3_audit" {
  bucket = aws_s3_bucket.project1_s3_audit.bucket
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "project1_s3_audit" {
  bucket = aws_s3_bucket.project1_s3_audit.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
resource "aws_s3_bucket_policy" "project1_s3_audit" {
  bucket = aws_s3_bucket.project1_s3_audit.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      for pair in [
        { bucket = var.state_bucket_name, prefix = "state/" },
        { bucket = var.project1_alb_log_bucket_name, prefix = "alb-logs/" }
        ] : {
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.project1_audit_arn}/${pair.prefix}*"
        Condition = {
          ArnEquals    = { "aws:SourceArn" = "arn:aws:s3:::${pair.bucket}" }
          StringEquals = { "aws:SourceAccount" = var.expected_account_id }
        }
        }], [{
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.project1_audit_arn, "${local.project1_audit_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false", "aws:PrincipalIsAWSService" = "false" } }
    }])
  })
  depends_on = [aws_s3_bucket_public_access_block.project1_s3_audit, aws_s3_bucket_ownership_controls.project1_s3_audit]
}
resource "aws_s3_bucket_lifecycle_configuration" "project1_s3_audit" {
  bucket     = aws_s3_bucket.project1_s3_audit.bucket
  depends_on = [aws_s3_bucket_versioning.project1_s3_audit]
  rule {
    id     = "expire-audit-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.project1_s3_audit_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = var.project1_s3_audit_retention_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}
resource "aws_s3_bucket_logging" "state" {
  bucket        = aws_s3_bucket.state.bucket
  target_bucket = aws_s3_bucket.project1_s3_audit.bucket
  target_prefix = "state/"
  depends_on    = [aws_s3_bucket_policy.project1_s3_audit, aws_s3_bucket_server_side_encryption_configuration.project1_s3_audit]
}
