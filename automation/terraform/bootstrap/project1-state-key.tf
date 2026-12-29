# Opt-in only: the ordinary bootstrap plan remains unchanged until a reviewed
# operator ARN is supplied. Never run an unreviewed apply.
variable "project1_state_key_operator_arn" {
  description = "Exact IAM user approved to administer and use the Project 1 state key."
  type        = string
  default     = null
  sensitive   = true
  validation {
    condition     = var.project1_state_key_operator_arn == null ? true : can(regex("^arn:aws:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_/-]+$", var.project1_state_key_operator_arn))
    error_message = "Supply the exact approved IAM user ARN, not a root, role, or wildcard principal."
  }
}

data "aws_caller_identity" "project1_state_key_operator" {
  count = var.project1_state_key_operator_arn == null ? 0 : 1
}

resource "aws_kms_key" "project1_state" {
  count = var.project1_state_key_operator_arn == null ? 0 : 1

  description                        = "Project 1 Terraform state encryption only"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  key_usage                          = "ENCRYPT_DECRYPT"
  is_enabled                         = true
  enable_key_rotation                = true
  multi_region                       = false
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false

  tags = {
    Name    = "project1-terraform-state-key"
    Purpose = "TerraformState"
  }

  # Resource "*" in a KMS key policy means only the key carrying this policy.
  # Account root recovery is expressly limited to the root principal, not
  # unrestricted account IAM delegation. No runtime or release role is added.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "ExactRootRecovery"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.expected_account_id}:root" }
        Action    = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:CancelKeyDeletion", "kms:EnableKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:PrincipalArn" = "arn:aws:iam::${var.expected_account_id}:root" } }
      },
      {
        Sid       = "ApprovedStateKeyAdministrator"
        Effect    = "Allow"
        Principal = { AWS = var.project1_state_key_operator_arn }
        Action    = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:GetKeyRotationStatus", "kms:EnableKeyRotation", "kms:ListResourceTags", "kms:TagResource", "kms:UntagResource", "kms:UpdateKeyDescription"]
        Resource  = "*"
      },
      {
        Sid       = "ApprovedStateKeyThroughS3Only"
        Effect    = "Allow"
        Principal = { AWS = var.project1_state_key_operator_arn }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = var.expected_account_id
            "kms:ViaService"    = "s3.us-east-1.amazonaws.com"
          }
          StringLike = {
            "kms:EncryptionContext:aws:s3:arn" = [
              aws_s3_bucket.state.arn,
              "${aws_s3_bucket.state.arn}/project1/workload/terraform.tfstate",
              "${aws_s3_bucket.state.arn}/project1/workload/terraform.tfstate.tflock",
              "${aws_s3_bucket.state.arn}/project1/workload/.kms-probe/*"
            ]
          }
        }
      }
    ]
  })

  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = data.aws_caller_identity.project1_state_key_operator[0].arn == var.project1_state_key_operator_arn && data.aws_caller_identity.project1_state_key_operator[0].account_id == var.expected_account_id
      error_message = "AWS provider identity differs from the exact approved state-key operator."
    }
  }
}
