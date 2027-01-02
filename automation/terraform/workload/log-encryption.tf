resource "aws_kms_key" "logs" {
  description             = "Project1 CloudWatch log encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableAccountIAM"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.expected_account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.us-east-1.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = [
              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/ecs/project1-secure-apache",
              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-rejected",
              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-accepted",
              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/aws/cloudtrail/project1-object-audit",
              "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:aws-waf-logs-project1"
            ]
          }
        }
      }
    ]
  })
}
