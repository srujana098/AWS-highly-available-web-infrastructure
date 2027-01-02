resource "aws_cloudwatch_log_group" "flow_accept" {
  name              = "/vpc/project1-accepted"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  depends_on        = [aws_kms_key.logs]
}

resource "aws_iam_role" "flow_accept" {
  name = "project1-vpc-flow-logs-accept"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.expected_account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:ec2:us-east-1:${var.expected_account_id}:vpc-flow-log/*" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "flow_accept" {
  name = "project1-flow-log-delivery-accept"
  role = aws_iam_role.flow_accept.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = "arn:aws:logs:us-east-1:${var.expected_account_id}:log-group:/vpc/project1-accepted:*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "*"
      }
    ]
  })
  depends_on = [aws_cloudwatch_log_group.flow_accept]
}

resource "aws_flow_log" "accept" {
  vpc_id                   = aws_vpc.app.id
  traffic_type             = "ACCEPT"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_accept.arn
  iam_role_arn             = aws_iam_role.flow_accept.arn
  max_aggregation_interval = 600
  depends_on               = [aws_iam_role_policy.flow_accept]
}
