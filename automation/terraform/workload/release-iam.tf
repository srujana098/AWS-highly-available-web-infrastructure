# Stage 5: protected GitHub Actions release identity.
# The account ID is derived from the existing guarded provider input, not committed.
locals {
  github_release_subject = "repo:srujana098@185207453/AWS-highly-available-web-infrastructure@1438212941:environment:project1-release"
  github_provider_arn    = "arn:aws:iam::${var.expected_account_id}:oidc-provider/token.actions.githubusercontent.com"
  release_task_family    = "arn:aws:ecs:us-east-1:${var.expected_account_id}:task-definition/${aws_ecs_task_definition.app.family}:*"
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]

  # IAM uses trusted CAs for GitHub. Do not pin a rotating certificate.
  # Account-wide provider: do not destroy if another integration later uses it.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_iam_role" "github_release" {
  name                 = "project1-github-release"
  description          = "Approved GitHub Actions releases for Project 1 only"
  max_session_duration = 3600

  # Deterministic ARN keeps the complete trust document reviewable before apply.
  depends_on = [aws_iam_openid_connect_provider.github]

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = local.github_provider_arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = local.github_release_subject
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "github_release" {
  name = "project1-release-minimal"
  role = aws_iam_role.github_release.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "RegistryAuthentication"
        Effect   = "Allow"
        Action   = "ecr:GetAuthorizationToken"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestedRegion" = "us-east-1" }
        }
      },
      {
        Sid    = "PublishAndVerifyProjectImage"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:CompleteLayerUpload",
          "ecr:DescribeImages",
          "ecr:DescribeImageScanFindings",
          "ecr:DescribeRepositories",
          "ecr:GetLifecyclePolicy",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart"
        ]
        Resource = aws_ecr_repository.app.arn
      },
      {
        Sid      = "ReadTaskDefinition"
        Effect   = "Allow"
        Action   = "ecs:DescribeTaskDefinition"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestedRegion" = "us-east-1" }
        }
      },
      {
        Sid      = "RegisterProjectTaskRevision"
        Effect   = "Allow"
        Action   = "ecs:RegisterTaskDefinition"
        Resource = local.release_task_family
        Condition = {
          "ForAllValues:StringEquals" = { "ecs:compute-compatibility" = ["FARGATE"] }
          Null                        = { "ecs:compute-compatibility" = "false" }
          NumericEquals = {
            "ecs:task-cpu"    = 256
            "ecs:task-memory" = 512
          }
          StringEqualsIfExists = { "ecs:privileged" = "false" }
        }
      },
      {
        Sid      = "ReadProjectService"
        Effect   = "Allow"
        Action   = "ecs:DescribeServices"
        Resource = aws_ecs_service.app.id
      },
      {
        Sid      = "DeployProjectTaskRevision"
        Effect   = "Allow"
        Action   = "ecs:UpdateService"
        Resource = aws_ecs_service.app.id
        Condition = {
          ArnEquals            = { "ecs:cluster" = aws_ecs_cluster.app.arn }
          ArnLike              = { "ecs:task-definition" = local.release_task_family }
          StringEqualsIfExists = { "ecs:enable-execute-command" = "false" }
          BoolIfExists         = { "ecs:auto-assign-public-ip" = "false" }
        }
      },
      {
        Sid      = "PassOnlyExistingExecutionRole"
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = aws_iam_role.execution.arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" }
        }
      }
    ]
  })
}

# No GitHub credentials or account ID are published as Terraform outputs.
# No service, task, network, scaling or application changes in this step.
