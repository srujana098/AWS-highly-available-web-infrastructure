resource "aws_ecs_cluster" "app" {
  name = "project1-container-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "app" {
  family                   = "project1-secure-apache"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = aws_iam_role.execution.arn

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  volume {
    name = "apache-tmp"
  }

  container_definitions = jsonencode([{
    name                   = "apache"
    image                  = "${aws_ecr_repository.app.repository_url}@sha256:1d097f969131f887134553d7bf662d943beb667a9cc15c577abd63e6a55ce4ff"
    essential              = true
    user                   = "65534:65534"
    readonlyRootFilesystem = true
    mountPoints = [{
      sourceVolume  = "apache-tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    portMappings = [{
      containerPort = 8080
      protocol      = "tcp"
    }]
    linuxParameters = {
      capabilities = { drop = ["ALL"] }
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = "us-east-1"
        awslogs-stream-prefix = "apache"
      }
    }
  }])
}
