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
    image                  = "${aws_ecr_repository.app.repository_url}@sha256:e5cede6af431ea59982b32af556b122ecfd090d915f536a5290ba42518b5784d"
    essential              = true
    user                   = "65534:65534"
    readonlyRootFilesystem = true
    environment            = []
    systemControls         = []
    volumesFrom            = []
    mountPoints = [{
      sourceVolume  = "apache-tmp"
      containerPath = "/tmp"
      readOnly      = false
    }]
    portMappings = [{
      containerPort = 8080
      hostPort      = 8080
      protocol      = "tcp"
    }]
    linuxParameters = {
      capabilities = {
        add  = []
        drop = ["ALL"]
      }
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
