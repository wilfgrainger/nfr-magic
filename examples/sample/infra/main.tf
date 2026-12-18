provider "aws" {
  region = "us-east-1"
}

resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "ledger" {
  identifier              = "ledger"
  engine                  = "postgres"
  instance_class          = "db.t3.medium"
  publicly_accessible     = true
  vpc_security_group_ids  = [aws_security_group.app.id]
  storage_encrypted       = false
  backup_retention_period = 0
}

resource "aws_dynamodb_table" "payments" {
  name         = "payments"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_access_key" "ci" {
  user = "ci-deployer"
}

resource "aws_s3_bucket" "statements" {
  bucket = "customer-statements"
}

resource "aws_s3_bucket_acl" "statements" {
  bucket = aws_s3_bucket.statements.id
  acl    = "public-read"
}

resource "aws_lb" "public" {
  name               = "public"
  load_balancer_type = "application"
  security_groups    = [aws_security_group.app.id]
}

resource "aws_lb_target_group" "api" {
  name     = "payments-api"
  port     = 8080
  protocol = "HTTP"
}

resource "aws_ecs_service" "payments" {
  name          = "payments-api"
  desired_count = 1
  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "app"
    container_port   = 8080
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.public.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}

resource "aws_kms_key" "data" {
  description = "data key"
}

resource "aws_cloudwatch_log_group" "app" {
  name = "/aws/lambda/${aws_lambda_function.statements.function_name}"
}

resource "aws_iam_role" "statements" {
  name = "statements"
}

resource "aws_iam_role_policy_attachment" "statements" {
  role       = aws_iam_role.statements.name
  policy_arn = aws_iam_policy.app.arn
}

resource "aws_lambda_function" "statements" {
  function_name = "statements"
  runtime       = "nodejs16.x"
  handler       = "index.handler"
  role          = aws_iam_role.statements.arn
  filename      = "x.zip"
  kms_key_arn   = aws_kms_key.data.arn
  environment {
    variables = {
      BUCKET = aws_s3_bucket.statements.bucket
      TABLE  = aws_dynamodb_table.payments.name
    }
  }
}
