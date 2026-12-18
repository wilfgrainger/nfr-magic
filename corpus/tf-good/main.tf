provider "aws" {
  region = "eu-west-2"
  default_tags {
    tags = { owner = "payments", cost-centre = "cc1", environment = "prod", data-classification = "confidential" }
  }
}
# Trap: 443 open to the world on a public ALB security group is expected and compliant.
resource "aws_security_group" "alb" {
  name = "alb"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "core" {
  identifier              = "core"
  engine                  = "postgres"
  publicly_accessible     = false
  storage_encrypted       = true
  multi_az                = true
  backup_retention_period = 14
  deletion_protection     = true
}
resource "aws_iam_policy" "app" {
  name   = "app"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem"], Resource = aws_dynamodb_table.t.arn }] })
}
resource "aws_kms_key" "k" {
  description         = "data"
  enable_key_rotation = true
}
resource "aws_s3_bucket" "docs" {
  bucket = "docs"
}
resource "aws_s3_bucket_public_access_block" "docs" {
  bucket                  = aws_s3_bucket.docs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_cloudfront_distribution" "cdn" {
  web_acl_id = aws_wafv2_web_acl.edge.arn
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
resource "aws_wafv2_web_acl" "edge" {
  name = "edge"
}
resource "aws_cloudwatch_log_group" "l" {
  name              = "/app"
  retention_in_days = 400
}
resource "aws_dynamodb_table" "t" {
  name                        = "t"
  hash_key                    = "id"
  deletion_protection_enabled = true
  point_in_time_recovery {
    enabled = true
  }
}
resource "aws_lambda_function" "f" {
  function_name = "f"
  runtime       = "python3.12"
}
resource "aws_cloudtrail" "org" {
  name                       = "org"
  enable_log_file_validation = true
}
