resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "core" {
  identifier              = "core"
  engine                  = "postgres"
  publicly_accessible     = true
  storage_encrypted       = false
  multi_az                = false
  backup_retention_period = 0
}
resource "aws_iam_policy" "admin" {
  name   = "admin"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
resource "aws_iam_access_key" "deploy" {
  user = "deploy"
}
resource "aws_kms_key" "k" {
  description = "no rotation"
}
resource "aws_s3_bucket" "docs" {
  bucket = "docs"
}
resource "aws_s3_bucket_acl" "docs" {
  bucket = aws_s3_bucket.docs.id
  acl    = "public-read"
}
resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
}
resource "aws_cloudwatch_log_group" "l" {
  name = "/app"
}
resource "aws_dynamodb_table" "t" {
  name     = "t"
  hash_key = "id"
}
resource "aws_lambda_function" "f" {
  function_name = "f"
  runtime       = "python3.8"
}
