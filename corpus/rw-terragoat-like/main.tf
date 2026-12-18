# Patterns seen in terragoat and real estates: a guardrail SCP, a public database, open SSH.
resource "aws_organizations_policy" "region_guardrail" {
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*",
      Condition = { StringNotEquals = { "aws:RequestedRegion" = ["eu-west-2"] } } }]
  })
}

resource "aws_iam_policy" "deny_only" {
  policy = jsonencode({ Statement = [{ Effect = "Deny", NotAction = ["iam:*"], Resource = "*" }] })
}

resource "aws_db_instance" "app" {
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = true
  multi_az            = true
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
