# Values set by variables cannot be judged statically: review, not fail.
variable "encrypted" {
  default = true
}

resource "aws_db_instance" "app" {
  engine              = "postgres"
  storage_encrypted   = var.encrypted
  multi_az            = local.multi_az
  deletion_protection = true
}
