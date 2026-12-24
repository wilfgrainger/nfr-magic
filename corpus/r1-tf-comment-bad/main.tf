resource "aws_db_instance" "public" {
  engine              = "postgres"
  publicly_accessible = true # temporary
  storage_encrypted   = true
  multi_az            = true
  deletion_protection = true
}
