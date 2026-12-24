resource "aws_db_instance" "good" {
  engine              = "postgres"
  storage_encrypted   = true # required by policy
  multi_az            = true // HA
  deletion_protection = true /* audit ask */
  publicly_accessible = false
}

/*
resource "aws_s3_bucket_acl" "old" {
  bucket = "legacy"
  acl    = "public-read"
}

resource "aws_db_instance" "old" {
  publicly_accessible = true
}
*/
