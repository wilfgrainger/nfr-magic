module "db" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.10.0"

  identifier          = "orders"
  publicly_accessible = true
  storage_encrypted   = false
}

module "sg" {
  source  = "terraform-aws-modules/security-group/aws"
  version = "5.2.0"

  name = "bastion"
  ingress_with_cidr_blocks = [
    {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = "0.0.0.0/0"
    },
  ]
}
