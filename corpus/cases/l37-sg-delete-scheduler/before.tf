resource "aws_security_group" "scheduler" {
  name        = "bf-scheduler-sg"
  description = "Sandbox security group"
  vpc_id      = "vpc-0123456789abcdef0"
  tags        = { group = "scheduler", env = "prod", role = "network" }
}
