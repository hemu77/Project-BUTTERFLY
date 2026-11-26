resource "aws_security_group" "origin" {
  name        = "bf-eks-ingress-www-origin"
  description = "Sandbox security group"
  vpc_id      = "vpc-0123456789abcdef0"
  tags        = { group = "www-origin", env = "prod", role = "network" }
}
