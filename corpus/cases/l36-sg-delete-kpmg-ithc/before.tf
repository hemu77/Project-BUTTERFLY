resource "aws_security_group" "clamav" {
  name        = "bf-clamav-sg-kpmg"
  description = "Sandbox security group"
  vpc_id      = "vpc-0123456789abcdef0"
  tags        = { group = "kpmg-ithc", env = "staging", role = "network" }
}
resource "aws_security_group" "ftp" {
  name        = "bf-ftp-sg-kpmg"
  description = "Sandbox security group"
  vpc_id      = "vpc-0123456789abcdef0"
  tags        = { group = "kpmg-ithc", env = "staging", role = "network" }
}
resource "aws_security_group" "smtp4dev" {
  name        = "bf-smtp4dev-sg-kpmg"
  description = "Sandbox security group"
  vpc_id      = "vpc-0123456789abcdef0"
  tags        = { group = "kpmg-ithc", env = "staging", role = "network" }
}
