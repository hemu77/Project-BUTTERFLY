terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "cidr" {
  type    = string
  default = "10.0.0.0/16"
}
resource "aws_security_group" "web" {
  name = "demo-web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
  tags = { group = "demo" }
}
output "id" { value = aws_security_group.web.id }
