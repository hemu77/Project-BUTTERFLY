terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

module "child" {
  source = "git::https://example.com/org/child.git?ref=v1.0.0"
}
