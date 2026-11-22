terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
  backend "s3" {
    bucket = "tfstate"
    key    = "sandbox"
    region = "us-east-1"
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "b" {
  bucket = "bf-b"
  tags   = { note = templatefile("${path.module}/t.tpl", {}) }
}
