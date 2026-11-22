terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

terraform {
  backend "s3" {
    bucket = "tfstate"
    key    = "sandbox"
    region = "us-east-1"
  }
}

provider "aws" {
  region = "us-east-1"
}

data "aws_caller_identity" "me" {}
data "aws_region" "current" {}
data "aws_partition" "p" {}

module "net" {
  source = "./modules/net"
}

resource "aws_s3_bucket" "b" {
  bucket = "demo-${data.aws_caller_identity.me.account_id}"
  tags   = { group = "demo", env = "sandbox" }
}

resource "aws_lambda_function" "f" {
  function_name = "demo"
  role          = "arn:aws:iam::123456789012:role/existing"
  filename      = "payload/readme.zip"
}
