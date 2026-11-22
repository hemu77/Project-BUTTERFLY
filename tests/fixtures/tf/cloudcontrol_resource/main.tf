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

resource "aws_cloudcontrolapi_resource" "r" {
  type_name     = "AWS::IAM::Role"
  desired_state = jsonencode({ RoleName = "x" })
}
