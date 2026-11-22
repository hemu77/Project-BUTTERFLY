provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = var.common_tags
  }
}

module "estate" {
  source = "../../../modules/estate"

  name_suffix             = var.name_suffix
  lambda_exec_role_arn    = var.lambda_exec_role_arn
  lambda_zip_path         = var.lambda_zip_path
  lambda_zip_base64sha256 = var.lambda_zip_base64sha256
  enable_replays          = true
}
