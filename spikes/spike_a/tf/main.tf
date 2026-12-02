provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = { "butterfly-spike" = "a" }
  }
}

locals {
  protected = {
    group        = "spike-a"
    env          = "test"   # a claim env value (contracts/claim.schema.json)
    role         = "worker" # not "primary": deleting a primary needs a claim that says so (SIG-WRONGTARGET)
    min_capacity = "1"
  }
}

# No IAM resource in this root: any IAM type in a plan (even no-op) makes the EffectSet UNKNOWN.
# The execution role is created by 01_setup.sh (tagged butterfly-spike=a) and passed in.

resource "aws_lambda_function" "fn" {
  count = var.fn_count

  function_name = "bf-spike-a-fn-${count.index}"
  role          = var.exec_role_arn
  runtime       = "python3.12"
  handler       = "lambda_function.handler"
  filename      = var.lambda_zip_path
  memory_size   = 128
  timeout       = count.index == 0 ? var.fn0_timeout : 3
  tags          = local.protected

  # Creating a function whose name is already taken (an estate made by another checkout) is
  # retried by the provider until this runs out; the default is 10 minutes.
  timeouts {
    create = "3m"
  }
}

resource "aws_lambda_function" "bulk" {
  count = var.bulk_count

  function_name = "bf-spike-a-bulk-${count.index}"
  role          = var.exec_role_arn
  runtime       = "python3.12"
  handler       = "lambda_function.handler"
  filename      = var.lambda_zip_path
  memory_size   = 128
  timeout       = 3
  tags          = local.protected

  # Creating a function whose name is already taken (an estate made by another checkout) is
  # retried by the provider until this runs out; the default is 10 minutes.
  timeouts {
    create = "3m"
  }
}

resource "aws_dynamodb_table" "t" {
  name         = "bf-spike-a-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = var.table_hash_key
  table_class  = var.table_class # the must-tier update step (update_table) changes it
  tags         = local.protected

  attribute {
    name = var.table_hash_key
    type = "S"
  }
}

resource "aws_s3_bucket" "b" {
  bucket        = "bf-spike-a-${var.account_id}"
  force_destroy = true
  tags          = local.protected
}

resource "aws_security_group" "sg" {
  name        = "bf-spike-a-sg"
  description = "Spike A security group (no rules, default VPC)"
  tags        = local.protected
}

# The create step: one new table. Planned only to prove the builder refuses creates (v1).
resource "aws_dynamodb_table" "t2" {
  count = var.create_table2 ? 1 : 0

  name         = "bf-spike-a-table2"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  tags         = local.protected

  attribute {
    name = "id"
    type = "S"
  }
}
