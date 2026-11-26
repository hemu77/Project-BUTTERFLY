# Disposable canaries for the dogfood run (spikes/dogfood/README.md). The whole desired state comes
# from one author-written changes/NN-*/desired.tfvars.json per step. Created once by a normal apply
# outside Butterfly (v1 cannot create); every later change goes through the gate.
# No IAM resource here: any IAM type in a plan makes the EffectSet UNKNOWN. The Lambda execution
# role is Spike A's tagged bf-spike-a-exec. Names never start with "butterfly-" (SIG-SELF).

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = { "butterfly-dogfood" = "canary" }
  }
}

locals {
  protected = {
    env          = "test"
    role         = "worker"
    min_capacity = "1"
  }
}

resource "aws_lambda_function" "fn" {
  for_each = var.functions

  function_name = "bf-dogfood-fn-${each.key}"
  role          = var.exec_role_arn
  runtime       = "python3.12"
  handler       = "lambda_function.handler"
  filename      = var.lambda_zip_path
  memory_size   = 128
  timeout       = 3
  tags          = merge(local.protected, { group = "dogfood-fn" })
}

resource "aws_dynamodb_table" "t" {
  for_each = var.tables

  name         = "bf-dogfood-tbl-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  tags         = merge(local.protected, { group = "dogfood-tbl", role = each.value.role, note = each.value.note })

  attribute {
    name = "id"
    type = "S"
  }

  # The delete lookup needs a backup that does not share the table's fate (PITR).
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_security_group" "sg" {
  for_each = var.security_groups

  name        = "bf-dogfood-sg-${each.key}"
  description = "Dogfood canary security group (no rules, default VPC)"
  tags        = merge(local.protected, { group = "dogfood-sg" })
}
