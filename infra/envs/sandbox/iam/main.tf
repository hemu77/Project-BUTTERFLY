provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = var.common_tags
  }
}

module "iam_workload" {
  source = "../../../modules/iam_workload"

  workload_account_id              = var.workload_account_id
  minter_principal_arn             = var.minter_principal_arn
  plan_trusted_principal_arns      = var.plan_trusted_principal_arns
  developer_trusted_principal_arns = var.developer_trusted_principal_arns
  state_backend                    = var.state_backend

  # SHOULD TIER, off by default: no iam:PassRole on the deploy role in v1.
  should_tier_allow_lambda_create_passrole = var.should_tier_allow_lambda_create_passrole
  lambda_create_passable_role_arns         = var.should_tier_allow_lambda_create_passrole ? [aws_iam_role.estate_lambda_exec.arn] : []
}

# Execution role for the sandbox estate's functions. It lives here, not in the estate root,
# because any IAM resource in a plan (even a no-op) makes the EffectSet UNKNOWN, which would
# refuse every estate change. Applied by an admin, never through Butterfly. No policies attached.
resource "aws_iam_role" "estate_lambda_exec" {
  name = "${var.estate_name_prefix}-lambda-exec"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
