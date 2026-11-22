# Only the trusted runner may obtain this identity. The workload provider uses its own session.
variable "state_backend" {
  type = object({
    runner_arn = string
    bucket     = string
    key        = string
  })
  default = null
  validation {
    condition = var.state_backend == null ? true : (
      can(regex("^arn:aws:iam::[0-9]{12}:role/butterfly-runner$", var.state_backend.runner_arn)) &&
      can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.state_backend.bucket)) &&
      can(regex("^[A-Za-z0-9_./=-]{1,900}$", var.state_backend.key)) &&
      !startswith(var.state_backend.key, "/") && !endswith(var.state_backend.key, "/") &&
      alltrue([for part in split("/", var.state_backend.key) : !contains(["", ".", ".."], part)])
    )
    error_message = "Supply the exact butterfly-runner role ARN, a dedicated bucket name, and a literal state key."
  }
}

locals {
  backend_bucket = var.state_backend == null ? null : "arn:aws:s3:::${var.state_backend.bucket}"
  backend_state  = var.state_backend == null ? null : "${local.backend_bucket}/${var.state_backend.key}"
}

resource "aws_iam_role" "backend" {
  count = var.state_backend == null ? 0 : 1
  name  = "${var.butterfly_prefix}-state-backend"
  tags  = var.tags
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.state_backend.runner_arn }
    }]
  })
}

resource "aws_iam_role_policy" "backend" {
  count = var.state_backend == null ? 0 : 1
  name  = "one-state-and-lock"
  role  = aws_iam_role.backend[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:ListBucket", Resource = local.backend_bucket },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = local.backend_state },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${local.backend_state}.tflock" },
    ]
  })
}

output "backend_role_arn" {
  value = one(aws_iam_role.backend[*].arn)
}
