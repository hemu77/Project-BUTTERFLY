variable "name_prefix" {
  description = "Prefix for every estate resource. Must NOT start with butterfly- (that namespace is Butterfly's own and is denied to the deploy role)."
  type        = string
  default     = "bf-sbx"

  validation {
    condition     = !startswith(var.name_prefix, "butterfly")
    error_message = "Estate resources must not use the butterfly namespace."
  }
}

variable "name_suffix" {
  description = "Suffix that makes S3 bucket names globally unique, for example the account id."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{6,20}$", var.name_suffix))
    error_message = "name_suffix must be 6-20 lowercase alphanumerics."
  }
}

variable "lambda_exec_role_arn" {
  description = "Execution role for the estate functions, created outside this root (infra/envs/sandbox/iam output estate_lambda_exec_role_arn)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.lambda_exec_role_arn)) && !can(regex(":role/butterfly", var.lambda_exec_role_arn))
    error_message = "An exact IAM role ARN outside the butterfly namespace."
  }
}

variable "lambda_zip_path" {
  description = "Path to a prebuilt deployment zip. archive_file is not allowed by the scanner, so the zip is built outside Terraform."
  type        = string
}

variable "lambda_zip_base64sha256" {
  description = "Optional base64 sha256 of the zip, so code changes show in a plan."
  type        = string
  default     = null
}

variable "enable_replays" {
  description = "Create the three replay estates (S3-2017, GitLab, PocketOS)."
  type        = bool
  default     = true
}

variable "extra_lambda_groups" {
  description = "Additional Lambda function groups."
  type = map(object({
    count        = number
    env          = string
    role         = string
    min_capacity = number
  }))
  default = {}
}

variable "extra_tags" {
  description = "Tags added to every resource, for example project and butterfly-spike."
  type        = map(string)
  default     = {}
}
