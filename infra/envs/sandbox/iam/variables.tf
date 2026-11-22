variable "workload_account_id" {
  type = string
}

variable "minter_principal_arn" {
  type = string
}

variable "plan_trusted_principal_arns" {
  type = list(string)
}

variable "developer_trusted_principal_arns" {
  type = list(string)
}

variable "should_tier_allow_lambda_create_passrole" {
  description = "SHOULD TIER, default off. See the module variable of the same name."
  type        = bool
  default     = false
}

variable "estate_name_prefix" {
  description = "Must match the estate module's name_prefix."
  type        = string
  default     = "bf-sbx"
}

variable "common_tags" {
  type    = map(string)
  default = { project = "butterfly" }
}

variable "state_backend" {
  description = "Optional isolated S3 backend for the trusted runner."
  type = object({
    runner_arn = string
    bucket     = string
    key        = string
  })
  default = null
}
