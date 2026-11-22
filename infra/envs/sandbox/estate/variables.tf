variable "name_suffix" {
  description = "Unique suffix for bucket names, for example the workload account id."
  type        = string
}

variable "lambda_exec_role_arn" {
  description = "Output estate_lambda_exec_role_arn of infra/envs/sandbox/iam."
  type        = string
}

variable "lambda_zip_path" {
  description = "Prebuilt zip (built outside Terraform)."
  type        = string
  default     = "../../../../spikes/spike_a/build/fn.zip"
}

variable "lambda_zip_base64sha256" {
  type    = string
  default = null
}

variable "common_tags" {
  type    = map(string)
  default = { project = "butterfly" }
}
