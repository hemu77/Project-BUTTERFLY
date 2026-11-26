variable "exec_role_arn" {
  description = "Spike A's tagged Lambda execution role (spikes/spike_a/01_setup.sh)."
  type        = string
}

variable "lambda_zip_path" {
  description = "Prebuilt zip from spikes/spike_a/01_setup.sh (no archive_file)."
  type        = string
  default     = "../../spike_a/build/fn.zip"
}

variable "functions" {
  description = "Suffixes of the canary functions that should exist."
  type        = set(string)
}

variable "tables" {
  description = "Canary tables that should exist: suffix -> tag values."
  type = map(object({
    note = string
    role = string
  }))
}

variable "security_groups" {
  description = "Suffixes of the canary security groups that should exist."
  type        = set(string)
}
