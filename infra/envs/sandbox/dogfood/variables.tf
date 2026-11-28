variable "workload_account_id" {
  type = string
}

variable "minter_writer_arns" {
  description = "The minter identity (in the spike: the role or user that runs gate.py in CloudShell)."
  type        = list(string)
}

variable "reader_principal_arns" {
  type    = list(string)
  default = []
}

variable "common_tags" {
  type    = map(string)
  default = { project = "butterfly" }
}
