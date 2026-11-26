variable "account_id" {
  type = string
}

variable "exec_role_arn" {
  description = "Lambda execution role created (and tagged) by 01_setup.sh."
  type        = string
}

variable "create_table2" {
  description = "The create step adds this table."
  type        = bool
  default     = false
}

variable "lambda_zip_path" {
  description = "Prebuilt zip, built by 01_setup.sh (no archive_file)."
  type        = string
  default     = "../build/fn.zip"
}

variable "fn_count" {
  description = "Number of spike functions. Setup uses 4; the delete step goes to 3."
  type        = number
  default     = 4
}

variable "fn0_timeout" {
  description = "Timeout of function 0. The update step changes it."
  type        = number
  default     = 3
}

variable "table_class" {
  description = "Table class of the spike table. null keeps the current class; the update_table step sets it."
  type        = string
  default     = null
}

variable "table_hash_key" {
  description = "Changing this forces table replacement (planned only to prove the builder refuses it)."
  type        = string
  default     = "id"
}

variable "bulk_count" {
  description = "Functions for the 20-resource delete under a per-change role."
  type        = number
  default     = 20
}
