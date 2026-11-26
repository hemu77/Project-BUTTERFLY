variable "account_id" {
  description = "Account that holds the log. Part of the bucket name (S3 names are global)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "butterfly_prefix" {
  description = "Fixed: engine.types.BUTTERFLY_PREFIX is this value plus \"-\". The bucket must carry it to be covered by butterfly_arns and SIG-SELF."
  type        = string
  default     = "butterfly"

  validation {
    condition     = var.butterfly_prefix == "butterfly"
    error_message = "butterfly_prefix is fixed to \"butterfly\": the engine's SIG-SELF rule and butterfly_arns use the same prefix."
  }
}

variable "retention_days" {
  description = "Default GOVERNANCE retention in days. Equal to minter/ledger.py RETENTION (tested)."
  type        = number
  default     = 35

  validation {
    condition     = var.retention_days == 35
    error_message = "retention_days must equal minter/ledger.py RETENTION (35 days, covers judging); change both together."
  }
}

variable "writer_principal_arns" {
  description = "The minter identity: the only principals that may put objects. IAM role or user ARNs (for a role, the role ARN, which is aws:PrincipalArn for its sessions)."
  type        = list(string)

  validation {
    condition = length(var.writer_principal_arns) > 0 && alltrue([for a in var.writer_principal_arns :
      can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", a))
    ])
    error_message = "Give at least one exact IAM role or user ARN, no wildcards."
  }
}

variable "reader_principal_arns" {
  description = "Optional principals in other accounts that may export the log. Same-account administrators read with their own identity policy."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([for a in var.reader_principal_arns :
      can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", a))
    ])
    error_message = "Exact IAM role or user ARNs only, no wildcards."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}
