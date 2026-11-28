variable "workload_account_id" {
  description = "Workload account id. ARNs in policies are pinned to it, never '*'."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.workload_account_id))
    error_message = "workload_account_id must be 12 digits."
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "minter_principal_arn" {
  description = "The only principal the deploy role trusts (the minter's role)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/.+$", var.minter_principal_arn))
    error_message = "minter_principal_arn must be an IAM role or user ARN."
  }
}

variable "plan_trusted_principal_arns" {
  description = "Principals that may assume the read-only plan role (the trusted runner)."
  type        = list(string)

  validation {
    condition     = length(var.plan_trusted_principal_arns) > 0 && alltrue([for a in var.plan_trusted_principal_arns : can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/.+$", a))])
    error_message = "Give at least one IAM role or user ARN."
  }
}

variable "developer_trusted_principal_arns" {
  description = "Principals that may assume the read-only developer role."
  type        = list(string)

  validation {
    condition     = length(var.developer_trusted_principal_arns) > 0 && alltrue([for a in var.developer_trusted_principal_arns : can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/.+$", a))])
    error_message = "Give at least one IAM role or user ARN."
  }
}

variable "create_minter_iam_role" {
  description = "Create butterfly-minter-iam in this account, trusted by the minter and carrying the minter identity policy. Needed because the minter lives in the tooling account and IAM calls here need a role here."
  type        = bool
  default     = true
}

variable "butterfly_prefix" {
  description = "Name prefix of Butterfly's own resources. Fixed: engine.types.BUTTERFLY_PREFIX (the verdict's SIG-SELF rule) is this value plus \"-\"."
  type        = string
  default     = "butterfly"

  validation {
    condition     = var.butterfly_prefix == "butterfly"
    error_message = "butterfly_prefix is fixed to \"butterfly\": the engine's SIG-SELF rule uses the same prefix."
  }
}

variable "change_role_prefix" {
  description = "Name prefix of per-change roles. Must start with butterfly_prefix."
  type        = string
  default     = "butterfly-chg-"
}

# SHOULD TIER ONLY. AGENTS.md: no IAM in v1. Lambda creates/replaces need iam:PassRole; creates are
# should-tier, so this stays false for the must tier. Even when true, every minted session policy
# denies iam:* (minter/policy.py), and the boundary denies iam:* for per-change roles.
variable "should_tier_allow_lambda_create_passrole" {
  description = "SHOULD TIER, default off. When true, the deploy role ceiling allows iam:PassRole of exactly lambda_create_passable_role_arns to lambda.amazonaws.com. When false, the deploy role denies every IAM action."
  type        = bool
  default     = false
}

variable "lambda_create_passable_role_arns" {
  description = "Lambda execution roles the deploy role may pass, ONLY when should_tier_allow_lambda_create_passrole is true. Exact role ARNs in the workload account, no wildcards, never Butterfly's own roles."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([for a in var.lambda_create_passable_role_arns :
      can(regex("^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", a)) && !can(regex(":role/butterfly", a))
    ])
    error_message = "Exact IAM role ARNs only: no wildcards, no paths, never a butterfly* role."
  }
}

variable "protected_tag_keys" {
  type    = list(string)
  default = ["group", "env", "role", "min_capacity"]
}

# Must cover every entry of minter/policy.py DENY_DATA_READS (plus s3:GetObject); enforced by
# tests/test_infra.py. This list may be longer: it is not bound by the 2,048-char session limit.
# IAM action names only, never API operation names (tests/test_iam_action_names.py): the DynamoDB
# TransactGetItems operation is authorized by dynamodb:GetItem, and the PartiQL operations
# ExecuteStatement/BatchExecuteStatement/ExecuteTransaction by dynamodb:PartiQL* (Service
# Authorization Reference, list_amazondynamodb). FAILURES.md 2026-11-28.
variable "data_read_deny_actions" {
  description = "Data-read actions explicitly denied on the plan, developer, deploy and boundary policies."
  type        = list(string)
  default = [
    "s3:GetObject*",
    "secretsmanager:GetSecretValue",
    "secretsmanager:BatchGetSecretValue",
    "ssm:GetParameter*",
    "dynamodb:GetItem",
    "dynamodb:BatchGetItem",
    "dynamodb:Query",
    "dynamodb:Scan",
    "dynamodb:PartiQLSelect", # IAM action for PartiQL reads (ExecuteStatement, BatchExecuteStatement, ExecuteTransaction)
    "dynamodb:GetRecords",
    "kinesis:GetRecords",
    "logs:GetLogEvents",
    "logs:FilterLogEvents",
    "logs:GetLogRecord",
    "logs:StartQuery",
    "logs:GetQueryResults",
    "logs:StartLiveTail",
    "kms:Decrypt",
    "lambda:GetFunction",
  ]
}

# Exactly the must-tier (delete/update) actions of minter/action_map.py; tests/test_infra.py checks
# equality both ways. No create actions (v1 is delete/update only), no IAM, no object-level S3 writes,
# no s3:PutBucketTagging (it replaces the whole tag set, protected keys included; it also authorizes
# the DeleteBucketTagging operation, which has no IAM action of its own).
variable "supported_mutating_actions" {
  description = "Mutating actions per supported resource type: exactly what minter/action_map.py can grant."
  type        = map(list(string))
  default = {
    lambda = [
      "lambda:DeleteFunction",
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:PutFunctionConcurrency",
      "lambda:DeleteFunctionConcurrency",
      "lambda:TagResource",
      "lambda:UntagResource",
    ]
    dynamodb = [
      "dynamodb:DeleteTable",
      "dynamodb:UpdateTable",
      "dynamodb:UpdateContinuousBackups",
      "dynamodb:UpdateTimeToLive",
      "dynamodb:TagResource",
      "dynamodb:UntagResource",
    ]
    s3 = [
      "s3:DeleteBucket",
      "s3:PutLifecycleConfiguration",
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
    ]
    ec2 = [
      "ec2:DeleteSecurityGroup",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "ec2:CreateTags",
      "ec2:DeleteTags",
    ]
  }
}

# Configuration reads only. Terraform cannot refresh or apply without them. Must cover every read in
# minter/action_map.py (tests/test_infra.py). lambda:GetFunction is NOT here and is denied: it returns
# a code download URL. The provider's refresh calls it, so plans that refresh Lambda functions under
# the plan role are predicted to fail (FAILURES.md 2026-11-22); Spike A confirms.
variable "metadata_read_actions" {
  type = list(string)
  default = [
    "lambda:GetFunctionConfiguration",
    "lambda:GetFunctionCodeSigningConfig",
    "lambda:GetFunctionConcurrency",
    "lambda:GetPolicy",
    "lambda:GetRuntimeManagementConfig",
    "lambda:ListTags",
    "lambda:ListVersionsByFunction",
    "dynamodb:DescribeTable",
    "dynamodb:DescribeContributorInsights",
    "dynamodb:DescribeKinesisStreamingDestination",
    "dynamodb:DescribeTableReplicaAutoScaling",
    "dynamodb:DescribeContinuousBackups",
    "dynamodb:DescribeTimeToLive",
    "dynamodb:ListTagsOfResource",
    "s3:ListBucket",
    "s3:GetBucketLocation",
    "s3:GetBucketTagging",
    "s3:GetBucketVersioning",
    "s3:GetLifecycleConfiguration",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketAcl",
    "s3:GetBucketPolicy",
    "s3:GetBucketCORS",
    "s3:GetBucketWebsite",
    "s3:GetBucketLogging",
    "s3:GetBucketObjectLockConfiguration",
    "s3:GetBucketOwnershipControls",
    "s3:GetEncryptionConfiguration",
    "s3:GetReplicationConfiguration",
    "s3:GetAccelerateConfiguration",
    "s3:GetBucketRequestPayment",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSecurityGroupRules",
    "ec2:DescribeVpcs",
    "ec2:DescribeTags",
    "tag:GetResources",
  ]
}

variable "tags" {
  type    = map(string)
  default = {}
}
