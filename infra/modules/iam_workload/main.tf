locals {
  acct = var.workload_account_id

  passrole_on = var.should_tier_allow_lambda_create_passrole && length(var.lambda_create_passable_role_arns) > 0

  mutating_actions = sort(distinct(flatten(values(var.supported_mutating_actions))))
  read_actions     = sort(distinct(var.metadata_read_actions))

  boundary_name = "${var.change_role_prefix}boundary"
  boundary_arn  = "arn:aws:iam::${local.acct}:policy/${local.boundary_name}"

  chg_role_arn_pattern = "arn:aws:iam::${local.acct}:role/${var.change_role_prefix}*"
  deploy_role_name     = "${var.butterfly_prefix}-deploy"
  deploy_role_arn      = "arn:aws:iam::${local.acct}:role/${local.deploy_role_name}"

  # Every resource that belongs to Butterfly itself.
  butterfly_arns = concat([
    "arn:aws:iam::${local.acct}:role/${var.butterfly_prefix}-*",
    "arn:aws:iam::${local.acct}:policy/${var.butterfly_prefix}-*",
    "arn:aws:lambda:${var.region}:${local.acct}:function:${var.butterfly_prefix}-*",
    "arn:aws:dynamodb:${var.region}:${local.acct}:table/${var.butterfly_prefix}-*",
    "arn:aws:logs:${var.region}:${local.acct}:log-group:/aws/lambda/${var.butterfly_prefix}-*",
    "arn:aws:s3:::${var.butterfly_prefix}-*",
    "arn:aws:s3:::${var.butterfly_prefix}-*/*",
  ], var.state_backend == null ? [] : [local.backend_bucket, "${local.backend_bucket}/*"])

  # Shared deny statements, built once.
  deny_data_reads = {
    Sid      = "DenyDataReads"
    Effect   = "Deny"
    Action   = sort(var.data_read_deny_actions)
    Resource = "*"
  }

  # Block any request that carries a protected tag key (create with tags,
  # TagResource, UntagResource), for any action. Read-only roles and the boundary.
  deny_protected_tag_keys = {
    Sid      = "DenyProtectedTagKeys"
    Effect   = "Deny"
    Action   = "*"
    Resource = "*"
    Condition = {
      "ForAnyValue:StringEquals" = { "aws:TagKeys" = var.protected_tag_keys }
    }
  }

  # The same, named action by action, for the deploy role (minted keys) and the boundary
  # (per-change roles): protected-tag changes are never made with a minted key in v1 (the
  # comparator sends them to NEEDS-TWO; a co-signed path is should-tier).
  deny_protected_tag_changes = {
    Sid    = "DenyProtectedTagChanges"
    Effect = "Deny"
    Action = [
      "lambda:TagResource", "lambda:UntagResource",
      "dynamodb:TagResource", "dynamodb:UntagResource",
      "ec2:CreateTags", "ec2:DeleteTags",
      "s3:PutBucketTagging", # also authorizes the DeleteBucketTagging operation
    ]
    Resource = "*"
    Condition = {
      "ForAnyValue:StringEquals" = { "aws:TagKeys" = var.protected_tag_keys }
    }
  }

  # These calls replace or wipe a whole tag set without naming keys, so the
  # key condition above cannot see them. s3:PutBucketTagging authorizes both the
  # PutBucketTagging and DeleteBucketTagging operations (there is no s3:DeleteBucketTagging action).
  deny_tag_set_wipes = {
    Sid      = "DenyWholeTagSetCalls"
    Effect   = "Deny"
    Action   = ["s3:PutBucketTagging"]
    Resource = "*"
  }

  # ec2:DeleteTags with no tag keys deletes every tag on the resource.
  deny_ec2_delete_all_tags = {
    Sid       = "DenyEc2DeleteTagsWithoutKeys"
    Effect    = "Deny"
    Action    = ["ec2:DeleteTags"]
    Resource  = "*"
    Condition = { Null = { "aws:TagKeys" = "true" } }
  }

  deny_butterfly_arns = {
    Sid      = "DenyAllOnButterflyResources"
    Effect   = "Deny"
    Action   = "*"
    Resource = local.butterfly_arns
  }

  deny_iam = {
    Sid      = "DenyAllIam"
    Effect   = "Deny"
    Action   = ["iam:*", "sts:AssumeRole*"]
    Resource = "*"
  }

  readonly_allow = {
    Sid      = "AllowConfigurationReadsOnly"
    Effect   = "Allow"
    Action   = local.read_actions
    Resource = "*"
  }

  assume_from = { for k, v in {
    plan      = var.plan_trusted_principal_arns
    developer = var.developer_trusted_principal_arns
    } : k => jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect    = "Allow"
        Principal = { AWS = v }
        Action    = "sts:AssumeRole"
      }]
  }) }
}

# ---------------------------------------------------------------- boundary
resource "aws_iam_policy" "boundary" {
  name        = local.boundary_name
  description = "Permissions boundary for every per-change role. Mutating actions of supported types only."
  tags        = var.tags

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowSupportedMutatingActions"
        Effect   = "Allow"
        Action   = local.mutating_actions
        Resource = "*"
      },
      local.readonly_allow,
      local.deny_data_reads,
      local.deny_iam,
      local.deny_butterfly_arns,
      local.deny_protected_tag_keys,
      local.deny_protected_tag_changes,
      local.deny_tag_set_wipes,
      local.deny_ec2_delete_all_tags,
    ]
  })
}

# ------------------------------------------------------------- deploy role
resource "aws_iam_role" "deploy" {
  name                 = local.deploy_role_name
  description          = "Assumed only by the minter, always with a session policy derived from one plan."
  max_session_duration = 3600
  tags                 = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyTheMinter"
      Effect    = "Allow"
      Principal = { AWS = var.minter_principal_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "deploy" {
  name = "ceiling"
  role = aws_iam_role.deploy.id

  # A ceiling, not a grant of intent: the session policy narrows it to one plan.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "CeilingMutatingActions"
          Effect   = "Allow"
          Action   = local.mutating_actions
          Resource = "*"
        },
        local.readonly_allow,
      ],
      local.passrole_on ? [{
        Sid       = "ShouldTierPassExecutionRolesToLambdaOnly"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = var.lambda_create_passable_role_arns
        Condition = { StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" } }
      }] : [],
      [
        local.deny_data_reads,
        local.deny_butterfly_arns,
        local.deny_protected_tag_changes,
        local.deny_tag_set_wipes,
        local.deny_ec2_delete_all_tags,
        # Off (must tier): every IAM action and role chaining denied. On (should tier): every IAM
        # action on any other resource denied; the passable roles get PassRole only (no other Allow).
        jsondecode(local.passrole_on ? jsonencode({
          Sid         = "DenyIamExceptPassableRoles"
          Effect      = "Deny"
          Action      = ["iam:*"]
          NotResource = var.lambda_create_passable_role_arns
        }) : jsonencode(local.deny_iam)),
        {
          Sid      = "DenyRoleChaining"
          Effect   = "Deny"
          Action   = ["sts:AssumeRole*"]
          Resource = "*"
        },
      ],
    )
  })
}

# ----------------------------------------------- read-only plan + developer
resource "aws_iam_role" "plan" {
  name                 = "${var.butterfly_prefix}-plan"
  description          = "Read-only. Used to produce the trusted plan."
  max_session_duration = 3600
  assume_role_policy   = local.assume_from["plan"]
  tags                 = var.tags
}

resource "aws_iam_role" "developer" {
  name                 = "${var.butterfly_prefix}-developer"
  description          = "Read-only. Humans looking at the estate."
  max_session_duration = 3600
  assume_role_policy   = local.assume_from["developer"]
  tags                 = var.tags
}

resource "aws_iam_role_policy" "readonly" {
  for_each = { plan = aws_iam_role.plan.id, developer = aws_iam_role.developer.id }

  name = "readonly-with-data-read-deny"
  role = each.value

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.readonly_allow,
      local.deny_data_reads,
      local.deny_protected_tag_keys,
      local.deny_tag_set_wipes,
      local.deny_ec2_delete_all_tags,
    ]
  })
}

# ------------------------------------------------------------ minter policy
resource "aws_iam_policy" "minter_identity" {
  name        = "${var.butterfly_prefix}-minter-identity"
  description = "Minter may create roles only with the boundary and the change prefix."
  tags        = var.tags

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CreateChangeRolesWithBoundaryOnly"
        Effect   = "Allow"
        Action   = "iam:CreateRole"
        Resource = local.chg_role_arn_pattern
        Condition = {
          StringEquals = { "iam:PermissionsBoundary" = local.boundary_arn }
        }
      },
      {
        # No iam:UpdateAssumeRolePolicy: trust is set once, at CreateRole.
        Sid    = "ManageChangeRoles"
        Effect = "Allow"
        Action = [
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:DeleteRole",
          "iam:TagRole",
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:ListRolePolicies",
        ]
        Resource = local.chg_role_arn_pattern
      },
      {
        Sid      = "AssumeDeployRole"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = local.deploy_role_arn
      },
      {
        # minter/formal_check.py: IAM Access Analyzer custom policy checks on every policy before a
        # key. Read-only, no resource types (Service Authorization Reference, list_accessanalyzer),
        # hence "*". Billed per call. Needs the author's approval before apply (AGENTS.md: IAM).
        Sid      = "FormalPolicyChecks"
        Effect   = "Allow"
        Action   = ["access-analyzer:CheckAccessNotGranted", "access-analyzer:CheckNoNewAccess"]
        Resource = "*"
      },
      {
        Sid       = "DenyCreateRoleWithoutBoundary"
        Effect    = "Deny"
        Action    = "iam:CreateRole"
        Resource  = "*"
        Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.boundary_arn } }
      },
      {
        Sid      = "DenyBoundaryRemovalOrSwap"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"]
        Resource = "*"
      },
      {
        Sid    = "DenyIamOnButterflyCoreResources"
        Effect = "Deny"
        Action = "iam:*"
        Resource = [
          local.deploy_role_arn,
          "arn:aws:iam::${local.acct}:role/${var.butterfly_prefix}-plan",
          "arn:aws:iam::${local.acct}:role/${var.butterfly_prefix}-developer",
          "arn:aws:iam::${local.acct}:role/${var.butterfly_prefix}-minter-iam",
          local.boundary_arn,
        ]
      },
      local.deny_protected_tag_keys,
    ]
  })
}

resource "aws_iam_role" "minter_iam" {
  count = var.create_minter_iam_role ? 1 : 0

  name                 = "${var.butterfly_prefix}-minter-iam"
  description          = "Carries the minter identity policy inside the workload account."
  max_session_duration = 3600
  tags                 = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.minter_principal_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "minter_iam" {
  count = var.create_minter_iam_role ? 1 : 0

  role       = aws_iam_role.minter_iam[0].name
  policy_arn = aws_iam_policy.minter_identity.arn
}
