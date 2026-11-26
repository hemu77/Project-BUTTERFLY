# The locked dogfood log (AGENTS.md "Dogfood"; PLAN.md WP5, WP7).
#
# One S3 bucket with Object Lock in GOVERNANCE mode. minter/ledger.py S3ObjectLockStore writes each
# entry once (IfNoneMatch "*") with its own retain-until date; the default retention below is the
# backstop for any object written without one. The name starts with "butterfly-", so it is matched by
# `arn:aws:s3:::butterfly-*` in `butterfly_arns` (infra/modules/iam_workload/main.tf): the deploy role,
# every minted session policy and the per-change boundary deny every action on it, and the verdict
# refuses any plan that touches it (SIG-SELF). engine.signatures.dogfood_bucket_name is the Python
# copy of the name below (tested equal).
#
# Resource names checked against the Terraform AWS provider 5.x docs (aws_s3_bucket
# object_lock_enabled, aws_s3_bucket_object_lock_configuration, aws_s3_bucket_versioning,
# aws_s3_bucket_public_access_block, aws_s3_bucket_server_side_encryption_configuration,
# aws_s3_bucket_ownership_controls, aws_s3_bucket_policy) and the S3 Object Lock user guide:
# Object Lock can only be enabled with versioning, and versioning cannot be suspended afterwards.

locals {
  bucket_name = "${var.butterfly_prefix}-dogfood-${var.account_id}"
  bucket_arn  = "arn:aws:s3:::${local.bucket_name}"
  objects_arn = "${local.bucket_arn}/*"
}

resource "aws_s3_bucket" "log" {
  bucket              = local.bucket_name
  object_lock_enabled = true
  force_destroy       = false # never: locked entries are evidence
  tags                = merge({ project = "butterfly", component = "dogfood-log" }, var.tags)
}

resource "aws_s3_bucket_versioning" "log" {
  bucket = aws_s3_bucket.log.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "log" {
  bucket = aws_s3_bucket.log.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.log]
}

resource "aws_s3_bucket_public_access_block" "log" {
  bucket                  = aws_s3_bucket.log.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "log" {
  bucket = aws_s3_bucket.log.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "log" {
  bucket = aws_s3_bucket.log.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # SSE-S3: no customer key to pay for or to lose
    }
  }
}

# Only the minter writes. Nobody deletes, bypasses governance retention, adds a lifecycle rule (which
# could expire entries), or changes Object Lock or versioning through this bucket.
# RESIDUAL RISK (break-glass, documented in infra/README.md): s3:PutBucketPolicy and
# s3:DeleteBucketPolicy are NOT denied, so an account administrator can remove this policy. That is the
# intended path to clean up a sandbox account. After removing it, anyone who also holds
# s3:BypassGovernanceRetention can delete locked entries (GOVERNANCE, not COMPLIANCE). CloudTrail records
# the policy change; the hash chain, the version check and every published Dogfood-Head anchor detect
# a removed entry.
resource "aws_s3_bucket_policy" "log" {
  bucket = aws_s3_bucket.log.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "MinterAppendsAndReads"
          Effect    = "Allow"
          Principal = { AWS = var.writer_principal_arns }
          Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"]
          Resource  = local.objects_arn
        },
        {
          Sid       = "MinterListsVersions"
          Effect    = "Allow"
          Principal = { AWS = var.writer_principal_arns }
          Action    = ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketVersioning"]
          Resource  = local.bucket_arn
        },
      ],
      length(var.reader_principal_arns) == 0 ? [] : [
        {
          Sid       = "ReadersExport"
          Effect    = "Allow"
          Principal = { AWS = var.reader_principal_arns }
          Action    = ["s3:GetObject", "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketVersioning"]
          Resource  = [local.bucket_arn, local.objects_arn]
        },
      ],
      [
        {
          Sid       = "OnlyTheMinterWrites"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold"]
          Resource  = local.objects_arn
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = var.writer_principal_arns } }
        },
        {
          Sid       = "NobodyDeletesOrBypassesRetention"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"]
          Resource  = local.objects_arn
        },
        {
          Sid       = "NobodyChangesLifecycleLockOrVersioning"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:PutLifecycleConfiguration", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning"]
          Resource  = local.bucket_arn
        },
        {
          Sid       = "TlsOnly"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [local.bucket_arn, local.objects_arn]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
      ],
    )
  })

  # The configuration this policy freezes must exist before the deny lands.
  depends_on = [
    aws_s3_bucket_public_access_block.log,
    aws_s3_bucket_versioning.log,
    aws_s3_bucket_object_lock_configuration.log,
  ]
}
