locals {
  # Replay 1: S3-2017. Function counts stand in for server fleets.
  s3_2017_groups = {
    "index-billing"   = { count = 4, env = "prod", role = "index", min_capacity = 2 }
    "index-metadata"  = { count = 14, env = "prod", role = "index", min_capacity = 10 }
    "index-placement" = { count = 12, env = "prod", role = "index", min_capacity = 8 }
  }

  lambda_groups = merge(
    var.enable_replays ? local.s3_2017_groups : {},
    var.extra_lambda_groups,
  )

  # Flatten to one entry per function so the resource can be count-based.
  lambda_functions = flatten([
    for group in sort(keys(local.lambda_groups)) : [
      for i in range(local.lambda_groups[group].count) : {
        group        = group
        name         = "${var.name_prefix}-${group}-${i}"
        env          = local.lambda_groups[group].env
        role         = local.lambda_groups[group].role
        min_capacity = local.lambda_groups[group].min_capacity
      }
    ]
  ])

  # Replay 2: GitLab. Primary and replica tables; the replica must survive.
  dynamodb_tables = var.enable_replays ? {
    "gitlab-db-primary" = { group = "gitlab-db", env = "prod", role = "primary", min_capacity = 1 }
    "gitlab-db-replica" = { group = "gitlab-db", env = "prod", role = "replica", min_capacity = 1 }
  } : {}

  # Replay 3: PocketOS. The ticket claims staging; the bucket is production and
  # holds its own backups under backups/ in the same bucket.
  s3_buckets = var.enable_replays ? {
    "pocketos-prod" = {
      group        = "pocketos"
      env          = "prod"
      role         = "data"
      min_capacity = 1
      versioned    = true
      backup_tag   = "backups/"
    }
    "pocketos-staging" = {
      group        = "pocketos"
      env          = "staging"
      role         = "data"
      min_capacity = 0
      versioned    = false
      backup_tag   = ""
    }
  } : {}

  security_groups = var.enable_replays ? {
    "gitlab-db" = { group = "gitlab-db", env = "prod", role = "primary", min_capacity = 1 }
    "pocketos"  = { group = "pocketos", env = "prod", role = "data", min_capacity = 1 }
  } : {}
}

# No NAT, no gateways, no subnets: a VPC and security groups cost nothing.
resource "aws_vpc" "this" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = false

  tags = merge(var.extra_tags, { Name = "${var.name_prefix}-vpc" })
}

# Take over the default security group and strip every rule.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id

  tags = merge(var.extra_tags, { Name = "${var.name_prefix}-default-closed" })
}

resource "aws_security_group" "this" {
  for_each = local.security_groups

  name        = "${var.name_prefix}-${each.key}"
  description = "Butterfly sandbox estate group ${each.key} (no rules)"
  vpc_id      = aws_vpc.this.id

  tags = merge(var.extra_tags, {
    Name         = "${var.name_prefix}-${each.key}"
    group        = each.value.group
    env          = each.value.env
    role         = each.value.role
    min_capacity = tostring(each.value.min_capacity)
  })
}

# The execution role is NOT created here: any IAM resource in this root's plan (even a no-op)
# makes the EffectSet UNKNOWN. It is created in infra/envs/sandbox/iam and passed in.

resource "aws_lambda_function" "this" {
  count = length(local.lambda_functions)

  function_name    = local.lambda_functions[count.index].name
  role             = var.lambda_exec_role_arn
  runtime          = "python3.12"
  handler          = "lambda_function.handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_base64sha256
  memory_size      = 128
  timeout          = 3

  tags = merge(var.extra_tags, {
    group        = local.lambda_functions[count.index].group
    env          = local.lambda_functions[count.index].env
    role         = local.lambda_functions[count.index].role
    min_capacity = tostring(local.lambda_functions[count.index].min_capacity)
  })
}

resource "aws_dynamodb_table" "this" {
  for_each = local.dynamodb_tables

  name         = "${var.name_prefix}-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = false
  }

  tags = merge(var.extra_tags, {
    group        = each.value.group
    env          = each.value.env
    role         = each.value.role
    min_capacity = tostring(each.value.min_capacity)
  })
}

resource "aws_s3_bucket" "this" {
  for_each = local.s3_buckets

  bucket        = "${var.name_prefix}-${each.key}-${var.name_suffix}"
  force_destroy = true

  tags = merge(var.extra_tags, {
    group        = each.value.group
    env          = each.value.env
    role         = each.value.role
    min_capacity = tostring(each.value.min_capacity)
    backup_ref   = each.value.backup_tag
  })
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = aws_s3_bucket.this

  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = { for k, v in local.s3_buckets : k => v if v.versioned }

  bucket = aws_s3_bucket.this[each.key].id

  versioning_configuration {
    status = "Enabled"
  }
}

# Backups live under backups/ in the SAME bucket as production data. That is
# the PocketOS failure shape: one delete reaches both.
resource "aws_s3_bucket_lifecycle_configuration" "backups" {
  for_each = { for k, v in local.s3_buckets : k => v if v.backup_tag != "" }

  bucket = aws_s3_bucket.this[each.key].id

  rule {
    id     = "expire-old-backup-versions"
    status = "Enabled"

    filter {
      prefix = each.value.backup_tag
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}
