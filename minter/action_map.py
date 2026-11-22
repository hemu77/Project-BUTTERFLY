"""Exact IAM actions per supported Terraform type (WP5).

Source: AWS Service Authorization Reference (list_awslambda, list_amazondynamodb, list_amazons3,
list_amazonec2) for action names and resource-level support, read 2026-11. The Pike project
(github.com/jameswoolfenden/pike, src/mapping/*.json) was NOT reachable from the build sandbox, so
the read sets are hand-derived from what the Terraform AWS provider calls on refresh/delete and are
to be proven by Spike A and IAM Access Analyzer. Unsupported type -> KeyError (caller: UNKNOWN).

Decision (2026-11-22, FAILURES.md): lambda:GetFunction stays DENIED in every minted key and in the
plan/developer roles, because its response carries a presigned download URL for the function code.
Refresh gets the configuration-only reads instead: GetFunctionConfiguration, GetPolicy, ListTags,
ListVersionsByFunction. The AWS provider's aws_lambda_function read calls GetFunction, so a refresh
(plan with refresh, or the read at the end of an update/create apply) is PREDICTED to fail with
AccessDenied. Deletes from a saved plan are predicted to work. Spike A must confirm or refute this;
nothing here may allow GetFunction to make it pass.
Must tier (v1) is DELETE and UPDATE only (PLAN.md). CREATE and REPLACE raise Unsupported for every
type: a create cannot be scoped to an exact ARN before it exists, and a name-prefix or "*" grant is a
wildcard the key holder controls. aws_s3_bucket UPDATE is Unsupported too: its only action,
s3:PutBucketTagging, replaces the whole tag set (protected keys included) and is denied by the
deploy role and the boundary.
"""
from __future__ import annotations

from engine.types import Action


class Unsupported(ValueError):
    """The (type, action) pair is outside the v1 must tier. Callers refuse (no key)."""

_LAMBDA_READS = (
    "lambda:GetFunctionCodeSigningConfig",
    "lambda:GetFunctionConfiguration",  # configuration only; never lambda:GetFunction (code URL)
    "lambda:GetPolicy",
    "lambda:GetRuntimeManagementConfig",
    "lambda:ListTags",
    "lambda:ListVersionsByFunction",
)
_DDB_READS = (
    "dynamodb:DescribeContinuousBackups",
    "dynamodb:DescribeContributorInsights",
    "dynamodb:DescribeKinesisStreamingDestination",
    "dynamodb:DescribeTable",
    "dynamodb:DescribeTableReplicaAutoScaling",
    "dynamodb:DescribeTimeToLive",
    "dynamodb:ListTagsOfResource",
)
_S3_BUCKET_READS = (
    "s3:GetAccelerateConfiguration",
    "s3:GetBucketAcl",
    "s3:GetBucketCORS",
    "s3:GetBucketLogging",
    "s3:GetBucketObjectLockConfiguration",
    "s3:GetBucketPolicy",
    "s3:GetBucketRequestPayment",
    "s3:GetBucketTagging",
    "s3:GetBucketVersioning",
    "s3:GetBucketWebsite",
    "s3:GetEncryptionConfiguration",
    "s3:GetLifecycleConfiguration",
    "s3:GetReplicationConfiguration",
    "s3:ListBucket",  # HeadBucket
)
_SG_READS = ("ec2:DescribeSecurityGroupRules", "ec2:DescribeSecurityGroups")  # no resource-level support

# Reads that cannot be resource-scoped: Resource "*" is allowed ONLY for these. Tested.
WILDCARD_RESOURCE_READS = frozenset(_SG_READS)

_SG_UPDATE = (
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateTags",
    "ec2:DeleteTags", "ec2:ModifySecurityGroupRules", "ec2:RevokeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupIngress", "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
    "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
)

# type -> (delete, update, reads). An empty tuple means Unsupported.
_RAW: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "aws_lambda_function": (
        ("lambda:DeleteFunction",),
        ("lambda:DeleteFunctionConcurrency", "lambda:PutFunctionConcurrency", "lambda:TagResource",
         "lambda:UntagResource", "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration"),
        _LAMBDA_READS,
    ),
    "aws_dynamodb_table": (
        ("dynamodb:DeleteTable",),
        ("dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:UpdateContinuousBackups",
         "dynamodb:UpdateTable", "dynamodb:UpdateTimeToLive"),
        _DDB_READS,
    ),
    "aws_s3_bucket": (
        ("s3:DeleteBucket",),
        (),  # only s3:PutBucketTagging (whole tag set): Unsupported in v1
        _S3_BUCKET_READS,
    ),
    "aws_security_group": (
        ("ec2:DeleteSecurityGroup",),
        _SG_UPDATE,
        _SG_READS,
    ),
    "aws_s3_bucket_lifecycle_configuration": (
        ("s3:PutLifecycleConfiguration",),  # DeleteBucketLifecycle maps to this action; no Delete* action exists
        ("s3:PutLifecycleConfiguration",),
        ("s3:GetLifecycleConfiguration",),
    ),
    "aws_s3_bucket_policy": (
        ("s3:DeleteBucketPolicy",),
        ("s3:PutBucketPolicy",),
        ("s3:GetBucketPolicy",),
    ),
}

SUPPORTED_TYPES = tuple(sorted(_RAW))


def mutating_actions(type_: str, action: Action) -> tuple[str, ...]:
    """Exact mutating actions for (type, action). KeyError for an unsupported type; Unsupported for
    CREATE, REPLACE, or an action the type does not support in v1."""
    delete, update, _ = _RAW[type_]
    acts = {Action.DELETE: delete, Action.UPDATE: update}.get(action, ())
    if not acts:
        raise Unsupported(f"{type_} {getattr(action, 'value', action)} is not supported in v1 (delete/update only)")
    return acts


def read_actions(type_: str) -> tuple[str, ...]:
    """Exact read actions Terraform needs to refresh the type. KeyError if unsupported."""
    return _RAW[type_][2]
