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
Decision (2026-11-25, FAILURES.md): Spike A confirmed it. The provider's update waiter and its final
read both call GetFunction, so aws_lambda_function UPDATE is NEEDS-TWO in v1: update_actions raises
Unsupported (engine.types.UPDATE_NEEDS_DENIED_READ). Its mapping below stays as the ceiling the
deploy role and boundary allow, so a later co-signed path needs no IAM change. Lambda must tier is
delete only.
Must tier (v1) is DELETE and UPDATE only (PLAN.md). CREATE and REPLACE raise Unsupported for every
type: a create cannot be scoped to an exact ARN before it exists, and a name-prefix or "*" grant is a
wildcard the key holder controls. aws_s3_bucket UPDATE is Unsupported too: its only action,
s3:PutBucketTagging, replaces the whole tag set (protected keys included) and is denied by the
deploy role and the boundary.
"""
from __future__ import annotations

import re
from typing import Iterable

from engine.types import PROTECTED_TAG_KEYS, UPDATE_NEEDS_DENIED_READ, Action, AttributeChange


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


# UPDATE grants follow the changed attributes: top-level attribute -> exact actions it needs.
# () = computed or Terraform-only (no API call of its own). An attribute not listed is Unsupported
# (e.g. lambda `role` needs iam:PassRole; `code_signing_config_arn` needs another action).
# Source: AWS provider resource update functions and the Service Authorization Reference, read
# 2026-11; to be confirmed by Spike A.
_LAMBDA_CODE = ("lambda:UpdateFunctionCode",)
_LAMBDA_CONFIG = ("lambda:UpdateFunctionConfiguration",)
_NONE: tuple[str, ...] = ()


def _attrs(group: tuple[str, ...], *names: str) -> dict[str, tuple[str, ...]]:
    return {n: group for n in names}


UPDATE_ATTRIBUTE_ACTIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "aws_lambda_function": {
        **_attrs(_LAMBDA_CODE, "filename", "s3_bucket", "s3_key", "s3_object_version", "image_uri",
                 "source_code_hash", "publish", "architectures"),
        **_attrs(_LAMBDA_CONFIG, "description", "environment", "handler", "memory_size", "runtime", "timeout",
                 "layers", "dead_letter_config", "tracing_config", "vpc_config", "ephemeral_storage",
                 "kms_key_arn", "file_system_config", "image_config", "logging_config", "snap_start"),
        "reserved_concurrent_executions": ("lambda:DeleteFunctionConcurrency", "lambda:PutFunctionConcurrency"),
        **_attrs(("lambda:TagResource", "lambda:UntagResource"), "tags", "tags_all"),
        **_attrs(_NONE, "arn", "id", "invoke_arn", "last_modified", "qualified_arn", "qualified_invoke_arn",
                 "signing_job_arn", "signing_profile_version_arn", "source_code_size", "version", "code_sha256",
                 "skip_destroy", "replace_security_groups_on_destroy", "replacement_security_group_ids",
                 "timeouts"),
    },
    "aws_dynamodb_table": {
        **_attrs(("dynamodb:UpdateTable",), "billing_mode", "read_capacity", "write_capacity",
                 "global_secondary_index", "attribute", "stream_enabled", "stream_view_type", "table_class",
                 "deletion_protection_enabled", "on_demand_throughput", "warm_throughput",
                 "server_side_encryption"),
        "ttl": ("dynamodb:UpdateTimeToLive",),
        "point_in_time_recovery": ("dynamodb:UpdateContinuousBackups",),
        **_attrs(("dynamodb:TagResource", "dynamodb:UntagResource"), "tags", "tags_all"),
        **_attrs(_NONE, "arn", "id", "stream_arn", "stream_label", "timeouts"),
    },
    "aws_security_group": {
        "ingress": ("ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
                    "ec2:UpdateSecurityGroupRuleDescriptionsIngress"),
        "egress": ("ec2:AuthorizeSecurityGroupEgress", "ec2:RevokeSecurityGroupEgress",
                   "ec2:UpdateSecurityGroupRuleDescriptionsEgress"),
        **_attrs(("ec2:CreateTags", "ec2:DeleteTags"), "tags", "tags_all"),
        **_attrs(_NONE, "arn", "id", "owner_id", "revoke_rules_on_delete", "timeouts"),
    },
    "aws_s3_bucket_lifecycle_configuration": {
        **_attrs(("s3:PutLifecycleConfiguration",), "rule", "expected_bucket_owner",
                 "transition_default_minimum_object_size"),
        **_attrs(_NONE, "id", "timeouts"),
    },
    "aws_s3_bucket_policy": {
        "policy": ("s3:PutBucketPolicy",),
        "id": _NONE,
    },
    # aws_s3_bucket: no entry. Its only update action, s3:PutBucketTagging, replaces the whole tag set.
}

_TOP = re.compile(r"^([A-Za-z0-9_]+)")


def _tag_key(path: str) -> str | None:
    rest = path.split(".", 1)[1] if "." in path else None
    if rest is None:
        return None
    return re.split(r"[.\[]", rest, maxsplit=1)[0]


def _protected_tag_touched(ch: AttributeChange) -> bool:
    """True if the change may add, change or remove a protected tag key. Fails closed."""
    key = _tag_key(ch.path)
    if key is not None:
        return key in PROTECTED_TAG_KEYS
    if ch.known_after_apply:
        return True
    b, a = ch.before, ch.after
    if b is not None and not isinstance(b, dict) or a is not None and not isinstance(a, dict):
        return True  # redacted or malformed
    b, a = b or {}, a or {}
    return any((k in b) != (k in a) or b.get(k) != a.get(k) for k in PROTECTED_TAG_KEYS)


def update_actions(type_: str, changes: Iterable[AttributeChange]) -> tuple[str, ...]:
    """Exact actions an UPDATE needs, from its changed attributes: what the builder grants.
    Unsupported for a type whose update Terraform can only finish with a denied read
    (UPDATE_NEEDS_DENIED_READ: Lambda, NEEDS-TWO), and as in mapped_update_actions."""
    if type_ in UPDATE_NEEDS_DENIED_READ:  # NEEDS-TWO: the provider's read-back needs a denied read
        raise Unsupported(f"{type_} update needs {UPDATE_NEEDS_DENIED_READ[type_]} to finish, which every key "
                          "denies; no minted-key path in v1 (NEEDS-TWO, FAILURES.md 2026-11-25)")
    return mapped_update_actions(type_, changes)


def mapped_update_actions(type_: str, changes: Iterable[AttributeChange]) -> tuple[str, ...]:
    """The attribute -> action mapping alone (within the ceiling; never granted for a type in
    UPDATE_NEEDS_DENIED_READ). Unsupported for an attribute with no mapping, a protected tag key
    (NEEDS-TWO; no v1 apply path), or an update with no attributes."""
    amap = UPDATE_ATTRIBUTE_ACTIONS.get(type_)
    if amap is None:
        raise Unsupported(f"{type_} update is not supported in v1")
    changes = tuple(changes)
    if not changes:
        raise Unsupported(f"{type_} update with no changed attribute")
    out: set[str] = set()
    for ch in changes:
        m = _TOP.match(ch.path) if isinstance(ch.path, str) else None
        top = m.group(1) if m else None
        if top not in amap:
            raise Unsupported(f"{type_} attribute {top or ch.path!r} has no action mapping in v1")
        if top in ("tags", "tags_all") and _protected_tag_touched(ch):
            raise Unsupported(f"{type_} protected tag change has no minted-key path in v1 (NEEDS-TWO)")
        out |= set(amap[top])
    return tuple(sorted(out))


# type -> (delete, reads). UPDATE comes from UPDATE_ATTRIBUTE_ACTIONS.
_RAW: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "aws_lambda_function": (
        ("lambda:DeleteFunction",),
        _LAMBDA_READS,
    ),
    "aws_dynamodb_table": (
        ("dynamodb:DeleteTable",),
        _DDB_READS,
    ),
    "aws_s3_bucket": (
        ("s3:DeleteBucket",),
        _S3_BUCKET_READS,
    ),
    "aws_security_group": (
        ("ec2:DeleteSecurityGroup",),
        _SG_READS,
    ),
    "aws_s3_bucket_lifecycle_configuration": (
        ("s3:PutLifecycleConfiguration",),  # DeleteBucketLifecycle maps to this action; no Delete* action exists
        ("s3:GetLifecycleConfiguration",),
    ),
    "aws_s3_bucket_policy": (
        ("s3:DeleteBucketPolicy",),
        ("s3:GetBucketPolicy",),
    ),
}

SUPPORTED_TYPES = tuple(sorted(_RAW))


def mutating_actions(type_: str, action: Action) -> tuple[str, ...]:
    """Every mutating action (type, action) can ever need: for UPDATE, the union over all attributes
    (the ceiling). The builder grants update_actions() instead. KeyError for an unsupported type;
    Unsupported for CREATE, REPLACE, or an action the type does not support in v1."""
    delete, _ = _RAW[type_]
    if action is Action.DELETE:
        return delete
    if action is Action.UPDATE and type_ in UPDATE_ATTRIBUTE_ACTIONS:
        return tuple(sorted({a for acts in UPDATE_ATTRIBUTE_ACTIONS[type_].values() for a in acts}))
    raise Unsupported(f"{type_} {getattr(action, 'value', action)} is not supported in v1 (delete/update only)")


def read_actions(type_: str) -> tuple[str, ...]:
    """Exact read actions Terraform needs to refresh the type. KeyError if unsupported."""
    return _RAW[type_][1]
