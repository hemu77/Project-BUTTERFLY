"""Which changed attributes may be ignored, which always need two people, which types are out of scope.

Fail closed: anything not provably read-only is compared. Pure Python, no I/O.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping

from engine.types import PROTECTED_TAG_KEYS

_INDEX = re.compile(r"\[[^\]]*\]")
# A plan attribute name: what a provider schema can declare. "__" is reserved (parser magic keys).
IDENT = re.compile(r"(?!__)[A-Za-z_][A-Za-z0-9_-]*")
# A path made only of attribute names and list indexes: the only shape a read-only path can have.
_SCHEMA_PATH = re.compile(r"(?!__)[A-Za-z_][A-Za-z0-9_-]*(?:\[\d+\])*(?:\.(?!__)[A-Za-z_][A-Za-z0-9_-]*(?:\[\d+\])*)*")


def _segments(path: str) -> list[str]:
    """Attribute-name segments of a plan path, list indexes and map keys dropped."""
    out = []
    for seg in _INDEX.sub("", path).split("."):
        out.append(seg)
    return out


def _norm(path: str) -> str:
    return ".".join(_segments(path))


# ---- read-only set from the provider schema --------------------------------------------------
def _walk(block: Mapping[str, Any], prefix: str, acc: set[str]) -> None:
    for name, attr in (block.get("attributes") or {}).items():
        if attr.get("computed") and not attr.get("optional") and not attr.get("required"):
            acc.add(prefix + name)
        nested = attr.get("nested_type")
        if nested:
            _walk(nested, prefix + name + ".", acc)
    for name, nb in (block.get("block_types") or {}).items():
        _walk(nb.get("block") or {}, prefix + name + ".", acc)


# Only the allow-listed provider's schema is trusted. Another provider in the same schema file could
# declare an `aws_*` type with every attribute computed-only and so widen the ignore set.
TRUSTED_PROVIDER_KEY = "registry.terraform.io/hashicorp/aws"


def load_readonly_paths(schema_json: dict) -> dict[str, frozenset[str]]:
    """Per resource type, paths that are computed and neither optional nor required.

    Reads only TRUSTED_PROVIDER_KEY. May raise on a malformed schema; callers fail closed.
    """
    result: dict[str, frozenset[str]] = {}
    provider = (schema_json.get("provider_schemas") or {}).get(TRUSTED_PROVIDER_KEY)
    if provider:
        for rtype, schema in (provider.get("resource_schemas") or {}).items():
            acc: set[str] = set()
            _walk(schema.get("block") or {}, "", acc)
            result[rtype] = frozenset(acc)
    return result


# ---- R6: attributes that always need a second approver ---------------------------------------
_LAMBDA = frozenset({
    "filename", "s3_bucket", "s3_key", "s3_object_version", "image_uri", "source_code_hash",
    "layers", "handler", "runtime", "environment", "role", "kms_key_arn", "package_type",
    "image_config",
})
_S3_BUCKET = frozenset({
    "policy", "acl", "grant", "versioning", "lifecycle_rule", "server_side_encryption_configuration",
    "replication_configuration", "object_lock_configuration", "website", "cors_rule", "logging",
    "force_destroy", "kms_key_arn",
})
ALWAYS_TWO_PEOPLE: dict[str, frozenset[str]] = {
    "aws_lambda_function": _LAMBDA,
    "aws_dynamodb_table": frozenset({
        "point_in_time_recovery", "deletion_protection", "deletion_protection_enabled", "ttl", "replica",
        "server_side_encryption", "kms_key_arn", "import_table",
    }),
    "aws_s3_bucket": _S3_BUCKET | frozenset({"public_access_block", "block_public_acls",
                                            "block_public_policy", "ignore_public_acls",
                                            "restrict_public_buckets"}),
    "aws_security_group": frozenset({"ingress", "egress", "cidr_blocks", "ipv6_cidr_blocks",
                                     "prefix_list_ids", "security_groups", "self"}),
    "aws_s3_bucket_lifecycle_configuration": frozenset({"rule", "expiration", "lifecycle_rule",
                                                        "transition", "noncurrent_version_expiration"}),
    "aws_s3_bucket_policy": frozenset({"policy"}),
}


def requires_two_people(rtype: str, path: str) -> bool:
    """True if any segment of the path is an R6 attribute for this type."""
    names = ALWAYS_TWO_PEOPLE.get(rtype)
    if not names:
        return False
    return any(seg in names for seg in _segments(path))


def _tag_key(path: str) -> tuple[str, str | None] | None:
    """('tags'|'tags_all', key-or-None) if the path is at or under tags/tags_all, else None."""
    m = re.fullmatch(r"(tags_all|tags)(?:\.([^.\[\]]+)|\[\"([^\"]*)\"\]|\['([^']*)'\])?", path)
    if not m:
        return None
    key = m.group(2) or m.group(3) or m.group(4)
    return m.group(1), key


def is_protected_tag_change(path: str, before: Any, after: Any) -> bool:
    """True if a change at tags/tags_all touches any PROTECTED_TAG_KEYS key, checked key by key.

    Fails closed: a tag path whose values are not maps (or unknown) counts as protected.
    """
    parsed = _tag_key(path)
    if parsed is None:
        return False
    _, key = parsed
    if key is not None:  # path names one tag
        return key in PROTECTED_TAG_KEYS and before != after
    if before is None and after is None:
        return False
    for v in (before, after):
        if v is not None and not isinstance(v, Mapping):
            return True
    b, a = before or {}, after or {}
    if before is None or after is None:
        # whole map appearing/disappearing: protected if the existing side carries a protected key
        existing = b or a
        return any(k in existing for k in PROTECTED_TAG_KEYS)
    return any(
        (k in b) != (k in a) or b.get(k) != a.get(k) for k in PROTECTED_TAG_KEYS
    )


# ---- scope -----------------------------------------------------------------------------------
OUT_OF_SCOPE_PREFIXES: tuple[str, ...] = ("aws_iam_", "data.")
OUT_OF_SCOPE_TYPES: frozenset[str] = frozenset({
    "aws_ssm_parameter",
    "aws_secretsmanager_secret_version",
    "aws_s3_object",
    "aws_dynamodb_table_item",
    # refresh reads data (object bodies, secrets, rows, invocation results)
    "aws_s3_bucket_object",
    "aws_s3_objects",
    "aws_lambda_invocation",
    "aws_secretsmanager_secret_rotation",
    "aws_kms_secrets",
    "aws_ssm_parameters_by_path",
    "aws_cloudwatch_log_events",
})


# Version 1 supports exactly these resource types. Everything else (including generic resources such
# as aws_cloudcontrolapi_resource) is out of scope: scan rejection, EffectSet UNKNOWN.
SUPPORTED_TYPES: frozenset[str] = frozenset({
    "aws_lambda_function",
    "aws_dynamodb_table",
    "aws_s3_bucket",
    "aws_security_group",
    "aws_s3_bucket_lifecycle_configuration",
    "aws_s3_bucket_policy",
})


def is_out_of_scope(rtype: Any) -> bool:
    """Out of scope means UNKNOWN. Allow-list: only SUPPORTED_TYPES are in scope.

    OUT_OF_SCOPE_PREFIXES / OUT_OF_SCOPE_TYPES document known-dangerous types; they are never in
    SUPPORTED_TYPES, so the allow-list alone decides.
    """
    return not isinstance(rtype, str) or rtype not in SUPPORTED_TYPES


# ---- ignore decision -------------------------------------------------------------------------
def make_ignore_fn(
    readonly: Mapping[str, frozenset[str]], claim_attributes: tuple[str, ...]
) -> Callable[[str, str], bool]:
    """Return ignore(type, path). True only for read-only attributes, or tags_all when tags is claimed.

    The tags_all permission is necessary, not sufficient: effect.parse_plan drops a tags_all change
    only when an identical change at the same key of `tags` is reported (see effect.py).
    """
    # "tags" or a key under it ("tags.owner") claims tags, matching how the comparator reads claims.
    tags_claimed = any(
        isinstance(a, str) and (a == "tags" or a.startswith(("tags.", "tags["))) for a in claim_attributes
    )

    def ignore(rtype: str, path: str) -> bool:
        if is_out_of_scope(rtype) or not isinstance(path, str) or not path:
            return False
        if requires_two_people(rtype, path):
            return False
        if path == "tags_all" or path.startswith(("tags_all.", "tags_all[")):
            return tags_claimed
        if not _SCHEMA_PATH.fullmatch(path):  # brackets, map keys, odd characters: never ignored
            return False
        return _norm(path) in readonly.get(rtype, frozenset())

    return ignore
