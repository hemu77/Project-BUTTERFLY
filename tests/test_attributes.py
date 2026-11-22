"""WP3 attribute rules: what may be ignored, what always needs two people, what is out of scope."""
import json
import re
from pathlib import Path

import pytest

from engine import attributes as A
from engine.types import PROTECTED_TAG_KEYS

FIXTURE = Path(__file__).resolve().parent.parent / "engine" / "fixtures_aws_schema_subset.json"
SCHEMA = json.loads(FIXTURE.read_text())
RES = SCHEMA["provider_schemas"]["registry.terraform.io/hashicorp/aws"]["resource_schemas"]
READONLY = A.load_readonly_paths(SCHEMA)


def _walk(block, prefix=""):
    """Yield (path, attr_dict) for every attribute, recursing into blocks (independent of the code under test)."""
    for name, attr in block.get("attributes", {}).items():
        yield prefix + name, attr
    for name, nb in block.get("block_types", {}).items():
        yield from _walk(nb["block"], prefix + name + ".")


def _is_ro(a):
    return bool(a.get("computed")) and not a.get("optional") and not a.get("required")


ALL = [(t, p, a) for t, s in RES.items() for p, a in _walk(s["block"])]


def _with_indexes(p):
    """Mimic plan paths: put [0] after every segment except the last."""
    parts = p.split(".")
    return ".".join([x + "[0]" for x in parts[:-1]] + [parts[-1]])


# ---- schema facts ----------------------------------------------------------------------
def test_schema_says_tags_all_is_optional_and_computed_not_read_only():
    for t in ("aws_lambda_function", "aws_dynamodb_table", "aws_s3_bucket", "aws_security_group"):
        a = RES[t]["block"]["attributes"]["tags_all"]
        assert a["computed"] and a["optional"]
        assert "tags_all" not in READONLY[t]


def test_readonly_matches_schema_exactly():
    for t, s in RES.items():
        expected = {p for p, a in _walk(s["block"]) if _is_ro(a)}
        assert READONLY[t] == frozenset(expected)
    assert set(READONLY) == set(RES)


def test_nested_paths_present():
    assert "snap_start.optimization_status" in READONLY["aws_lambda_function"]
    assert "vpc_config.vpc_id" in READONLY["aws_lambda_function"]


def test_source_code_hash_is_optional_computed_and_compared():
    a = RES["aws_lambda_function"]["block"]["attributes"]["source_code_hash"]
    assert a["optional"] and a["computed"]
    assert "source_code_hash" not in READONLY["aws_lambda_function"]
    assert A.make_ignore_fn(READONLY, ())("aws_lambda_function", "source_code_hash") is False


# ---- ignore fn --------------------------------------------------------------------------
def test_ignored_attributes_are_read_only_in_schema():
    ign = A.make_ignore_fn(READONLY, ())
    ignored = 0
    for t, p, a in ALL:
        if ign(t, p):
            ignored += 1
            assert _is_ro(a), (t, p)
    assert ignored > 0


def test_no_optional_computed_attribute_is_ignored():
    ign = A.make_ignore_fn(READONLY, ("tags",))
    n = 0
    for t, p, a in ALL:
        if a.get("optional") and a.get("computed"):
            n += 1
            if p == "tags_all":
                continue  # the one explicit exception, tested separately
            assert not ign(t, p), (t, p)
            assert not ign(t, _with_indexes(p)), (t, p)
    assert n > 20


def test_required_attributes_never_ignored():
    ign = A.make_ignore_fn(READONLY, ("tags",))
    for t, p, a in ALL:
        if a.get("required"):
            assert not ign(t, p), (t, p)


def test_list_indexes_stripped():
    ign = A.make_ignore_fn(READONLY, ())
    assert ign("aws_lambda_function", "vpc_config[0].vpc_id")
    assert ign("aws_lambda_function", "snap_start[0].optimization_status")
    assert not ign("aws_lambda_function", "vpc_config[0].subnet_ids")
    assert ign("aws_lambda_function", "arn")


def test_unknown_type_or_attribute_not_ignored():
    ign = A.make_ignore_fn(READONLY, ("tags",))
    assert not ign("aws_nonexistent", "arn")
    assert not ign("aws_lambda_function", "no_such_attr")
    assert not ign("aws_lambda_function", "")


def test_tags_all_follows_tags_only_when_claimed():
    assert not A.make_ignore_fn(READONLY, ())("aws_s3_bucket", "tags_all")
    assert not A.make_ignore_fn(READONLY, ("memory_size",))("aws_lambda_function", "tags_all")
    ign = A.make_ignore_fn(READONLY, ("tags",))
    assert ign("aws_s3_bucket", "tags_all")
    assert ign("aws_s3_bucket", "tags_all.owner")
    assert ign("aws_s3_bucket", 'tags_all["owner"]')
    assert not ign("aws_s3_bucket", "tags")  # tags itself is always compared
    assert not ign("aws_s3_bucket", "tags_allx")
    assert not ign("aws_s3_bucket", "tags_all_other")


def test_tags_all_exception_is_not_a_blanket_for_other_attributes():
    ign = A.make_ignore_fn(READONLY, ("tags",))
    assert not ign("aws_lambda_function", "memory_size")
    assert not ign("aws_lambda_function", "environment[0].variables")


# ---- always two people --------------------------------------------------------------------
def test_always_two_people_names_present():
    lam = A.ALWAYS_TWO_PEOPLE["aws_lambda_function"]
    for n in ("filename", "s3_key", "s3_object_version", "image_uri", "source_code_hash",
              "layers", "handler", "runtime", "environment", "role", "kms_key_arn"):
        assert n in lam, n
    assert {"point_in_time_recovery", "deletion_protection", "ttl", "replica",
            "server_side_encryption"} <= A.ALWAYS_TWO_PEOPLE["aws_dynamodb_table"]
    assert {"policy", "acl", "versioning", "lifecycle_rule"} <= A.ALWAYS_TWO_PEOPLE["aws_s3_bucket"]
    assert {"ingress", "egress", "cidr_blocks"} <= A.ALWAYS_TWO_PEOPLE["aws_security_group"]
    assert {"rule", "expiration"} <= A.ALWAYS_TWO_PEOPLE["aws_s3_bucket_lifecycle_configuration"]
    assert "policy" in A.ALWAYS_TWO_PEOPLE["aws_s3_bucket_policy"]


def test_nothing_always_two_people_is_ever_ignored_even_if_schema_says_read_only():
    fake = {t: frozenset(READONLY[t]) for t in READONLY}
    # poison: claim every attribute (and nested path) is read-only
    for t, s in RES.items():
        fake[t] = frozenset(p for p, _ in _walk(s["block"]))
    ign = A.make_ignore_fn(fake, ("tags",))
    checked = 0
    for t, names in A.ALWAYS_TWO_PEOPLE.items():
        for n in names:
            for path in (n, n + "[0]", f"{n}[0].x", f"{n}.x", f"a[0].{n}", f"a.{n}"):
                assert not ign(t, path), (t, path)
                checked += 1
    assert checked > 100


def test_real_read_only_under_replica_is_not_ignored():
    assert "replica.arn" in READONLY["aws_dynamodb_table"]
    assert not A.make_ignore_fn(READONLY, ())("aws_dynamodb_table", "replica[0].arn")
    assert A.requires_two_people("aws_dynamodb_table", "replica[0].arn")


def test_requires_two_people_basic():
    assert A.requires_two_people("aws_lambda_function", "environment[0].variables.X")
    assert A.requires_two_people("aws_security_group", "ingress[2].cidr_blocks[0]")
    assert not A.requires_two_people("aws_lambda_function", "memory_size")


# ---- protected tags --------------------------------------------------------------------------
@pytest.mark.parametrize("key", PROTECTED_TAG_KEYS)
def test_each_protected_tag_key_change_detected(key):
    for path in ("tags", "tags_all"):
        base = {"other": "1", "group": "g", "env": "dev", "role": "primary", "min_capacity": "2"}
        after = dict(base, **{key: "changed"})
        assert A.is_protected_tag_change(path, base, after)
        # added
        b2 = {k: v for k, v in base.items() if k != key}
        assert A.is_protected_tag_change(path, b2, base)
        # removed
        assert A.is_protected_tag_change(path, base, b2)
    # per-key path form
    assert A.is_protected_tag_change(f"tags.{key}", "a", "b")
    assert A.is_protected_tag_change(f'tags_all["{key}"]', "a", None)


def test_unprotected_tag_changes_not_flagged():
    assert not A.is_protected_tag_change("tags", {"owner": "a", "env": "dev"}, {"owner": "b", "env": "dev"})
    assert not A.is_protected_tag_change("tags", {"env": "dev"}, {"env": "dev", "x": "y"})
    assert not A.is_protected_tag_change("tags.owner", "a", "b")
    assert not A.is_protected_tag_change("memory_size", 1, 2)
    assert not A.is_protected_tag_change("tags", None, None)
    assert not A.is_protected_tag_change("tags", {}, {})


def test_protected_tag_fail_closed_on_odd_values():
    assert A.is_protected_tag_change("tags", "garbage", {"env": "dev"})
    assert A.is_protected_tag_change("tags", {"env": "dev"}, ["x"])
    assert A.is_protected_tag_change("tags", None, {"env": "dev"})
    assert A.is_protected_tag_change("tags", {"env": "dev"}, None)


# ---- scope -----------------------------------------------------------------------------------
@pytest.mark.parametrize("t", [
    "aws_iam_role", "aws_iam_access_key", "aws_iam_policy", "aws_iam_user_policy_attachment",
    "aws_ssm_parameter", "aws_secretsmanager_secret_version", "aws_s3_object",
    "aws_dynamodb_table_item", "data.aws_s3_object", "", None,
])
def test_out_of_scope(t):
    assert A.is_out_of_scope(t)


@pytest.mark.parametrize("t", ["aws_lambda_function", "aws_dynamodb_table", "aws_s3_bucket",
                               "aws_security_group", "aws_s3_bucket_policy",
                               "aws_s3_bucket_lifecycle_configuration"])
def test_in_scope(t):
    assert not A.is_out_of_scope(t)


def test_out_of_scope_types_never_ignored_and_listed():
    assert {"aws_ssm_parameter", "aws_s3_object", "aws_secretsmanager_secret_version",
            "aws_dynamodb_table_item"} <= set(A.OUT_OF_SCOPE_TYPES)
    ign = A.make_ignore_fn(READONLY, ("tags",))
    assert not ign("aws_s3_object", "arn")
    assert not ign("aws_iam_access_key", "secret")


@pytest.mark.parametrize("path", ["vpc_config[0]x.vpc_id", "[0]arn", "a b", "arn]", ".arn", "__arn"])
def test_rereview_non_identifier_top_level_segment_never_ignored(path):
    fake = {"aws_lambda_function": frozenset({"arn", "vpc_config.vpc_id", "x.vpc_id", "a b", "arn]", ".arn", "__arn"})}
    assert not A.make_ignore_fn(fake, ("tags",))("aws_lambda_function", path)
