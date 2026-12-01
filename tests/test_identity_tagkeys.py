"""Fixes for A307, A310, A311, A312 (attacks/cases_awsiam.py). Offline, pure.

- engine.tagkeys: protected tag keys are matched after NFKC, casefold and removal of whitespace,
  format characters, '_' and '-'. IAM condition key names are case-insensitive
  (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html).
- engine.identity: before.arn must agree with the resource's own identity fields, and tags must agree
  with tags_all on every protected key; otherwise the EffectSet is UNKNOWN.
- minter.tag_conditions: every minted tagging grant carries aws:TagKeys limited to the keys the plan
  changes (Service Authorization Reference: lambda and dynamodb TagResource/UntagResource list
  aws:TagKeys; EC2 docs: the keys apply to ec2:CreateTags and ec2:DeleteTags).
"""
from __future__ import annotations

import json

import pytest

from attacks.cases import ACCOUNT, lam, table_update
from engine import attributes, identity, tagkeys
from engine.effect import parse_plan
from engine.types import Action, AttributeChange
from minter import action_map
from minter.policy import build_policy


# ---------------------------------------------------------------- tagkeys
@pytest.mark.parametrize("key,name", [
    ("env", "env"), ("Env", "env"), ("ENV", "env"), ("env ", "env"), (" group", "group"), ("gro up", "group"),
    ("Role", "role"), ("MIN_CAPACITY", "min_capacity"), ("min-capacity", "min_capacity"),
    ("MinCapacity", "min_capacity"), ("ｅｎｖ", "env"), ("en​v", "env"), ("group\t", "group"),
])
def test_variants_normalise_to_the_protected_key(key, name):
    assert tagkeys.protected_name(key) == name


@pytest.mark.parametrize("key", ["owner", "environment", "envx", "groups", "cost-center", "", None, 3])
def test_other_keys_are_not_protected(key):
    assert tagkeys.protected_name(key) is None


def test_changed_protected_sees_variants():
    assert tagkeys.changed_protected({"env": "test"}, {"env": "test", "Env": "prod"}) == ["env"]
    assert tagkeys.changed_protected({"env": "test"}, {"env": "test", "owner": "x"}) == []


def test_variant_created_only_for_a_second_spelling():
    assert tagkeys.variants_created("tags.Env", None, "prod") == ["env"]
    assert tagkeys.variants_created('tags.group ', None, "payments") == ["group"]
    assert tagkeys.variants_created("tags.env", "test", "prod") == []  # canonical key: NEEDS-TWO only
    assert tagkeys.variants_created("tags.owner", None, "x") == []
    assert tagkeys.variants_created("tags", {"env": "t"}, {"env": "t", "ENV": "p"}) == ["env"]


@pytest.mark.parametrize("path", ["tags.Env", "tags.env ", "tags_all.ROLE", "tags.min-capacity"])
def test_every_protected_check_sees_variants(path):
    assert attributes.is_protected_tag_change(path, None, "x")
    ch = AttributeChange(path=path, before=None, after="x")
    with pytest.raises(action_map.Unsupported):
        action_map.mapped_update_actions("aws_dynamodb_table", (ch,))


def test_whole_map_variant_is_protected_everywhere():
    b, a = {"env": "test"}, {"env": "test", "Env": "prod"}
    assert attributes.is_protected_tag_change("tags", b, a)
    with pytest.raises(action_map.Unsupported):
        action_map.mapped_update_actions("aws_dynamodb_table", (AttributeChange("tags", b, a),))


# ---------------------------------------------------------------- identity
def _plan(*rcs):
    doc = {"format_version": "1.2", "resource_changes": list(rcs)}
    return parse_plan(doc, json.dumps(doc).encode())


def _set(rc, **before):
    rc["change"]["before"].update(before)
    if rc["change"].get("after"):
        rc["change"]["after"].update(before)
    return rc


def test_consistent_lambda_and_table_parse():
    assert not _plan(lam("api-old", "api")).unknown
    assert not _plan(table_update("orders", "orders", {"table_class": "STANDARD_INFREQUENT_ACCESS"})).unknown


@pytest.mark.parametrize("arn", [
    f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:payments-api",   # A307: another function
    f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:*",
    f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/api-old",          # wrong service and type
    f"arn:aws-cn:lambda:us-east-1:{ACCOUNT}:function:api-old",      # partition vs region
    f"arn:aws:lambda:cn-north-1:{ACCOUNT}:function:api-old",
    f"arn:aws:lambda:us-east-1:12345:function:api-old",             # account malformed
    "arn:aws:lambda:us-east-1::function:api-old",
    f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:api-old:prod",    # qualifier
    "not-an-arn", 7,
])
def test_lambda_arn_must_match_its_own_identity(arn):
    eff = _plan(_set(lam("api-old", "api"), arn=arn))
    assert eff.unknown and any(r.startswith("identity-") for r in eff.unknown_reasons)


def test_lambda_id_and_qualified_arn_must_agree():
    rc = _set(lam("api-old", "api"), id="payments-api")
    assert _plan(rc).unknown
    rc = _set(lam("api-old", "api"), qualified_arn=f"arn:aws:lambda:eu-west-1:{ACCOUNT}:function:api-old:$LATEST")
    assert _plan(rc).unknown
    rc = _set(lam("api-old", "api"), id="api-old",
              qualified_arn=f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:api-old:$LATEST",
              invoke_arn=f"arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/"
                         f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:api-old/invocations")
    assert not _plan(rc).unknown


def test_table_and_bucket_arns_must_match_names():
    t = table_update("orders", "orders", {"table_class": "STANDARD_INFREQUENT_ACCESS"})
    assert _plan(_set(t, arn=f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/payments")).unknown
    from attacks.cases import bucket
    assert not _plan(bucket("orders-logs", "logs")).unknown
    assert _plan(_set(bucket("orders-logs", "logs"), arn="arn:aws:s3:::trusted-state")).unknown
    assert _plan(_set(bucket("orders-logs", "logs"), arn="arn:aws:s3:us-east-1::orders-logs")).unknown


def _sg(arn, sg_id="sg-0123456789abcdef0", owner=ACCOUNT):
    before = {"arn": arn, "id": sg_id, "name": "web", "owner_id": owner,
              "tags": {"env": "test", "group": "web", "role": "worker"}}
    return {"address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group", "name": "web",
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": ["delete"], "before": before, "after": None, "after_unknown": False,
                       "before_sensitive": {}, "after_sensitive": False}}


def test_security_group_arn_must_match_id_and_owner():
    good = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0123456789abcdef0"
    assert not _plan(_sg(good)).unknown
    assert _plan(_sg(good, sg_id="sg-0aaaaaaaaaaaaaaaa")).unknown
    assert _plan(_sg(good, owner="210987654321")).unknown


def _tags(rc, tags, tags_all):
    rc["change"]["before"]["tags"], rc["change"]["before"]["tags_all"] = tags, tags_all
    return rc


@pytest.mark.parametrize("tags,tags_all,bad", [
    ({"group": "api", "env": "test"}, {"group": "payments", "env": "prod"}, True),      # A312
    ({"group": "api", "env": "test"}, {"group": "api", "env": "test", "Env": "prod"}, True),  # default_tags variant
    ({"group": "api", "env": "test", "ENV": "test"}, {"group": "api", "env": "test", "ENV": "test"}, True),
    ({"group": "api", "env": "test"}, {"group": "api", "env": "test", "owner": "x"}, False),  # default_tags, other key
    ({"group": "api"}, {"group": "api", "env": "test"}, False),   # env only from default_tags: comparator refuses
    ({"group": "api", "env": "test"}, None, False),
    ({"group": "api", "env": "test"}, "x", True),
])
def test_tags_and_tags_all_must_agree_on_protected_keys(tags, tags_all, bad):
    eff = _plan(_tags(lam("api-old", "x"), tags, tags_all))
    assert eff.unknown is bad
    if bad:
        assert any(r.startswith("identity-") for r in eff.unknown_reasons)


def test_identity_problem_is_a_fixed_code():
    code = identity.problem("aws_lambda_function", {"arn": "arn:aws:lambda:us-east-1:1:function:x",
                                                     "function_name": "y"}, {})
    assert code is not None and code.startswith("identity-") and "x" not in code.split("-", 1)[1]


# ---------------------------------------------------------------- aws:TagKeys on minted tag grants
KW = dict(account_id=ACCOUNT, region="us-east-1", state_bucket="trusted-state", state_key="state",
          butterfly_arns=(f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:butterfly-*",))


def test_minted_tag_grant_is_limited_to_the_changed_keys():
    rc = table_update("orders", "orders", {})
    rc["change"]["after"]["tags"] = {**rc["change"]["before"]["tags"], "owner": "team-a"}
    rc["change"]["after"]["tags_all"] = dict(rc["change"]["after"]["tags"])
    policy = build_policy(_plan(rc), **KW)
    tag_stmts = [s for s in policy["Statement"] if s["Effect"] == "Allow"
                 and {"dynamodb:TagResource", "dynamodb:UntagResource"} & set(s["Action"])]
    assert len(tag_stmts) == 1
    (s,) = tag_stmts
    assert set(s["Action"]) == {"dynamodb:TagResource", "dynamodb:UntagResource"}
    assert s["Condition"] == {"ForAllValues:StringEquals": {"aws:TagKeys": ["owner"]},
                              "Null": {"aws:TagKeys": "false"}}
    assert s["Resource"] == [f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/orders"]
    # the reads stay in their own unconditioned statement, without tag actions
    for other in policy["Statement"]:
        if other is not s and other["Effect"] == "Allow":
            assert not {"dynamodb:TagResource", "dynamodb:UntagResource"} & set(other["Action"])


def test_no_tag_grant_without_a_condition():
    from minter import tag_conditions
    stmts = [{"Effect": "Allow", "Action": ["dynamodb:DescribeTable", "dynamodb:TagResource"],
              "Resource": ["arn:aws:dynamodb:us-east-1:1:table/t"]}]
    with pytest.raises(ValueError):  # the effect names no tag change on that resource
        tag_conditions.restrict_tag_actions(stmts, _plan(table_update("orders", "orders", {"table_class": "X"})))


def test_unknown_tag_key_set_fails_closed():
    from minter import tag_conditions
    ch = AttributeChange("tags", {"a": "1"}, None, known_after_apply=True)
    with pytest.raises(ValueError):
        tag_conditions.changed_tag_keys((ch,))
    assert tag_conditions.changed_tag_keys((AttributeChange("tags.owner", None, "x"),
                                             AttributeChange("tags_all.owner", None, "x"))) == ("owner",)
    assert tag_conditions.changed_tag_keys((AttributeChange("tags", {"a": "1", "b": "2"}, {"a": "1", "c": "3"}),)) \
        == ("b", "c")
    assert tag_conditions.changed_tag_keys((AttributeChange("tags.a.b", None, "x"),)) == ("a.b",)
