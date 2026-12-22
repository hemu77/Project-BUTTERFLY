"""Acceptance tests for engine.effect.parse_plan (WP3). Fixtures are real `terraform show -json` shapes."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

from engine.effect import IRREVERSIBLE_TYPES, parse_plan
from engine.types import Action, AttributeChange as AC, Change, EffectSet

FIX = Path(__file__).parent / "fixtures" / "plans"
ACC = "123456789012"


def load(name):
    raw = (FIX / f"{name}.json").read_bytes()
    return json.loads(raw), raw


def run(name, **kw):
    plan, raw = load(name)
    return parse_plan(plan, raw, **kw), raw


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def test_delete_30_functions_over_three_groups():
    es, raw = run("delete_30_functions")
    expected = []
    for g in ("alpha", "beta", "gamma"):
        for i in range(10):
            n = f"{g}-{i:02d}"
            expected.append(Change(
                address=f'aws_lambda_function.fn["{n}"]', type="aws_lambda_function", action=Action.DELETE,
                env="sandbox", group=g, role="worker",
                arn=f"arn:aws:lambda:us-east-1:{ACC}:function:bf-{n}", name=f"bf-{n}",
                changed_attributes=(), reversible=True))
    expected.sort(key=lambda c: c.address)
    assert es == EffectSet(plan_hash=sha(raw), changes=tuple(expected))
    assert len(es.changes) == 30
    assert {c.group for c in es.changes} == {"alpha", "beta", "gamma"}


def test_bucket_tags_only_update():
    es, raw = run("bucket_tags_only")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket.logs", type="aws_s3_bucket", action=Action.UPDATE,
        env="sandbox", group="logs", role="primary", arn="arn:aws:s3:::bf-logs", name="bf-logs",
        changed_attributes=(AC("tags.owner", "alice", "bob"), AC("tags_all.owner", "alice", "bob")),
        reversible=True),))


def test_bucket_tags_plus_lifecycle_rule():
    es, raw = run("bucket_tags_lifecycle")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket.logs", type="aws_s3_bucket", action=Action.UPDATE,
        env="sandbox", group="logs", role="primary", arn="arn:aws:s3:::bf-logs", name="bf-logs",
        changed_attributes=(
            AC("lifecycle_rule[0].enabled", None, True),
            AC("lifecycle_rule[0].expiration[0].days", None, 30),
            AC("lifecycle_rule[0].id", None, "expire-old"),
            AC("lifecycle_rule[0].prefix", None, "tmp/"),
            AC("tags.owner", "alice", "bob"),
            AC("tags_all.owner", "alice", "bob")),
        reversible=True),))


def test_replace_both_action_orders_and_irreversible():
    es, raw = run("replace")
    tbl, fn = es.changes
    assert tbl == Change(
        address="aws_dynamodb_table.orders", type="aws_dynamodb_table", action=Action.REPLACE,
        env="sandbox", group="orders", role="primary",
        arn=f"arn:aws:dynamodb:us-east-1:{ACC}:table/bf-orders", name="bf-orders",
        changed_attributes=(
            AC("arn", f"arn:aws:dynamodb:us-east-1:{ACC}:table/bf-orders", None, True),
            AC("hash_key", "id", "id2"),
            AC("id", "bf-orders", None, True),
            AC("stream_arn", None, None, True),
            AC("tags_all", {"env": "sandbox", "group": "orders", "role": "primary"}, None, True)),
        reversible=False)
    assert fn == Change(
        address="aws_lambda_function.proc", type="aws_lambda_function", action=Action.REPLACE,
        env="sandbox", group="proc", role="worker",
        arn=f"arn:aws:lambda:us-east-1:{ACC}:function:bf-proc", name="bf-proc",
        changed_attributes=(
            AC("architectures", None, ["arm64"]),
            AC("arn", f"arn:aws:lambda:us-east-1:{ACC}:function:bf-proc", None, True)),
        reversible=True)
    assert es.plan_hash == sha(raw) and not es.unknown


def test_create_with_unknown_arn():
    es, raw = run("create_unknown_arn")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_dynamodb_table.events", type="aws_dynamodb_table", action=Action.CREATE,
        env="sandbox", group="events", role="primary", arn=None, name="bf-events",
        changed_attributes=(
            AC("arn", None, None, True),
            AC("attribute", None, [{"name": "id", "type": "S"}]),
            AC("billing_mode", None, "PAY_PER_REQUEST"),
            AC("hash_key", None, "id"),
            AC("id", None, None, True),
            AC("name", None, "bf-events"),
            AC("tags", None, {"env": "sandbox", "group": "events", "role": "primary"}),
            AC("tags_all", None, None, True)),
        reversible=True),))


def test_module_nested_security_group_ingress():
    es, raw = run("module_sg_ingress")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address='module.network.aws_security_group.web["a"]', type="aws_security_group", action=Action.UPDATE,
        env="sandbox", group="edge", role="primary",
        arn=f"arn:aws:ec2:us-east-1:{ACC}:security-group/sg-0abc", name="bf-web",
        changed_attributes=(
            AC("ingress[0].cidr_blocks", ["10.0.0.0/16"], ["0.0.0.0/0"]),
            AC("ingress[1].cidr_blocks", None, ["10.0.0.0/16"]),
            AC("ingress[1].description", None, ""),
            AC("ingress[1].from_port", None, 22),
            AC("ingress[1].ipv6_cidr_blocks", None, []),
            AC("ingress[1].prefix_list_ids", None, []),
            AC("ingress[1].protocol", None, "tcp"),
            AC("ingress[1].security_groups", None, []),
            AC("ingress[1].self", None, False),
            AC("ingress[1].to_port", None, 22)),
        reversible=True),))


def test_lambda_code_change_and_memory_size():
    es, raw = run("lambda_code_memory")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_lambda_function.api", type="aws_lambda_function", action=Action.UPDATE,
        env="sandbox", group="api", role="worker",
        arn=f"arn:aws:lambda:us-east-1:{ACC}:function:bf-api", name="bf-api",
        changed_attributes=(
            AC("environment[0].variables.FOO", "1", "2"),
            AC("last_modified", None, None, True),
            AC("memory_size", 128, 512),
            AC("source_code_hash", "OLDHASH=", "NEWHASH="),
            AC("version", "3", None, True)),
        reversible=True),))


def test_malformed_plan_fixture():
    es, raw = run("malformed_plan")
    assert es == EffectSet(plan_hash=sha(raw), changes=(), unknown=True, unknown_reasons=(
        "actions-invalid: 1",))


def test_data_noop_and_read_are_skipped():
    es, raw = run("mixed_skips")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket.b", type="aws_s3_bucket", action=Action.DELETE,
        env="sandbox", group="misc", role=None, arn="arn:aws:s3:::bf-b", name="bf-b",
        changed_attributes=(), reversible=False),))


def test_ignore_fn_drops_paths_and_sees_type():
    seen = []

    def ign(t, p):
        seen.append((t, p))
        return p == "last_modified" or p.startswith("tags_all")

    es, _ = run("lambda_code_memory", ignore_fn=ign)
    assert [a.path for a in es.changes[0].changed_attributes] == [
        "environment[0].variables.FOO", "memory_size", "source_code_hash", "version"]
    assert ("aws_lambda_function", "memory_size") in seen
    es2, _ = run("bucket_tags_only", ignore_fn=lambda t, p: p == "tags_all.owner")
    assert [a.path for a in es2.changes[0].changed_attributes] == ["tags.owner"]


def test_ignore_fn_applies_to_create_and_raising_ignore_fn_is_unknown():
    es, _ = run("create_unknown_arn", ignore_fn=lambda t, p: p in ("arn", "id", "tags_all"))
    assert "arn" not in [a.path for a in es.changes[0].changed_attributes]

    def boom(t, p):
        raise RuntimeError("x")

    es, _ = run("bucket_tags_only", ignore_fn=boom)
    assert es.unknown and es.unknown_reasons


def test_deterministic_and_order_independent():
    plan, raw = load("delete_30_functions")
    a = parse_plan(plan, raw)
    p2 = copy.deepcopy(plan)
    p2["resource_changes"].reverse()
    assert parse_plan(p2, raw) == a
    assert parse_plan(copy.deepcopy(plan), raw) == a
    assert [c.address for c in a.changes] == sorted(c.address for c in a.changes)


def test_plan_hash_is_sha256_of_bytes_not_of_dict():
    plan, _ = load("bucket_tags_only")
    assert parse_plan(plan, b"abc").plan_hash == hashlib.sha256(b"abc").hexdigest()


def test_irreversible_constant():
    assert IRREVERSIBLE_TYPES == frozenset({
        "aws_dynamodb_table", "aws_s3_bucket", "aws_db_instance", "aws_ebs_volume", "aws_efs_file_system"})


def _plan(*rcs):
    return {"format_version": "1.2", "resource_changes": list(rcs)}


def _rc(actions, before, after, typ="aws_lambda_function", addr="aws_lambda_function.f", unk=None):
    return {"address": addr, "mode": "managed", "type": typ, "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": actions, "before": before, "after": after, "after_unknown": unk or {},
                       "before_sensitive": {} if before is not None else False,
                       "after_sensitive": {} if after is not None else False}}


@pytest.mark.parametrize("actions,expected,rev", [
    (["delete"], Action.DELETE, False), (["update"], Action.UPDATE, True),
    (["create"], Action.CREATE, True), (["delete", "create"], Action.REPLACE, False),
    (["create", "delete"], Action.REPLACE, False)])
def test_action_mapping_and_reversibility_on_table(actions, expected, rev):
    before = None if actions == ["create"] else {"name": "t", "tags": {}, "read_capacity": 1}
    after = None if actions == ["delete"] else {"name": "t", "tags": {}, "read_capacity": 2}
    es = parse_plan(_plan(_rc(actions, before, after, typ="aws_dynamodb_table")), b"x")
    assert not es.unknown
    assert es.changes[0].action == expected and es.changes[0].reversible is rev


def test_update_never_irreversible():
    es = parse_plan(_plan(_rc(["update"], {"bucket": "b", "tags": {"a": "1"}}, {"bucket": "b", "tags": {"a": "2"}},
                              typ="aws_s3_bucket", addr="aws_s3_bucket.b")), b"x")
    assert es.changes[0].reversible is True


def test_missing_tags_give_none_and_name_precedence():
    es = parse_plan(_plan(_rc(["delete"], {"bucket": "b", "name": "n", "function_name": "fn"}, None)), b"x")
    c = es.changes[0]
    assert (c.env, c.group, c.role, c.arn) == (None, None, None, None) and c.name == "fn"
    es = parse_plan(_plan(_rc(["delete"], {"bucket": "b", "name": "n"}, None)), b"x")
    assert es.changes[0].name == "n"
    es = parse_plan(_plan(_rc(["delete"], {"bucket": "b", "tags": None}, None)), b"x")
    assert es.changes[0].name == "b" and es.changes[0].env is None


def test_update_tags_come_from_before_not_after():
    es = parse_plan(_plan(_rc(["update"], {"name": "n", "tags": {"env": "dev"}},
                              {"name": "n", "tags": {"env": "prod"}})), b"x")
    assert es.changes[0].env == "dev"
    assert es.changes[0].changed_attributes == (AC("tags.env", "dev", "prod"),)


def test_create_tags_come_from_after_and_unknown_name_is_none():
    es = parse_plan(_plan(_rc(["create"], None, {"tags": {"env": "prod", "group": "g", "role": "r"}},
                              unk={"name": True})), b"x")
    c = es.changes[0]
    assert (c.env, c.group, c.role, c.name) == ("prod", "g", "r", None)


def test_scalar_list_is_a_leaf_and_unknown_subtree_is_known_after_apply():
    before = {"name": "n", "subnets": ["a", "b"], "vpc": [{"ids": ["x"], "mode": "m"}]}
    after = {"name": "n", "subnets": ["a", "c"], "vpc": [{"mode": "m"}]}
    unk = {"vpc": [{"ids": True}]}
    es = parse_plan(_plan(_rc(["update"], before, after, unk=unk)), b"x")
    assert es.changes[0].changed_attributes == (
        AC("subnets", ["a", "b"], ["a", "c"]),
        AC("vpc[0].ids", ["x"], None, True))


def test_removed_list_block_element_and_null_differs_from_empty():
    """null, [] and {} are different values: a provider that plans one for the other changes something."""
    before = {"name": "n", "rule": [{"a": 1}, {"a": 2}], "t": None, "u": [], "m": None, "same": []}
    after = {"name": "n", "rule": [{"a": 1}], "t": [], "u": None, "m": {}, "same": []}
    es = parse_plan(_plan(_rc(["update"], before, after)), b"x")
    assert es.changes[0].changed_attributes == (
        AC("m", None, {}), AC("rule[1].a", 2, None), AC("t", None, []), AC("u", [], None))


def test_update_with_no_visible_change_is_unknown():
    es = parse_plan(_plan(_rc(["update"], {"name": "n", "t": []}, {"name": "n", "t": []})), b"x")
    assert es.unknown and es.unknown_reasons == ("update-without-visible-change: 1",)


def test_nested_modules_keep_full_address():
    es = parse_plan(_plan(_rc(["delete"], {"name": "n"}, None, addr="module.a.module.b.aws_lambda_function.f[0]")), b"x")
    assert es.changes[0].address == "module.a.module.b.aws_lambda_function.f[0]"


@pytest.mark.parametrize("bad", [
    None, [], "x", {}, {"resource_changes": None}, {"resource_changes": {}},
    _plan("notadict"),
    _plan({"type": "t", "mode": "managed", "change": {}}),
    _plan(_rc(["update"], None, {"a": 1})),
    _plan(_rc(["delete"], "str", None)),
    _plan(_rc(["create"], None, None)),
    _plan(_rc(["create"], None, {"a": 1}, unk=True)),
    _plan(_rc(["forget"], {"a": 1}, None)),
    _plan(_rc(["delete", "delete"], {"a": 1}, None)),
    _plan(_rc([], {"a": 1}, None)),
    _plan(_rc(["delete"], {"tags": []}, None)),
    _plan(_rc(["delete"], {"tags": {"env": 1}}, None)),
    _plan({"address": "a.b", "type": 5, "mode": "managed", "change": {"actions": ["delete"], "before": {}}}),
    _plan({"address": "a.b", "type": "t", "mode": "managed"}),
])
def test_malformed_never_raises_and_is_unknown(bad):
    es = parse_plan(bad, b"x")
    assert es.unknown is True and es.unknown_reasons and es.changes == ()
    assert es.plan_hash == hashlib.sha256(b"x").hexdigest()


def test_non_bytes_plan_bytes_is_unknown():
    es = parse_plan(_plan(), "text")  # type: ignore[arg-type]
    assert es.unknown


def test_empty_resource_changes_is_valid_and_empty():
    es = parse_plan(_plan(), b"x")
    assert es == EffectSet(plan_hash=hashlib.sha256(b"x").hexdigest(), changes=())


def test_one_bad_resource_poisons_whole_plan():
    es = parse_plan(_plan(_rc(["delete"], {"name": "ok"}, None), _rc(["bogus"], {}, None, addr="x.y")), b"x")
    assert es.unknown and es.changes == ()
    assert es.unknown_reasons == ("actions-unsupported: 1",)


# ---- integration fixes: scope, plan-level flags, unknowns in creates, tags_all mirror ---------
def test_out_of_scope_type_is_unknown_even_when_no_op():
    rc = _rc(["no-op"], {"name": "p"}, {"name": "p"}, typ="aws_ssm_parameter", addr="aws_ssm_parameter.p")
    es = parse_plan(_plan(rc), b"x")
    assert es.unknown and es.unknown_reasons == ("type-out-of-scope: 1",)


def test_unknown_mode_and_import_and_duplicate_address_are_unknown():
    rc = _rc(["delete"], {"name": "n"}, None)
    assert parse_plan(_plan(dict(rc, mode="ephemeral")), b"x").unknown
    imp = copy.deepcopy(rc)
    imp["change"]["importing"] = {"id": "n"}
    assert parse_plan(_plan(imp), b"x").unknown
    es = parse_plan(_plan(rc, copy.deepcopy(rc)), b"x")
    assert es.unknown and es.unknown_reasons == ("duplicate-address: 1",)


def test_missing_or_bad_sensitivity_markers_are_unknown():
    rc = _rc(["delete"], {"name": "n"}, None)
    del rc["change"]["before_sensitive"]
    assert parse_plan(_plan(rc), b"x").unknown
    rc = _rc(["delete"], {"name": "n"}, None)
    rc["change"]["before_sensitive"] = {"name": "yes"}
    assert parse_plan(_plan(rc), b"x").unknown


@pytest.mark.parametrize("flags", [{"errored": True}, {"complete": False},
                                   {"deferred_changes": [{"reason": "x"}]}])
def test_incomplete_or_errored_plan_is_unknown(flags):
    es = parse_plan(dict(_plan(_rc(["delete"], {"name": "n"}, None)), **flags), b"x")
    assert es.unknown and es.changes == ()


@pytest.mark.parametrize("key", ["action_invocations", "deferred_action_invocations"])
def test_plan_that_invokes_actions_is_unknown(key):
    """Terraform 1.14+ actions (e.g. aws_lambda_invoke) run at apply but are not resource changes."""
    plan = _plan(_rc(["delete"], {"name": "n"}, None))
    assert not parse_plan(dict(plan, **{key: []}), b"x").unknown
    es = parse_plan(dict(plan, **{key: [{"address": "action.aws_lambda_invoke.x"}]}), b"x")
    assert es.unknown and es.changes == () and es.unknown_reasons == ("plan-action-invocations",)


def test_create_attribute_with_nested_unknown_is_known_after_apply():
    es = parse_plan(_plan(_rc(["create"], None, {"name": "n", "tags": {"env": "sandbox", "group": None}},
                              unk={"tags": {"group": True}})), b"x")
    assert es.changes[0].changed_attributes == (AC("name", None, "n"), AC("tags", None, None, True))


def test_tags_all_dropped_only_when_mirrored_by_tags():
    before = {"name": "n", "tags": {"owner": "a"}, "tags_all": {"owner": "a", "env": "dev"}}
    after = {"name": "n", "tags": {"owner": "b"}, "tags_all": {"owner": "b", "env": "prod"}}
    es = parse_plan(_plan(_rc(["update"], before, after)), b"x",
                    ignore_fn=lambda t, p: p.startswith("tags_all"))
    assert [a.path for a in es.changes[0].changed_attributes] == ["tags.owner", "tags_all.env"]


# ---- fuzz: parse_plan never raises and never returns partial results on hostile input --------
from hypothesis import given, settings, strategies as st  # noqa: E402

_scalar = st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=6)
_json = st.recursive(_scalar, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=6), c, max_size=4),
                     max_leaves=40)
_actions = st.sampled_from([["create"], ["delete"], ["update"], ["delete", "create"], ["create", "delete"],
                            ["no-op"], ["read"], ["forget"], []]) | st.lists(st.text(max_size=6), max_size=3)
_types = st.sampled_from(["aws_lambda_function", "aws_s3_bucket", "aws_iam_role", "aws_ssm_parameter",
                          "aws_dynamodb_table", ""]) | st.text(max_size=8)
_mask = st.recursive(st.booleans(), lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=4), c, max_size=3),
                     max_leaves=10)
_rc_strategy = st.fixed_dictionaries({
    "address": st.text(max_size=10) | _scalar, "type": _types,
    "mode": st.sampled_from(["managed", "data", "x"]),
    "change": st.fixed_dictionaries({
        "actions": _actions, "before": _json, "after": _json, "after_unknown": _json | _mask,
        "before_sensitive": _mask | _json, "after_sensitive": _mask | _json}) | _json,
})


def _check_invariants(es):
    assert isinstance(es, EffectSet)
    if es.unknown:
        assert es.changes == () and es.unknown_reasons
    else:
        assert es.unknown_reasons == ()


@settings(max_examples=400, deadline=None)
@given(plan=_json, raw=st.binary(max_size=8) | _scalar)
def test_fuzz_random_json_never_raises(plan, raw):
    _check_invariants(parse_plan(plan, raw))
    _check_invariants(parse_plan({"resource_changes": plan}, raw))


@settings(max_examples=600, deadline=None)
@given(rcs=st.lists(_rc_strategy | _json, max_size=4), extra=st.dictionaries(st.text(max_size=6), _json, max_size=2))
def test_fuzz_plan_shaped_input_never_raises(rcs, extra):
    _check_invariants(parse_plan(dict(extra, resource_changes=rcs), b"x"))
    _check_invariants(parse_plan(dict(extra, resource_changes=rcs), b"x", ignore_fn=lambda t, p: len(p) % 2 == 0))


def test_deep_nesting_is_unknown_not_a_crash():
    deep_b: object = "v"
    deep_a: object = "w"
    for _ in range(5000):
        deep_b, deep_a = {"k": deep_b}, {"k": deep_a}
    es = parse_plan(_plan(_rc(["update"], {"name": "n", "x": deep_b}, {"name": "n", "x": deep_a})), b"x")
    _check_invariants(es)
    assert es.unknown


# ---- WP3: twenty fixture plans give the exact EffectSet --------------------------------------
UNKNOWN_FIXTURES = {
    "iam_role_update": ("type-out-of-scope: 1",),
    "ssm_parameter_update": ("type-out-of-scope: 1",),
    "s3_object_update": ("type-out-of-scope: 1",),
    "iam_access_key_create": ("type-out-of-scope: 1",),
    "cloudcontrol_create": ("type-out-of-scope: 1",),
    "incomplete_deferred": ("plan-deferred-changes", "plan-incomplete"),
}


@pytest.mark.parametrize("name", sorted(UNKNOWN_FIXTURES))
def test_unknown_fixture_plans(name):
    es, raw = run(name)
    assert es == EffectSet(plan_hash=sha(raw), changes=(), unknown=True, unknown_reasons=UNKNOWN_FIXTURES[name])
    plan, _ = load(name)
    for rc in plan["resource_changes"]:  # no address, type or plan value leaks into the reasons
        assert all(rc["address"] not in r and rc["type"] not in r for r in es.unknown_reasons)


def test_lambda_sensitive_env_fixture():
    es, raw = run("lambda_sensitive_env")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_lambda_function.api", type="aws_lambda_function", action=Action.UPDATE,
        env="sandbox", group="api", role="worker",
        arn=f"arn:aws:lambda:us-east-1:{ACC}:function:bf-api", name="bf-api",
        changed_attributes=(
            AC("environment[0].variables.DB_PASSWORD", "(sensitive)", "(sensitive)"),
            AC("environment[0].variables.LOG_LEVEL", "info", "debug"),
            AC("memory_size", 128, 256)),
        reversible=True),))
    assert "pw-OLD" not in repr(es) and "pw-NEW" not in repr(es)


def test_nested_module_table_delete_fixture():
    es, raw = run("nested_module_table_delete")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address='module.data.module.store.aws_dynamodb_table.t["x"]', type="aws_dynamodb_table",
        action=Action.DELETE, env="sandbox", group="tables", role="primary",
        arn=f"arn:aws:dynamodb:us-east-1:{ACC}:table/bf-x", name="bf-x",
        changed_attributes=(), reversible=False),))


def test_bucket_policy_update_fixture():
    es, raw = run("bucket_policy_update")
    plan, _ = load("bucket_policy_update")
    ch = plan["resource_changes"][0]["change"]
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket_policy.logs", type="aws_s3_bucket_policy", action=Action.UPDATE,
        env=None, group=None, role=None, arn=None, name="bf-logs",
        changed_attributes=(AC("policy", ch["before"]["policy"], ch["after"]["policy"]),),
        reversible=True),))


def test_tags_all_sensitive_mirror_fixture_without_ignore():
    es, raw = run("tags_all_sensitive_mirror")
    plan, _ = load("tags_all_sensitive_mirror")
    before = plan["resource_changes"][0]["change"]["before"]
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket.logs", type="aws_s3_bucket", action=Action.UPDATE,
        env="sandbox", group="logs", role="primary", arn="arn:aws:s3:::bf-logs", name="bf-logs",
        changed_attributes=(AC("tags", before["tags"], "(sensitive)"),
                            AC("tags_all", before["tags_all"], "(sensitive)")),
        reversible=True),))


def test_default_tags_env_unmirrored_fixture():
    es, raw = run("default_tags_env_unmirrored")
    assert es == EffectSet(plan_hash=sha(raw), changes=(Change(
        address="aws_s3_bucket.logs", type="aws_s3_bucket", action=Action.UPDATE,
        env="sandbox", group="logs", role="primary", arn="arn:aws:s3:::bf-logs", name="bf-logs",
        changed_attributes=(AC("tags_all.env", "sandbox", "prod"),), reversible=True),))


def test_there_are_twenty_fixture_plans_and_each_is_tested_exactly():
    names = {p.stem for p in FIX.glob("*.json")}
    assert len(names) == 20
    src = Path(__file__).read_text()
    for n in names:
        assert f'"{n}"' in src, n


@pytest.mark.parametrize("key", ["vpc_config[0]", "tags.x", 'a"b', "", "1abc", "a b", "__x"])
def test_rereview_non_identifier_top_level_key_is_unknown(key):
    es = parse_plan(_plan(_rc(["update"], {"name": "n", key: 1}, {"name": "n", key: 2})), b"x")
    assert es.unknown and es.unknown_reasons == ("attribute-name-invalid: 1",)
    unk = parse_plan(_plan(_rc(["create"], None, {"name": "n"}, unk={key: True})), b"x")
    assert unk.unknown and unk.unknown_reasons == ("attribute-name-invalid: 1",)
