"""Track 1 pipeline: parse_plan composed with the schema-derived ignore set and the tags_all rule."""
import copy
import hashlib
import json
from pathlib import Path

from hypothesis import given, settings, strategies as st

from engine import pipeline
from engine.pipeline import effect_from_plan
from engine.types import Action, AttributeChange as AC, Claim, EffectSet

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "plans"
SCHEMA = json.loads((ROOT / "engine" / "fixtures_aws_schema_subset.json").read_text())
SECRET = "hunter2-SUPER-SECRET"


def load(name):
    raw = (FIX / f"{name}.json").read_bytes()
    return json.loads(raw), raw


def claim(*attrs, kind=Action.UPDATE, typ="aws_s3_bucket"):
    return Claim(ticket_hash="t", kind=kind, type=typ, selector="g", max_count=1, env=("sandbox",),
                 attributes=attrs, confirmed_by_author=True)


def paths(es):
    assert not es.unknown, es.unknown_reasons
    return [a.path for c in es.changes for a in c.changed_attributes]


# ---- tags_all rule ------------------------------------------------------------------------
def test_tags_only_change_passes_with_tags_all_ignored_when_tags_claimed():
    plan, raw = load("bucket_tags_only")
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert es.changes[0].changed_attributes == (AC("tags.owner", "alice", "bob"),)
    assert es.plan_hash == hashlib.sha256(raw).hexdigest()
    # a key under tags claims tags too
    assert paths(effect_from_plan(plan, raw, SCHEMA, claim("tags.owner"))) == ["tags.owner"]


def test_tags_all_reported_when_tags_not_claimed():
    plan, raw = load("bucket_tags_only")
    for c in (claim(), claim("memory_size"), claim("tags_allx")):
        assert paths(effect_from_plan(plan, raw, SCHEMA, c)) == ["tags.owner", "tags_all.owner"]


def test_tags_all_change_without_mirror_in_tags_is_never_ignored():
    """provider default_tags can change a protected key only in tags_all: it must stay visible."""
    plan, raw = load("bucket_tags_only")
    ch = plan["resource_changes"][0]["change"]
    ch["after"]["tags_all"]["env"] = "prod"
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert es.changes[0].changed_attributes == (
        AC("tags.owner", "alice", "bob"), AC("tags_all.env", "sandbox", "prod"))
    # and a tags_all change that differs in value from the tags change is kept as well
    plan, raw = load("bucket_tags_only")
    plan["resource_changes"][0]["change"]["after"]["tags_all"]["owner"] = "mallory"
    assert paths(effect_from_plan(plan, raw, SCHEMA, claim("tags"))) == ["tags.owner", "tags_all.owner"]


def test_unknown_tags_all_without_unknown_tags_is_kept():
    plan, raw = load("bucket_tags_only")
    ch = plan["resource_changes"][0]["change"]
    ch["after_unknown"] = {"tags_all": True}
    del ch["after"]["tags_all"]
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert [(a.path, a.known_after_apply) for a in es.changes[0].changed_attributes] == [
        ("tags.owner", False), ("tags_all", True)]


# ---- read-only ignore set -------------------------------------------------------------------
def test_source_code_hash_never_ignored_and_read_only_dropped():
    plan, raw = load("lambda_code_memory")
    for attrs in ((), ("tags",), ("memory_size",), ("memory_size", "tags", "environment")):
        p = paths(effect_from_plan(plan, raw, SCHEMA, claim(*attrs, typ="aws_lambda_function")))
        assert "source_code_hash" in p
        assert p == ["environment[0].variables.FOO", "memory_size", "source_code_hash"]  # version, last_modified read-only


def test_other_provider_schema_cannot_widen_ignore_set():
    plan, raw = load("lambda_code_memory")
    evil = copy.deepcopy(SCHEMA)
    fake = copy.deepcopy(SCHEMA["provider_schemas"]["registry.terraform.io/hashicorp/aws"])
    for a in fake["resource_schemas"]["aws_lambda_function"]["block"]["attributes"].values():
        a.pop("optional", None), a.pop("required", None)
        a["computed"] = True
    evil["provider_schemas"] = {"registry.terraform.io/evil/aws": fake, **evil["provider_schemas"],
                                "registry.terraform.io/zz/aws": fake}
    p = paths(effect_from_plan(plan, raw, evil, claim(typ="aws_lambda_function")))
    assert "memory_size" in p and "source_code_hash" in p


def test_bad_schema_or_claim_is_unknown_never_raises():
    plan, raw = load("bucket_tags_only")
    for schema in (None, [], "x", {}, {"provider_schemas": {"registry.terraform.io/hashicorp/aws": 5}},
                   {"provider_schemas": {"registry.terraform.io/hashicorp/aws": {"resource_schemas": {
                       "aws_s3_bucket": {"block": {"attributes": {"x": "notadict"}}}}}}},
                   {"provider_schemas": {"registry.terraform.io/hashicorp/aws": {"resource_schemas": {
                       "aws_s3_bucket": {"block": {"attributes": {"x": {"computed": float("nan")}}}}}}}}):
        es = effect_from_plan(plan, raw, schema, claim("tags"))
        assert es.unknown and es.changes == () and es.plan_hash == hashlib.sha256(raw).hexdigest()
    for c in (None, "tags", claim("tags").__dict__):
        assert effect_from_plan(plan, raw, SCHEMA, c).unknown
    bad = Claim("t", Action.UPDATE, "aws_s3_bucket", "g", 1, ("sandbox",), attributes=["tags"])  # type: ignore[arg-type]
    assert effect_from_plan(plan, raw, SCHEMA, bad).unknown


def test_readonly_map_is_cached_and_cache_follows_content(monkeypatch):
    calls = []
    real = pipeline.load_readonly_paths
    monkeypatch.setattr(pipeline, "load_readonly_paths", lambda s: calls.append(1) or real(s))
    pipeline._readonly_cache.clear()
    plan, raw = load("lambda_code_memory")
    first = effect_from_plan(plan, raw, SCHEMA, claim(typ="aws_lambda_function"))
    for _ in range(3):
        assert effect_from_plan(plan, raw, SCHEMA, claim(typ="aws_lambda_function")) == first
    assert len(calls) == 1
    changed = copy.deepcopy(SCHEMA)
    changed["provider_schemas"]["registry.terraform.io/hashicorp/aws"]["resource_schemas"][
        "aws_lambda_function"]["block"]["attributes"]["memory_size"] = {"type": "number", "computed": True}
    p = paths(effect_from_plan(plan, raw, changed, claim(typ="aws_lambda_function")))
    assert len(calls) == 2 and "memory_size" not in p


# ---- sensitive values ------------------------------------------------------------------------
def _sensitive_lambda_plan():
    plan, raw = load("lambda_code_memory")
    ch = plan["resource_changes"][0]["change"]
    ch["before"]["environment"][0]["variables"]["DB_PASSWORD"] = "old-" + SECRET
    ch["after"]["environment"][0]["variables"]["DB_PASSWORD"] = SECRET
    ch["before_sensitive"] = {"environment": [{"variables": {"DB_PASSWORD": True}}]}
    ch["after_sensitive"] = {"environment": [{"variables": {"DB_PASSWORD": True}}]}
    return plan, raw


def test_sensitive_values_redacted_end_to_end():
    plan, raw = _sensitive_lambda_plan()
    es = effect_from_plan(plan, raw, SCHEMA, claim("environment", typ="aws_lambda_function"))
    assert not es.unknown
    attrs = {a.path: a for a in es.changes[0].changed_attributes}
    assert attrs["environment[0].variables.DB_PASSWORD"] == AC(
        "environment[0].variables.DB_PASSWORD", "(sensitive)", "(sensitive)")
    assert attrs["environment[0].variables.FOO"] == AC("environment[0].variables.FOO", "1", "2")
    assert SECRET not in repr(es)


def test_whole_sensitive_map_is_a_leaf_and_keys_are_not_listed():
    plan, raw = _sensitive_lambda_plan()
    ch = plan["resource_changes"][0]["change"]
    ch["before_sensitive"] = ch["after_sensitive"] = {"environment": [{"variables": True}]}
    es = effect_from_plan(plan, raw, SCHEMA, claim(typ="aws_lambda_function"))
    attrs = {a.path: a for a in es.changes[0].changed_attributes}
    assert attrs["environment[0].variables"] == AC("environment[0].variables", "(sensitive)", "(sensitive)")
    assert "DB_PASSWORD" not in repr(es) and SECRET not in repr(es)


def test_sensitive_value_in_create_and_in_unknown_before_redacted():
    plan = {"resource_changes": [{
        "address": "aws_lambda_function.n", "mode": "managed", "type": "aws_lambda_function",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["create"], "before": None,
                   "after": {"function_name": "n", "environment": [{"variables": {"K": SECRET}}],
                             "tags": {"env": "sandbox"}},
                   "after_unknown": {"arn": True}, "before_sensitive": False,
                   "after_sensitive": {"environment": [{"variables": {"K": True}}]}}},
        {"address": "aws_lambda_function.u", "mode": "managed", "type": "aws_lambda_function", "provider_name": "registry.terraform.io/hashicorp/aws",
         "change": {"actions": ["update"], "before": {"function_name": "u", "description": SECRET},
                    "after": {"function_name": "u"}, "after_unknown": {"description": True},
                    "before_sensitive": {"description": True}, "after_sensitive": {}}}]}
    es = effect_from_plan(plan, b"p", SCHEMA, claim(typ="aws_lambda_function"))
    assert not es.unknown and SECRET not in repr(es)
    create, upd = es.changes
    assert AC("environment", None, "(sensitive)") in create.changed_attributes
    assert upd.changed_attributes == (AC("description", "(sensitive)", None, True),)


def test_sensitive_tags_or_name_make_plan_unknown_without_leaking():
    plan, raw = load("bucket_tags_only")
    ch = plan["resource_changes"][0]["change"]
    ch["before"]["tags"]["owner"] = SECRET
    ch["before_sensitive"] = {"tags": {"owner": True}}
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert es.unknown and SECRET not in repr(es)
    plan, raw = load("bucket_tags_only")
    plan["resource_changes"][0]["change"]["before_sensitive"] = {"bucket": True}
    assert effect_from_plan(plan, raw, SCHEMA, claim("tags")).unknown


def test_unknown_reasons_never_carry_plan_values():
    def boom(t, p):
        raise ValueError(SECRET)

    from engine.effect import parse_plan
    plan, raw = _sensitive_lambda_plan()
    es = parse_plan(plan, raw, boom)
    assert es.unknown and SECRET not in repr(es)
    plan["resource_changes"][0]["change"]["after"]["memory_size"] = float("nan")
    es = parse_plan(plan, raw)
    assert es.unknown and SECRET not in repr(es)


# ---- scope -----------------------------------------------------------------------------------
def _rc(typ, actions=("update",), mode="managed"):
    before = None if list(actions) == ["create"] else {"name": "x", "secret": "v1"}
    after = None if list(actions) == ["delete"] else {"name": "x", "secret": "v2"}
    return {"address": f"{'data.' if mode == 'data' else ''}{typ}.x", "mode": mode, "type": typ,
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": list(actions), "before": before, "after": after, "after_unknown": {},
                       "before_sensitive": {}, "after_sensitive": {}}}


def test_iam_and_data_reading_types_are_unknown():
    for typ in ("aws_iam_role", "aws_iam_access_key", "aws_ssm_parameter", "aws_s3_object",
                "aws_secretsmanager_secret_version", "aws_cloudcontrolapi_resource", "aws_vpc", "evil_thing"):
        for actions in (("update",), ("delete",), ("create",), ("no-op",), ("read",)):
            es = effect_from_plan({"resource_changes": [_rc(typ, actions)]}, b"p", SCHEMA, claim())
            assert es.unknown and es.changes == ()
            assert es.unknown_reasons == ("type-out-of-scope: 1",), es.unknown_reasons


def test_data_source_reads_outside_allow_list_are_unknown():
    es = effect_from_plan({"resource_changes": [_rc("aws_s3_bucket", ("read",), mode="data")]}, b"p",
                          SCHEMA, claim())
    assert es.unknown and es.unknown_reasons == ("data-source-not-allowed: 1",)
    es = effect_from_plan({"resource_changes": [_rc("aws_caller_identity", ("read",), mode="data")]}, b"p",
                          SCHEMA, claim())
    assert es == EffectSet(plan_hash=hashlib.sha256(b"p").hexdigest(), changes=())


# ---- hostile input ---------------------------------------------------------------------------
_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=8),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4),
    max_leaves=30)


@settings(max_examples=300, deadline=None)
@given(plan=_json, schema=_json, attrs=st.lists(st.text(max_size=8), max_size=3))
def test_pipeline_never_raises_on_random_json(plan, schema, attrs):
    es = effect_from_plan(plan, b"p", schema, claim(*attrs))
    assert isinstance(es, EffectSet)
    es2 = effect_from_plan(plan, b"p", SCHEMA, claim(*attrs))
    assert isinstance(es2, EffectSet)
    if es2.unknown:
        assert es2.changes == ()


# ---- Fable review blocker 5 (regression) ----------------------------------------------------
def test_blocker5_sensitive_tags_all_is_not_dropped_by_a_redacted_mirror():
    """tags and tags_all both wholly sensitive: redacted they look equal, raw they differ (min_capacity)."""
    plan, raw = load("tags_all_sensitive_mirror")
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert not es.unknown
    assert [a.path for a in es.changes[0].changed_attributes] == ["tags", "tags_all"]
    assert all(a.after == "(sensitive)" for a in es.changes[0].changed_attributes)
    assert "min_capacity" not in repr(es)


def test_default_tags_change_only_in_tags_all_is_kept_fixture():
    plan, raw = load("default_tags_env_unmirrored")
    es = effect_from_plan(plan, raw, SCHEMA, claim("tags"))
    assert es.changes[0].changed_attributes == (AC("tags_all.env", "sandbox", "prod"),)
