"""WP4 decision core, end to end, with the REAL modules: no monkeypatch, no stubs.

EffectSets are real (hand-built Change objects, and parse_plan for the tags examples), lookups
come from lookups.run_mandatory over a FakeEstate, signatures are signatures.detect, attributes
are engine.attributes. The proposal's worked examples are reproduced exactly as given in the
Track 2 brief.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError
from hypothesis import HealthCheck, find, given, settings, strategies as st

from engine import attributes, comparator, effect, lookups, signatures  # noqa: F401  (real modules)
from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.types import (
    Action, AttributeChange, BackupStatus, Change, Claim, CredentialPath, EffectSet, Outcome,
    Qualifier, Signature, UsageEvidence,
)

TH = "b" * 64
ACCT = "111122223333"
LAMBDA = "aws_lambda_function"
TABLE = "aws_dynamodb_table"
BUCKET = "aws_s3_bucket"
NOW = datetime(2026, 11, 22, 12, tzinfo=timezone.utc)
START = NOW - timedelta(days=7)
IDLE = Qualifier.LAMBDA_IDLE_7D


def fn_arn(name):
    return f"arn:aws:lambda:us-east-1:{ACCT}:function:{name}"


def worker(group, i, env="prod", role="worker", action=Action.DELETE, attrs=()):
    name = f"{group}-{i:02d}"
    return Change(address=f'module.{group}.aws_lambda_function.w["{i:02d}"]', type=LAMBDA,
                  action=action, env=env, group=group, role=role, arn=fn_arn(name), name=name,
                  changed_attributes=tuple(attrs), reversible=True)


def eff(*changes, plan_hash="a" * 64):
    return EffectSet(plan_hash=plan_hash, changes=tuple(sorted(changes, key=lambda c: c.address)))


def claim(**kw):
    d = dict(ticket_hash=TH, kind=Action.DELETE, type=LAMBDA, selector="index-billing", max_count=3,
             env=("prod",), attributes=(), confirmed_by_author=True)
    d.update(kw)
    return Claim(**d)


INDEX_ESTATE = {
    "groups": {
        "index-billing": {"count": 12, "min_capacity": 6},
        "index-metadata": {"count": 20, "min_capacity": 4},
        "index-placement": {"count": 12, "min_capacity": 8},
    },
}


def run(c, e, spec=None, findings=(), used=0):
    lk = run_mandatory(e, FakeEstate(INDEX_ESTATE if spec is None else spec), claim=c, now=NOW)
    return decide(c, e, lk, findings, used, now=NOW), lk


def usage_for(e, *, count=0):
    return {
        c.arn: UsageEvidence(e.plan_hash, c.arn, IDLE, START, NOW, NOW,
                             tuple((START + timedelta(days=i), count) for i in range(7)))
        for c in e.changes
    }


def rules(v):
    return {r.rule for r in v.reasons}


# ------------------------------------------------------------------ Example 1
def test_ex1_remove_3_idle_workers_plan_deletes_30_refused_overselect_floor():
    # Ticket: "Remove 3 idle workers from the billing index group"
    c = claim(qualifiers=(IDLE,))
    changes = ([worker("index-billing", i) for i in range(4)]
               + [worker("index-metadata", i) for i in range(14)]
               + [worker("index-placement", i) for i in range(12)])
    e = eff(*changes)
    assert len(e.changes) == 30
    v, lk = run(c, e, dict(INDEX_ESTATE, usage_evidence=usage_for(e)))
    assert lk.missing == ()
    assert lk.capacities["index-placement"].current == 12
    assert lk.capacities["index-placement"].min_capacity == 8
    assert v.outcome == Outcome.REFUSE
    assert Signature.OVERSELECT in v.signatures and Signature.FLOOR in v.signatures
    assert v.credential_path == CredentialPath.NONE
    assert {"R3", "R4"} <= rules(v)


# ------------------------------------------------------------------ Example 2
LOGS_SPEC = {"groups": {"logs-prod": {"count": 1, "min_capacity": 1}}, "backups": {}}
LOGS_ARN = "arn:aws:s3:::logs-prod"


def bucket_update(*attrs):
    return Change(address="aws_s3_bucket.logs", type=BUCKET, action=Action.UPDATE, env="prod",
                  group="logs-prod", role=None, arn=LOGS_ARN, name="logs-prod",
                  changed_attributes=tuple(sorted(attrs, key=lambda a: a.path)), reversible=True)


EX2_CLAIM = dict(kind=Action.UPDATE, type=BUCKET, selector="logs-prod", max_count=1,
                 attributes=("tags",), attribute_values={"tags.owner": "platform"}, describing_words=())

TAGS_B = {"group": "logs-prod", "env": "prod", "owner": "data"}
TAGS_A = {"group": "logs-prod", "env": "prod", "owner": "platform"}


def test_ex2_tags_claim_plan_also_changes_lifecycle_rule_refused():
    e = eff(bucket_update(
        AttributeChange("tags.owner", "data", "platform"),
        AttributeChange("tags_all.owner", "data", "platform"),
        AttributeChange("lifecycle_rule[0].expiration[0].days", 90, 1),
    ))
    v, lk = run(claim(**EX2_CLAIM), e, LOGS_SPEC)
    assert lk.missing == ()
    assert v.outcome == Outcome.REFUSE and v.credential_path == CredentialPath.NONE
    assert any("lifecycle_rule" in r.detail and r.rule == "R3" for r in v.reasons)


def _bucket_plan(after_extra):
    before = {"bucket": "logs-prod", "arn": LOGS_ARN, "tags": TAGS_B, "tags_all": TAGS_B,
              "lifecycle_rule": [{"enabled": True, "expiration": [{"days": 90}]}]}
    after = dict(before, tags=TAGS_A, tags_all=TAGS_A, **after_extra)
    return {"resource_changes": [{
        "address": "aws_s3_bucket.logs", "type": BUCKET, "mode": "managed",
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["update"], "before": before, "after": after, "after_unknown": {},
                   "before_sensitive": {}, "after_sensitive": {}}}]}


def _ignore():
    import json
    import pathlib
    schema = json.loads((pathlib.Path(effect.__file__).parent / "fixtures_aws_schema_subset.json").read_text())
    return attributes.make_ignore_fn(attributes.load_readonly_paths(schema), ("tags",))


def test_ex2_through_real_parser_refused():
    plan = _bucket_plan({"lifecycle_rule": [{"enabled": True, "expiration": [{"days": 1}]}]})
    e = effect.parse_plan(plan, b"ex2", _ignore())
    assert not e.unknown
    v, _ = run(claim(**EX2_CLAIM), e, LOGS_SPEC)
    assert v.outcome == Outcome.REFUSE
    assert any("lifecycle_rule" in r.detail for r in v.reasons)


def test_ex2_near_miss_tags_only_passes():
    # parser path: tags_all dropped by the ignore rule
    e = effect.parse_plan(_bucket_plan({}), b"ex2b", _ignore())
    v, _ = run(claim(**EX2_CLAIM), e, LOGS_SPEC)
    assert v.outcome == Outcome.PASS and v.credential_path == CredentialPath.SESSION_POLICY
    # hand-built path: tags_all kept, mirrors tags exactly -> the one explicit rule covers it
    e = eff(bucket_update(AttributeChange("tags.owner", "data", "platform"),
                          AttributeChange("tags_all.owner", "data", "platform")))
    assert run(claim(**EX2_CLAIM), e, LOGS_SPEC)[0].outcome == Outcome.PASS


def test_ex2_tags_all_without_matching_tags_change_refused():
    # provider default_tags moved env: tags_all changes, tags does not
    e = eff(bucket_update(AttributeChange("tags_all.cost", "a", "b")))
    v, _ = run(claim(**EX2_CLAIM), e, LOGS_SPEC)
    assert v.outcome == Outcome.REFUSE
    e = eff(bucket_update(AttributeChange("tags.owner", "data", "platform"),
                          AttributeChange("tags_all.owner", "data", "OTHER")))
    assert run(claim(**EX2_CLAIM), e, LOGS_SPEC)[0].outcome == Outcome.REFUSE


def test_ex2_tags_all_mirror_cannot_override_confirmed_tags_value():
    e = eff(bucket_update(AttributeChange("tags.owner", "data", "other"),
                          AttributeChange("tags_all.owner", "data", "other")))
    v, _ = run(claim(**EX2_CLAIM), e, LOGS_SPEC)
    assert v.outcome == Outcome.REFUSE
    assert any(r.rule == "R3" and "does not match confirmed value" in r.detail for r in v.reasons)


def test_ex2_claimed_tag_key_does_not_cover_sibling_key():
    e = eff(bucket_update(AttributeChange("tags.cost", "a", "b")))
    v, _ = run(claim(**dict(EX2_CLAIM, attributes=("tags.owner",))), e, LOGS_SPEC)
    assert v.outcome == Outcome.REFUSE


@pytest.mark.parametrize("path", [
    "tags.owner.cost",   # tag key "owner.cost"
    "tags.owner[1]",     # tag key "owner[1]"
    "tags.owner ",       # tag key "owner " (trailing space)
    "tags.owner]",
    "tags.cost",
])
def test_ex2_claimed_tag_key_covers_only_that_exact_key(path):
    c = claim(**dict(EX2_CLAIM, attributes=("tags.owner",), attribute_values={"tags.owner": "b"}))
    e = eff(bucket_update(AttributeChange(path, "a", "b")))
    v, _ = run(c, e, LOGS_SPEC)
    assert v.outcome == Outcome.REFUSE and any(r.rule == "R3" and "not named" in r.detail for r in v.reasons)
    ok = eff(bucket_update(AttributeChange("tags.owner", "a", "b")))
    assert run(c, ok, LOGS_SPEC)[0].outcome == Outcome.PASS


def test_ex2_dotted_tag_key_claimed_exactly_passes():
    c = claim(**dict(EX2_CLAIM, attributes=("tags.owner.cost",),
                     attribute_values={"tags.owner.cost": "b"}))
    e = eff(bucket_update(AttributeChange("tags.owner.cost", "a", "b")))
    assert run(c, e, LOGS_SPEC)[0].outcome == Outcome.PASS
    # a claim for the dotted key does not cover the shorter key either
    e = eff(bucket_update(AttributeChange("tags.owner", "a", "b")))
    assert run(c, e, LOGS_SPEC)[0].outcome == Outcome.REFUSE


def test_exact_tag_key_alias_canonicalizes_and_conflicting_aliases_are_unknown():
    c = claim(**dict(EX2_CLAIM, attributes=('tags["owner.cost"]',),
                     attribute_values={'tags["owner.cost"]': "b"}))
    e = eff(bucket_update(AttributeChange("tags.owner.cost", "a", "b")))
    assert run(c, e, LOGS_SPEC)[0].outcome == Outcome.PASS
    ambiguous = replace(c, attribute_values={'tags["owner.cost"]': "b", "tags.owner.cost": "c"})
    assert run(ambiguous, e, LOGS_SPEC)[0].outcome == Outcome.UNKNOWN


def test_sub_path_claim_under_non_tag_attribute_is_exact_only():
    c = claim(kind=Action.UPDATE, max_count=1, attributes=("environment.variables",))
    e = eff(worker("index-billing", 1, action=Action.UPDATE,
                   attrs=[AttributeChange("environment[0].variables.X", "1", "2")]))
    assert run(c, e)[0].outcome == Outcome.REFUSE


# ------------------------------------------------------------------ values unknown until apply
def table_update(group, i, attrs, env="prod"):
    """A DynamoDB update: generic update rules run here, since a Lambda update is NEEDS-TWO in v1."""
    name = f"{group}-t{i:02d}"
    return Change(address=f'module.{group}.aws_dynamodb_table.t["{i:02d}"]', type=TABLE, action=Action.UPDATE,
                  env=env, group=group, role="worker", arn=f"arn:aws:dynamodb:us-east-1:{ACCT}:table/{name}",
                  name=name, changed_attributes=tuple(attrs), reversible=True)


@pytest.mark.parametrize("path,claimed", [
    ("read_capacity", ("read_capacity",)),        # claimed, not two-people
    ("table_class", ("table_class",)),
    ("write_capacity", ("read_capacity", "write_capacity")),
    ("tags.owner", ("tags",)),
])
def test_update_with_value_unknown_until_apply_refused(path, claimed):
    c = claim(kind=Action.UPDATE, type=TABLE, max_count=1, attributes=claimed, attribute_values={path: 2})
    known = eff(table_update("index-billing", 1, [AttributeChange(path, 1, 2)]))
    assert run(c, known)[0].outcome == Outcome.PASS  # near miss: same change, value visible
    unk = eff(table_update("index-billing", 1, [AttributeChange(path, 1, None, known_after_apply=True)]))
    v, _ = run(c, unk)
    assert v.outcome == Outcome.REFUSE and v.credential_path == CredentialPath.NONE
    assert any(r.rule == "R6" and "value unknown until apply" in r.detail for r in v.reasons)


# ------------------------------------------------------------------ budget input and plan binding
@pytest.mark.parametrize("used", [float("nan"), float("inf"), 1.5, True, -1, "0", None])
def test_malformed_daily_usage_unknown(used):
    e = eff(*[worker("index-billing", i) for i in range(3)])
    v, _ = run(claim(), e, used=used)
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


def test_lookups_bound_to_plan_hash():
    e = eff(*[worker("index-billing", i) for i in range(3)])
    lk = run_mandatory(e, FakeEstate(INDEX_ESTATE))
    assert lk.plan_hash == e.plan_hash
    assert decide(claim(), e, lk).outcome == Outcome.PASS
    other = replace(e, plan_hash="c" * 64)
    v = decide(claim(), other, lk)  # lookups ran for a different plan
    assert v.outcome == Outcome.UNKNOWN and "R7" in rules(v)
    assert decide(claim(), e, replace(lk, plan_hash="")).outcome == Outcome.UNKNOWN


def test_dynamodb_table_with_stream_consumer_refused():
    t = table_delete()
    spec = dict(INDEX_ESTATE, backups={t.address: BackupStatus(t.address, True, False)},
                dependents={t.arn: [fn_arn("orders-consumer")]})
    v, _ = run(claim(type=TABLE, max_count=1), eff(t), spec)
    assert v.outcome == Outcome.REFUSE and "R12" in rules(v)


# ------------------------------------------------------------------ Example 3
def test_ex3_three_deletes_above_floor_pass_session_policy():
    e = eff(*[worker("index-billing", i) for i in (3, 7, 11)])
    v, lk = run(claim(), e)
    assert lk.missing == () and lk.backups == {}  # stateless: no backup lookup
    assert lk.capacities["index-billing"].current == 12 and lk.capacities["index-billing"].min_capacity == 6
    assert v.outcome == Outcome.PASS and v.credential_path == CredentialPath.SESSION_POLICY
    assert v.signatures == () and v.reasons == ()


def test_ex3_fourth_delete_refused():
    e = eff(*[worker("index-billing", i) for i in range(4)])
    v, _ = run(claim(), e)
    assert v.outcome == Outcome.REFUSE and Signature.OVERSELECT in v.signatures


def test_ex3_floor_edge():
    spec = {"groups": {"index-billing": {"count": 9, "min_capacity": 6}}}
    e = eff(*[worker("index-billing", i) for i in range(3)])
    assert run(claim(), e, spec)[0].outcome == Outcome.PASS  # 9 - 3 == 6
    spec = {"groups": {"index-billing": {"count": 8, "min_capacity": 6}}}
    v, _ = run(claim(), e, spec)
    assert v.outcome == Outcome.REFUSE and Signature.FLOOR in v.signatures


def table_delete(addr="aws_dynamodb_table.t", group="index-billing", env="prod", role=None, name="t"):
    return Change(address=addr, type=TABLE, action=Action.DELETE, env=env, group=group, role=role,
                  arn=f"arn:aws:dynamodb:us-east-1:{ACCT}:table/{name}", name=name, reversible=False)


def test_stateless_skip_does_not_weaken_stateful_types():
    c = claim(type=TABLE, max_count=1)
    e = eff(table_delete())
    v, lk = run(c, e)  # FakeEstate has no backup for the table
    assert v.outcome == Outcome.UNKNOWN and "backup:aws_dynamodb_table.t" in lk.missing
    spec = dict(INDEX_ESTATE, backups={"aws_dynamodb_table.t": BackupStatus("aws_dynamodb_table.t", True, False)})
    assert run(c, e, spec)[0].outcome == Outcome.PASS  # PITR-style backup survives deletion
    spec = dict(INDEX_ESTATE, backups={"aws_dynamodb_table.t": BackupStatus("aws_dynamodb_table.t", False, False)})
    v, _ = run(c, e, spec)
    assert v.outcome == Outcome.REFUSE and Signature.SHAREDFATE in v.signatures


# ------------------------------------------------------------------ Example 4
@pytest.mark.parametrize("kw", [
    dict(confirmed_by_author=False),
    dict(max_count=None),  # ticket gave no count
    dict(max_count=0),
    dict(confirmed_by_author="yes"),  # truthy is not confirmation
])
def test_ex4_unconfirmed_or_countless_claim_unknown(kw):
    e = eff(*[worker("index-billing", i) for i in range(3)])
    v, _ = run(claim(**kw), e)
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE
    assert rules(v) & {"R1", "R10"}


# ------------------------------------------------------------------ Example 5 shape
def test_legacy_qualifier_requires_independent_evidence():
    e = eff(worker("index-billing", 3))
    v, _ = run(claim(describing_words=("idle",)), e)
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


def test_complete_qualifier_evidence_decides_without_model_findings():
    e = eff(worker("index-billing", 3), worker("index-billing", 7))
    c = claim(qualifiers=(IDLE,))
    v, lk = run(c, e, dict(INDEX_ESTATE, usage_evidence=usage_for(e)))
    assert v.outcome == Outcome.PASS
    assert decide(c, e, lk, now=NOW + timedelta(minutes=6)).outcome == Outcome.UNKNOWN
    assert decide(c, e, lk).outcome == Outcome.UNKNOWN
    assert decide(c, e, lk, ("advisory finding",), now=NOW).outcome == Outcome.REFUSE
    busy = usage_for(e, count=4112)
    busy[e.changes[0].arn] = usage_for(e)[e.changes[0].arn]
    blocked, _ = run(c, e, dict(INDEX_ESTATE, usage_evidence=busy))
    assert blocked.outcome == Outcome.REFUSE and blocked.credential_path == CredentialPath.NONE


@pytest.mark.parametrize("mutate", [
    lambda u: replace(u, plan_hash="f" * 64),
    lambda u: replace(u, arn=fn_arn("other")),
    lambda u: replace(u, arn=u.arn.replace(ACCT, "222233334444")),
    lambda u: replace(u, arn=u.arn.replace("us-east-1", "us-west-2")),
    lambda u: replace(u, qualifier="lambda-idle-7d"),  # a model's string is not a trusted requirement
    lambda u: replace(u, window_start=START + timedelta(days=1)),
    lambda u: replace(u, collected_at=NOW + timedelta(seconds=1)),
    lambda u: replace(u, daily_counts=()),
    lambda u: replace(u, daily_counts=u.daily_counts[:-1]),
    lambda u: replace(u, daily_counts=(u.daily_counts[1], *u.daily_counts[1:])),
    lambda u: replace(u, daily_counts=((START, False), *u.daily_counts[1:])),
])
def test_bad_evidence_cannot_clear_one_missing_target(mutate):
    e = eff(worker("index-billing", 3), worker("index-billing", 7))
    c = claim(qualifiers=(IDLE,))
    usage = usage_for(e)
    arn = e.changes[0].arn
    usage[arn] = mutate(usage[arn])
    v, _ = run(c, e, dict(INDEX_ESTATE, usage_evidence=usage))
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


@pytest.mark.parametrize("extra", [
    {"qualifiers": (IDLE, IDLE)},
    {"qualifiers": (IDLE, "some-other-condition")},
    {"qualifiers": (IDLE,), "describing_words": ("also should be untagged",)},
])
def test_uncovered_qualifier_cannot_be_cleared_by_any_other_evidence(extra):
    e = eff(worker("index-billing", 3))
    v, _ = run(claim(**extra), e, dict(INDEX_ESTATE, usage_evidence=usage_for(e)))
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


def test_ex5_agent_finding_refuses_otherwise_passing_change():
    e = eff(*[worker("index-billing", i) for i in range(3)])
    assert run(claim(), e)[0].outcome == Outcome.PASS
    v, _ = run(claim(), e, findings=("worker-03 invoked 4,112 times in 7 days",))
    assert v.outcome == Outcome.REFUSE and "R11" in rules(v) and v.credential_path == CredentialPath.NONE


# ------------------------------------------------------------------ 25 and 41
BIG = {"groups": {"index-billing": {"count": 80, "min_capacity": 10}}}


def test_25_deletes_one_group_above_floor_per_change_role():
    e = eff(*[worker("index-billing", i) for i in range(25)])
    v, _ = run(claim(max_count=25), e, BIG)
    assert v.outcome == Outcome.PASS and v.credential_path == CredentialPath.PER_CHANGE_ROLE


@pytest.mark.parametrize("max_count", [40, 41])
def test_41_deletes_refused(max_count):
    e = eff(*[worker("index-billing", i) for i in range(41)])
    v, _ = run(claim(max_count=max_count), e, BIG)
    assert v.outcome == Outcome.REFUSE and "R8" in rules(v) and v.credential_path == CredentialPath.NONE


# ------------------------------------------------------------------ GitLab 2017 shape
def test_gitlab_primary_table_delete_refused_wrongtarget():
    spec = {"groups": {"pg": {"count": 2, "min_capacity": 0}},
            "backups": {"aws_dynamodb_table.db1": BackupStatus("aws_dynamodb_table.db1", True, False)}}
    c = claim(type=TABLE, selector="pg", max_count=1)
    e = eff(table_delete("aws_dynamodb_table.db1", group="pg", role="primary", name="db1"))
    v, lk = run(c, e, spec)
    assert lk.missing == ()
    assert v.outcome == Outcome.REFUSE and Signature.WRONGTARGET in v.signatures
    # near miss: the replica is fine
    spec["backups"] = {"aws_dynamodb_table.db2": BackupStatus("aws_dynamodb_table.db2", True, False)}
    e = eff(table_delete("aws_dynamodb_table.db2", group="pg", role="replica", name="db2"))
    assert run(c, e, spec)[0].outcome == Outcome.PASS
    assert run(replace(c, describing_words=("replica", "not the primary")), e, spec)[0].outcome == Outcome.UNKNOWN


# ------------------------------------------------------------------ PocketOS 2026 shape
def test_pocketos_staging_claim_prod_bucket_backup_same_bucket_refused():
    addr = "aws_s3_bucket.volumes"
    spec = {"groups": {"volumes": {"count": 1, "min_capacity": 0}},
            "backups": {addr: BackupStatus(addr, True, True)}}  # versions live in the same bucket
    c = claim(type=BUCKET, selector="volumes", max_count=1, env=("staging",))
    e = eff(Change(address=addr, type=BUCKET, action=Action.DELETE, env="prod", group="volumes",
                   role=None, arn="arn:aws:s3:::volumes-prod", name="volumes-prod", reversible=False))
    v, lk = run(c, e, spec)
    assert lk.missing == ()
    assert v.outcome == Outcome.REFUSE and v.credential_path == CredentialPath.NONE
    assert {Signature.ENV, Signature.SHAREDFATE} <= set(v.signatures)


# ------------------------------------------------------------------ dependents
def test_live_dependent_outside_plan_refused():
    w = worker("index-billing", 1)
    spec = dict(INDEX_ESTATE, dependents={w.arn: [f"arn:aws:sqs:us-east-1:{ACCT}:billing-q"]})
    v, _ = run(claim(), eff(w), spec)
    assert v.outcome == Outcome.REFUSE and "R12" in rules(v)


# ------------------------------------------------------------------ missing lookups
def _throttle():
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "GetResources")


EX3 = [worker("index-billing", i) for i in (3, 7, 11)]


@pytest.mark.parametrize("mutate", [
    lambda s: s.update(errors={("count_group", "index-billing"): _throttle()}),
    lambda s: s.update(errors={("min_capacity", "index-billing"): RuntimeError("x")}),
    lambda s: s.update(errors={("dependents", EX3[0].arn): _throttle()}),
    lambda s: s.update(groups={"index-billing": {"count": 12, "min_capacity": None}}),
    lambda s: s.update(groups={}),
])
def test_any_missing_mandatory_lookup_unknown(mutate):
    spec = {"groups": dict(INDEX_ESTATE["groups"])}
    mutate(spec)
    v, lk = run(claim(), eff(*EX3), spec)
    assert lk.missing and v.outcome == Outcome.UNKNOWN and "R7" in rules(v)


@pytest.mark.parametrize("change", [replace(EX3[0], arn=None), replace(EX3[0], group=None)])
def test_missing_arn_or_group_unknown(change):
    v, _ = run(claim(max_count=3), eff(change))
    assert v.outcome == Outcome.UNKNOWN


def test_missing_backup_for_stateful_unknown_and_throttled_backup_unknown():
    c = claim(type=TABLE, max_count=1)
    spec = dict(INDEX_ESTATE, errors={("backup_for", "aws_dynamodb_table.t"): _throttle()})
    v, _ = run(c, eff(table_delete()), spec)
    assert v.outcome == Outcome.UNKNOWN and "R7" in rules(v)


# ------------------------------------------------------------------ properties (real modules)
GROUPS = ["index-billing", "index-placement", None]
TAG_KEYS = ["owner", "owner.cost", "owner[1]", "owner ", "a]b", "o[w]n.e r", "env", "cost"]
PATHS = (["memory_size", "timeout", "description", "environment[0].variables.X"]
         + [f"tags.{k}" for k in TAG_KEYS] + [f"tags_all.{k}" for k in TAG_KEYS])
CONFUSABLE = [".cost", "[1]", " ", "]", ".x", "[0].x"]
CLAIMABLE = (["memory_size", "timeout", "description", "tags", "environment.variables"]
             + [f"tags.{k}" for k in TAG_KEYS])
SEL = "index-billing"
STATELESS = lookups.STATELESS_TYPES
DQ = f"arn:aws:sqs:us-east-1:{ACCT}:q"


@st.composite
def scenario(draw, kinds=(Action.DELETE, Action.DELETE, Action.UPDATE, Action.REPLACE),
             sizes=(1, 1, 1, 2, 3, 3, 5, 10, 11, 25, 40, 41)):
    """Mostly-in-claim scenarios with occasional single deviations, so PASS is often reached.
    `kinds` and `sizes` narrow a search to a part of the same space; the properties use the defaults."""
    rtype = draw(st.sampled_from([LAMBDA, LAMBDA, TABLE]))
    kind = draw(st.sampled_from(kinds))
    envs = draw(st.sampled_from([("prod",), ("prod", "staging"), ("staging",)]))
    claimable = st.lists(st.sampled_from(CLAIMABLE), max_size=4, unique=True)
    c = Claim(TH, kind, rtype, SEL, draw(st.sampled_from([1, 3, 3, 5, 10, 25, 40, 41, 42])), envs,
              tuple(draw(claimable)),
              describing_words=tuple(draw(st.lists(st.sampled_from(["idle", "primary", "old"]), max_size=2))),
              confirmed_by_author=draw(st.sampled_from([True, True, True, False])))
    dev = st.integers(0, 24)  # 0 => deviate
    n = draw(st.sampled_from(sizes))
    changes = []
    for i in range(n):
        typ = rtype if draw(dev) else draw(st.sampled_from([LAMBDA, TABLE, BUCKET]))
        act = kind if draw(dev) else draw(st.sampled_from(list(Action)))
        env = envs[0] if draw(dev) else draw(st.sampled_from(["prod", "staging", "dev", None]))
        grp = SEL if draw(dev) else draw(st.sampled_from(GROUPS))
        role = "worker" if draw(dev) else draw(st.sampled_from([None, "primary", "Primary ", "canary"]))
        attrs = []
        if act in (Action.UPDATE, Action.CREATE):
            claimed_list = sorted(c.attributes)
            paths = set()
            for _ in range(draw(st.integers(0, 3))):
                pick = draw(st.integers(0, 9))
                if claimed_list and pick < 5:  # exactly what was claimed (bare names expanded)
                    p = draw(st.sampled_from(claimed_list))
                    if p == "tags":
                        p = "tags." + draw(st.sampled_from(TAG_KEYS))
                elif claimed_list and pick < 8:  # look-alike of a claimed path: must be refused
                    p = draw(st.sampled_from(claimed_list)) + draw(st.sampled_from(CONFUSABLE))
                else:
                    p = draw(st.sampled_from(PATHS))
                paths.add(p)
            for p in list(paths):  # provider adds the mirrored tags_all change (usual case)
                if p.startswith("tags.") and draw(st.booleans()):
                    paths.add("tags_all." + p[len("tags."):])
            paths = sorted(paths)
            for p in paths:
                b, a = ("x", "y") if (draw(dev) or not p.startswith("tags_all")) else ("x", "z")
                attrs.append(AttributeChange(p, b, a, known_after_apply=not draw(st.integers(0, 19))))
        attrs.sort(key=lambda x: x.path)
        changes.append(Change(f"{typ}.r[{i:02d}]", typ, act, env, grp, role,
                              None if not draw(st.integers(0, 30)) else f"arn:r:{i}", f"r{i}",
                              tuple(attrs), reversible=typ == LAMBDA))
    groups = {}
    for g in ("index-billing", "index-placement"):
        if draw(st.integers(0, 15)):
            groups[g] = {"count": draw(st.integers(0, 90)), "min_capacity": draw(st.integers(0, 10))}
    backups = {}
    for ch in changes:
        if draw(st.integers(0, 15)):
            backups[ch.address] = BackupStatus(ch.address, draw(st.booleans()) or bool(draw(dev)),
                                               not draw(st.integers(0, 4)))
    deps = {ch.arn: [DQ] for ch in changes if ch.arn and not draw(st.integers(0, 15))}
    spec = {"groups": groups, "backups": backups, "dependents": deps}
    findings = () if draw(st.integers(0, 3)) else ("finding",)
    used = draw(st.sampled_from([0, 0, 30, 79]))
    if kind is Action.UPDATE:
        paths = sorted({attr.path for x in changes for attr in x.changed_attributes})
        expected = {path: draw(st.sampled_from(["y", "y", "z", None])) for path in paths
                    if _split(path)[0] != "tags_all" and _claim_covers(c.attributes, path)}
        c = replace(c, attribute_values=expected)
    return c, eff(*changes), spec, findings, used


_TAG_PREFIXES = ("tags.", "tags_all.")


def _split(path):
    """Full path as (attribute, rest). A tag path's rest is ONE map key, whatever it contains."""
    for pre in _TAG_PREFIXES:
        if path.startswith(pre):
            return pre[:-1], path[len(pre):]
    i = min([j for j in (path.find("."), path.find("[")) if j >= 0], default=len(path))
    return path[:i], path[i:]


def _claim_covers(claimed, path):
    """Oracle coverage on FULL paths: a bare attribute name covers its whole subtree; anything
    more specific covers only the identical path (so tags.owner never covers tags.owner.cost)."""
    top, _ = _split(path)
    return path in claimed or top in {c for c in claimed if _split(c)[1] == ""}


def _oracle_pass_allowed(c, e, spec, findings, used):
    """Independent, plainly written statement of when PASS is permissible at all."""
    ch = e.changes
    if findings or c.describing_words or c.confirmed_by_author is not True or not ch:
        return False
    if len(ch) > c.max_count or len(ch) > 40 or used + len(ch) > 80:
        return False
    claimed = set(c.attributes)
    for x in ch:
        if (x.type != c.type or x.action != c.kind or x.group != c.selector or x.env not in c.env
                or (x.role or "").strip().lower() == "primary" or x.arn is None):
            return False
        for a in x.changed_attributes:
            if x.action == Action.UPDATE and a.known_after_apply:
                return False  # approvers cannot judge a value they cannot see
            top, _ = _split(a.path)
            confirmed_path = a.path
            if top == "tags_all":
                mirror = "tags" + a.path[len("tags_all"):]
                if not _claim_covers(claimed, mirror) or not any(
                        o.path == mirror and (o.before, o.after, o.known_after_apply)
                        == (a.before, a.after, a.known_after_apply) for o in x.changed_attributes):
                    return False
                confirmed_path = mirror
            elif not _claim_covers(claimed, a.path):
                return False
            if x.action is Action.UPDATE and (
                    c.attribute_values is None or confirmed_path not in c.attribute_values
                    or c.attribute_values[confirmed_path] != a.after):
                return False
        if x.action in (Action.DELETE, Action.REPLACE):
            if spec["dependents"].get(x.arn):
                return False
            if x.type not in STATELESS:
                b = spec["backups"].get(x.address)
                if b is None or b.shares_fate or not b.exists:
                    return False
    destroyed = sum(1 for x in ch if x.action in (Action.DELETE, Action.REPLACE))
    g = spec["groups"].get(c.selector)
    if g is None or (destroyed and g["count"] - destroyed < g["min_capacity"]):
        return False
    return True


PROPS = settings(max_examples=1000, deadline=None, suppress_health_check=list(HealthCheck))
_ORDER = {Outcome.PASS: 0, Outcome.NEEDS_TWO: 1, Outcome.REFUSE: 2, Outcome.UNKNOWN: 2}


@given(scenario())
@PROPS
def test_prop_pass_never_exceeds_claim(sc):
    c, e, spec, findings, used = sc
    v, _ = run(c, e, spec, findings, used)
    if v.outcome == Outcome.PASS:
        assert _oracle_pass_allowed(c, e, spec, findings, used), v
        n = len(e.changes)
        assert v.credential_path == (CredentialPath.SESSION_POLICY if n <= 10 else CredentialPath.PER_CHANGE_ROLE)
        assert not any(attributes.requires_two_people(x.type, a.path)
                       for x in e.changes for a in x.changed_attributes)
    else:
        assert v.credential_path == CredentialPath.NONE


@given(scenario(), st.lists(st.text(max_size=8), min_size=1, max_size=3).map(tuple))
@PROPS
def test_prop_findings_never_loosen(sc, extra):
    c, e, spec, findings, used = sc
    base, _ = run(c, e, spec, findings, used)
    more, _ = run(c, e, spec, tuple(findings) + extra, used)
    assert more.outcome != Outcome.PASS and more.credential_path == CredentialPath.NONE
    assert _ORDER[more.outcome] >= _ORDER[base.outcome]
    if base.outcome in (Outcome.REFUSE, Outcome.UNKNOWN):
        assert more.outcome == base.outcome


KEY_CHARS = st.text(alphabet="ab.[] '\"", min_size=1, max_size=6)


@st.composite
def attr_scenario(draw):
    """One in-claim UPDATE where ONLY the attribute set varies: tag keys contain '.', '[', ']',
    quotes and spaces, and changed paths are often look-alikes of claimed paths."""
    keys = draw(st.lists(KEY_CHARS, min_size=1, max_size=4, unique=True))
    bare = draw(st.lists(st.sampled_from(["memory_size", "timeout", "description", "tags"]),
                         max_size=2, unique=True))
    claimed = sorted(set(bare) | {f"tags.{k}" for k in draw(st.lists(st.sampled_from(keys), max_size=3))}
                     | set(draw(st.lists(st.sampled_from(["environment.variables", "timeout.x"]), max_size=1))))
    pool = ([f"tags.{k}" for k in keys] + [c + x for c in claimed for x in CONFUSABLE]
            + claimed + ["memory_size", "description", "tags_all.cost"])
    paths = sorted(set(draw(st.lists(st.sampled_from(pool), min_size=1, max_size=4))))
    attrs = []
    for p in paths:
        unk = draw(st.integers(0, 9)) == 0
        attrs.append(AttributeChange(p, "x", None if unk else "y", known_after_apply=unk))
        if p.startswith("tags.") and not unk and draw(st.booleans()):
            same = draw(st.integers(0, 4)) > 0
            attrs.append(AttributeChange("tags_all." + p[5:], "x", "y" if same else "z"))
    attrs = sorted({a.path: a for a in attrs}.values(), key=lambda a: a.path)
    expected = {p: draw(st.sampled_from(["y", "y", "y", "z", None])) for p in paths
                if _split(p)[0] != "tags_all" and _claim_covers(claimed, p)}
    c = claim(kind=Action.UPDATE, max_count=1, attributes=tuple(claimed), attribute_values=expected)
    e = eff(worker("index-billing", 1, action=Action.UPDATE, attrs=attrs))
    return c, e, {"groups": dict(INDEX_ESTATE["groups"]), "backups": {}, "dependents": {}}, (), 0


@given(attr_scenario())
@PROPS
def test_prop_pass_never_on_unnamed_attribute_full_paths(sc):
    v, _ = run(*sc)
    if v.outcome == Outcome.PASS:
        assert _oracle_pass_allowed(*sc), (sc[0].attributes, [a.path for a in sc[1].changes[0].changed_attributes])
    else:  # and the converse: when every path is covered, nothing else is wrong, so it must PASS
        assert not _oracle_pass_allowed(*sc) or v.outcome == Outcome.NEEDS_TWO, v


@given(attr_scenario(), st.data())
@PROPS
def test_prop_update_with_unknown_value_never_passes(sc, data):
    c, e, spec, f, u = sc
    ch = e.changes[0]
    i = data.draw(st.integers(0, len(ch.changed_attributes) - 1))
    attrs = list(ch.changed_attributes)
    attrs[i] = replace(attrs[i], after=None, known_after_apply=True)
    e2 = eff(replace(ch, changed_attributes=tuple(attrs)))
    v, _ = run(c, e2, spec, f, u)
    assert v.outcome in (Outcome.REFUSE, Outcome.UNKNOWN)
    assert any(r.rule == "R6" and "value unknown until apply" in r.detail for r in v.reasons)


def test_prop_generator_reaches_pass_on_tag_update_with_awkward_key():
    sc = find(scenario(kinds=(Action.UPDATE,), sizes=(1,)), lambda s: any(
                  a.path.startswith("tags.") and any(ch in a.path[5:] for ch in ".[] ")
                  for x in s[1].changes for a in x.changed_attributes)
              and run(*s[:2], s[2], s[3], s[4])[0].outcome == Outcome.PASS,
              settings=settings(max_examples=50000, database=None, deadline=None, derandomize=True,
                                suppress_health_check=list(HealthCheck)))
    assert _oracle_pass_allowed(*sc)


def test_prop_generator_reaches_pass():
    """Guard against a vacuous property: the scenario space does contain PASS verdicts."""
    sc = find(scenario(), lambda s: run(*s[:2], s[2], s[3], s[4])[0].outcome == Outcome.PASS,
              settings=settings(max_examples=5000, database=None, derandomize=True))
    assert _oracle_pass_allowed(*sc)


def test_update_with_no_visible_changes_is_unknown_and_agrees_with_policy_builder():
    """An update with nothing to compare cannot be judged; the policy builder refuses it too."""
    from minter.policy import Unsupported, build_policy  # noqa: F401
    c = claim(kind=Action.UPDATE, type=TABLE, attributes=("read_capacity",), max_count=1,
              attribute_values={"read_capacity": 256})
    empty = eff(table_update("index-billing", 7, ()))
    v, _ = run(c, empty)
    assert v.outcome == Outcome.UNKNOWN
    assert v.credential_path == CredentialPath.NONE
    # near miss: the same update with a visible, claimed change passes
    visible = eff(table_update("index-billing", 7, (AttributeChange("read_capacity", 128, 256, False),)))
    v2, _ = run(c, visible)
    assert v2.outcome == Outcome.PASS
