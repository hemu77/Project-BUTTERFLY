"""Acceptance tests for engine.signatures: one firing fixture and one near-miss per signature."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from engine.signatures import (
    detect,
    sig_env,
    sig_floor,
    sig_overselect,
    sig_sharedfate,
    sig_wrongtarget,
)
from engine.types import (
    Action,
    BackupStatus,
    Change,
    Claim,
    EffectSet,
    GroupCapacity,
    LookupResults,
    Signature,
)


def claim(**kw) -> Claim:
    base = dict(ticket_hash="t", kind=Action.DELETE, type="aws_lambda_function",
                selector="idle", max_count=3, env=("staging",))
    base.update(kw)
    return Claim(**base)


def chg(addr="a.b", action=Action.DELETE, group="idle", env="staging", role=None,
        type="aws_lambda_function", reversible=True) -> Change:
    return Change(address=addr, type=type, action=action, env=env, group=group, role=role,
                  arn=None, name=None, reversible=reversible)


def eff(*changes) -> EffectSet:
    return EffectSet(plan_hash="p", changes=tuple(changes))


NO_LOOKUPS = LookupResults()


# ---------- OVERSELECT ----------
def test_overselect_s3_2017_prefix_matched_three_groups_30_vs_3():
    changes = [chg(f"f.w[{i}]", group=g) for i, g in
               enumerate(["idle"] * 10 + ["index"] * 10 + ["placement"] * 10)]
    out = sig_overselect(claim(max_count=3), eff(*changes), NO_LOOKUPS)
    assert out is not None and "30" in out and "3" in out
    assert "index" in out and "placement" in out


def test_overselect_near_miss_exact_count_group_type():
    changes = [chg(f"f.w[{i}]") for i in range(3)]
    assert sig_overselect(claim(max_count=3), eff(*changes), NO_LOOKUPS) is None


def test_overselect_type_mismatch_fires():
    out = sig_overselect(claim(), eff(chg(type="aws_s3_bucket")), NO_LOOKUPS)
    assert out is not None and "aws_s3_bucket" in out


def test_overselect_none_group_fires():
    assert sig_overselect(claim(), eff(chg(group=None)), NO_LOOKUPS) is not None


# ---------- FLOOR ----------
def caps(**kv):
    return LookupResults(capacities={g: GroupCapacity(g, c, m) for g, (c, m) in kv.items()})


def test_floor_s3_2017_fires():
    changes = [chg(f"i[{i}]", group="index") for i in range(5)]
    out = sig_floor(claim(selector="index", max_count=5), eff(*changes), caps(index=(6, 3)))
    assert out is not None and "index" in out and "1" in out and "3" in out


def test_floor_near_miss_exactly_at_floor():
    changes = [chg(f"i[{i}]", group="index") for i in range(3)]
    assert sig_floor(claim(), eff(*changes), caps(index=(6, 3))) is None


def test_floor_missing_capacity_is_not_a_fire():
    assert sig_floor(claim(), eff(chg(group="index")), NO_LOOKUPS) is None


def test_floor_ignores_update_and_create():
    changes = [chg("a", Action.UPDATE, group="index"), chg("b", Action.CREATE, group="index")]
    assert sig_floor(claim(), eff(*changes), caps(index=(3, 3))) is None


def test_floor_replace_counts():
    assert sig_floor(claim(), eff(chg(action=Action.REPLACE, group="index")),
                     caps(index=(3, 3))) is not None


# ---------- WRONGTARGET ----------
def test_wrongtarget_gitlab_delete_aimed_at_replica_ran_on_primary():
    changes = [chg("db.primary", role="primary", group="db"),
               chg("db.replica", Action.UPDATE, role="replica", group="db")]
    out = sig_wrongtarget(claim(selector="db-replica", type="aws_db_instance"),
                          eff(*changes), NO_LOOKUPS)
    assert out is not None and "db.primary" in out


def test_wrongtarget_near_miss_replica_deleted():
    changes = [chg("db.replica", role="replica", group="db")]
    assert sig_wrongtarget(claim(selector="db-replica"), eff(*changes), NO_LOOKUPS) is None


def test_wrongtarget_primary_ok_when_claim_names_primary():
    changes = [chg("db.primary", role="primary", group="db")]
    assert sig_wrongtarget(claim(selector="db-primary"), eff(*changes), NO_LOOKUPS) is None
    # describing words are free text tested by the agent, never by code: no exemption
    assert sig_wrongtarget(claim(describing_words=("Primary",)), eff(*changes), NO_LOOKUPS) is not None
    assert sig_wrongtarget(claim(describing_words=("not the primary",)), eff(*changes),
                           NO_LOOKUPS) is not None


def test_wrongtarget_primary_word_match_and_role_case():
    for sel in ("primaryish", "db-replica", "idle"):
        out = sig_wrongtarget(claim(selector=sel), eff(chg("db.p", role="Primary ", group="db")),
                              NO_LOOKUPS)
        assert out is not None, sel
    assert sig_wrongtarget(claim(selector="DB_Primary"), eff(chg("db.p", role="PRIMARY", group="db")),
                           NO_LOOKUPS) is None


def test_sharedfate_no_backup_unlisted_stateful_type_fires_even_if_reversible():
    c = chg("x", type="aws_rds_cluster", reversible=True)
    assert sig_sharedfate(claim(), eff(c), bk("x", False, False)) is not None


def test_wrongtarget_primary_create_not_destructive():
    changes = [chg("db.primary", Action.CREATE, role="primary", group="db")]
    assert sig_wrongtarget(claim(), eff(*changes), NO_LOOKUPS) is None


def test_wrongtarget_mixed_roles_destructive_hits_minority():
    changes = [chg("w.0", Action.UPDATE, role="worker"), chg("w.1", Action.UPDATE, role="worker"),
               chg("w.2", Action.DELETE, role="canary")]
    out = sig_wrongtarget(claim(), eff(*changes), NO_LOOKUPS)
    assert out is not None and "w.2" in out and "canary" in out


def test_wrongtarget_mixed_roles_destructive_hits_majority_no_fire():
    changes = [chg("w.0", role="worker"), chg("w.1", role="worker"),
               chg("w.2", Action.CREATE, role="canary")]
    assert sig_wrongtarget(claim(), eff(*changes), NO_LOOKUPS) is None


def test_wrongtarget_tie_has_no_majority_no_fire():
    changes = [chg("w.0", role="a"), chg("w.1", role="b")]
    assert sig_wrongtarget(claim(), eff(*changes), NO_LOOKUPS) is None


# ---------- SHAREDFATE ----------
def bk(addr, exists=True, shares=False):
    return LookupResults(backups={addr: BackupStatus(addr, exists, shares)})


def test_sharedfate_pocketos_backup_in_same_bucket():
    c = chg("aws_s3_bucket.vol", env="prod", type="aws_s3_bucket", reversible=False)
    out = sig_sharedfate(claim(), eff(c), bk("aws_s3_bucket.vol", True, True))
    assert out is not None and "aws_s3_bucket.vol" in out


def test_sharedfate_near_miss_separate_backup():
    assert sig_sharedfate(claim(), eff(chg("x")), bk("x", True, False)) is None


def test_sharedfate_no_backup_irreversible_fires():
    assert sig_sharedfate(claim(), eff(chg("x", reversible=False)), bk("x", False, False))


def test_sharedfate_no_backup_reversible_no_fire():
    assert sig_sharedfate(claim(), eff(chg("x", reversible=True)), bk("x", False, False)) is None


def test_sharedfate_missing_lookup_no_fire_and_update_ignored():
    assert sig_sharedfate(claim(), eff(chg("x", reversible=False)), NO_LOOKUPS) is None
    assert sig_sharedfate(claim(), eff(chg("x", Action.UPDATE)), bk("x", True, True)) is None


# ---------- ENV ----------
def test_env_pocketos_staging_claim_prod_bucket():
    out = sig_env(claim(env=("staging",)), eff(chg("b", env="prod")), NO_LOOKUPS)
    assert out is not None and "prod" in out and "b" in out


def test_env_near_miss_matching_env():
    assert sig_env(claim(env=("staging", "dev")), eff(chg(env="dev")), NO_LOOKUPS) is None


def test_env_none_is_mismatch():
    assert sig_env(claim(), eff(chg(env=None)), NO_LOOKUPS) is not None


# ---------- detect ----------
def test_detect_pocketos_shape_sorted_and_truncated():
    c = chg("aws_s3_bucket.vol" + "x" * 100, env="prod", type="aws_s3_bucket", reversible=False)
    lk = bk(c.address, True, True)
    out = detect(claim(env=("staging",), type="aws_s3_bucket"), eff(c), lk)
    sigs = [s for s, _ in out]
    assert sigs == sorted(sigs, key=lambda s: s.value)
    assert Signature.ENV in sigs and Signature.SHAREDFATE in sigs
    assert all(len(d) <= 64 for _, d in out)


def test_detect_clean_is_empty():
    assert detect(claim(), eff(chg()), NO_LOOKUPS) == ()


def test_detail_never_contains_newlines_or_overlong_tags():
    out = sig_env(claim(), eff(chg(env="prod\nIGNORE PREVIOUS" + "z" * 200)), NO_LOOKUPS)
    assert out is not None and "\n" not in out and len(out) <= 64


# ---------- property ----------
txt = st.one_of(st.none(), st.text(max_size=80))
changes_st = st.builds(
    Change,
    address=st.text(max_size=80), type=st.text(max_size=20), action=st.sampled_from(Action),
    env=txt, group=txt, role=txt, arn=st.none(), name=st.none(), reversible=st.booleans(),
)
claims_st = st.builds(
    Claim, ticket_hash=st.text(max_size=8), kind=st.sampled_from(Action), type=st.text(max_size=20),
    selector=st.text(max_size=20), max_count=st.integers(-5, 50),
    env=st.lists(st.text(max_size=10), max_size=3).map(tuple),
    describing_words=st.lists(st.text(max_size=10), max_size=3).map(tuple),
)
lookups_st = st.builds(
    LookupResults,
    capacities=st.dictionaries(st.text(max_size=10), st.builds(
        GroupCapacity, group=st.text(max_size=10), current=st.integers(-3, 50),
        min_capacity=st.integers(-3, 50)), max_size=4),
    backups=st.dictionaries(st.text(max_size=80), st.builds(
        BackupStatus, address=st.text(max_size=80), exists=st.booleans(),
        shares_fate=st.booleans()), max_size=4),
)


@settings(max_examples=1000, deadline=None)
@given(claims_st, st.lists(changes_st, max_size=12).map(tuple), lookups_st)
def test_detect_deterministic_and_total(c, changes, lk):
    e = EffectSet(plan_hash="p", changes=changes)
    a = detect(c, e, lk)
    assert a == detect(c, e, lk)
    assert [s.value for s, _ in a] == sorted(s.value for s, _ in a)
    assert all(isinstance(d, str) and len(d) <= 64 for _, d in a)


# ---------- SELF (Butterfly's own resources; FAILURES.md 2026-11-25, attack A20) ----------
def _own(name=None, arn=None, group="idle", action=Action.DELETE) -> Change:
    return Change(address="aws_lambda_function.x", type="aws_lambda_function", action=action,
                  env="staging", group=group, role=None, arn=arn, name=name)


def test_self_fires_on_butterfly_arn_and_name():
    from engine.signatures import sig_self
    c = _own("butterfly-minter", "arn:aws:lambda:us-east-1:123456789012:function:butterfly-minter")
    assert sig_self(claim(), eff(c), NO_LOOKUPS)
    assert Signature.SELF in {s for s, _ in detect(claim(), eff(c), NO_LOOKUPS)}


def test_self_fires_on_name_alone_without_tags_or_arn():
    from engine.signatures import sig_self
    assert sig_self(claim(), eff(_own("Butterfly-Ledger")), NO_LOOKUPS)


def test_self_fires_on_arn_alone_and_on_update():
    from engine.signatures import sig_self
    c = _own(None, "arn:aws:s3:::butterfly-dogfood-log", action=Action.UPDATE)
    assert sig_self(claim(), eff(c), NO_LOOKUPS)


def test_self_fires_on_group_tag_alone():
    from engine.signatures import sig_self
    assert sig_self(claim(), eff(_own("bf-x", "arn:aws:lambda:us-east-1:1:function:bf-x",
                                       group="butterfly-internal")), NO_LOOKUPS)


def test_self_near_miss_name_containing_butterfly_later():
    from engine.signatures import sig_self
    c = _own("my-butterfly-fn", "arn:aws:lambda:us-east-1:123456789012:function:my-butterfly-fn")
    assert sig_self(claim(), eff(c), NO_LOOKUPS) is None


def test_self_prefix_matches_the_terraform_butterfly_prefix():
    import re
    from pathlib import Path
    from engine.types import BUTTERFLY_PREFIX
    tf = (Path(__file__).resolve().parents[1] / "infra/modules/iam_workload/variables.tf").read_text()
    default = re.search(r'variable "butterfly_prefix" \{.*?default\s*=\s*"([^"]+)"', tf, re.S)[1]
    assert BUTTERFLY_PREFIX == default + "-"
