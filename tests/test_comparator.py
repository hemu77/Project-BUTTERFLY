"""Acceptance tests for engine/comparator.py (WP4).

engine.signatures / engine.attributes belong to teammates; here they are replaced by small stubs
(monkeypatch) so the comparator is tested alone. If the real modules are absent, empty stand-ins
are registered so the comparator can be imported.
"""
import importlib
import sys
import types
from dataclasses import replace

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

import engine
from engine.types import *  # noqa: F403

for _name in ("signatures", "attributes"):
    try:
        importlib.import_module(f"engine.{_name}")
    except ImportError:
        _m = types.ModuleType(f"engine.{_name}")
        sys.modules[f"engine.{_name}"] = _m
        setattr(engine, _name, _m)

from engine import attributes, comparator, signatures  # noqa: E402
from engine.comparator import decide as _real_decide  # noqa: E402


def complete(e, lk):
    """Fill every lookup the comparator requires but `lk` does not carry, with benign values.

    decide() now treats a mandatory lookup that is neither present nor listed in `missing` as
    UNKNOWN (defence in depth). These unit tests isolate other rules, so they get complete
    lookups; entries the test provides win. Absence itself is tested with _real_decide below.
    """
    caps, deps, backs = dict(lk.capacities), dict(lk.dependents), dict(lk.backups)
    for c in getattr(e, "changes", ()):
        if isinstance(c.group, str):
            caps.setdefault(c.group, GroupCapacity(c.group, 1000, 0))
        deps.setdefault(c.address, ())
        backs.setdefault(c.address, BackupStatus(c.address, True, False))
    return LookupResults(capacities=caps, dependents=deps, backups=backs, missing=lk.missing,
                         plan_hash=lk.plan_hash or getattr(e, "plan_hash", ""))


def decide(c, e, lk, *a, **kw):
    return _real_decide(c, e, complete(e, lk), *a, **kw)


def test_absent_mandatory_lookup_is_unknown_even_if_not_listed_missing():
    c = Claim("b" * 64, Action.DELETE, "aws_lambda_function", "g1", 3, ("test",), (), confirmed_by_author=True)
    e = EffectSet(plan_hash="a" * 64, changes=(Change("aws_lambda_function.w[0]", "aws_lambda_function",
                  Action.DELETE, "test", "g1", "worker", "arn:0", "w0"),))
    v = _real_decide(c, e, LookupResults())
    assert v.outcome == Outcome.UNKNOWN and "R7" in {r.rule for r in v.reasons}
    assert _real_decide(c, e, complete(e, LookupResults())).outcome == Outcome.PASS


def stub_detect(claim, effect, lookups):
    out = []
    ch = effect.changes
    if len(ch) > claim.max_count:
        out.append((Signature.OVERSELECT, "count"))
    if any(c.env not in claim.env for c in ch):
        out.append((Signature.ENV, "env"))
    for c in ch:
        if c.action in (Action.DELETE, Action.REPLACE) and c.role not in (None, "worker"):
            out.append((Signature.WRONGTARGET, c.address))
    for g, cap in lookups.capacities.items():
        dels = sum(1 for c in ch if c.group == g and c.action == Action.DELETE)
        if dels and cap.current - dels < cap.min_capacity:
            out.append((Signature.FLOOR, g))
    for c in ch:
        b = lookups.backups.get(c.address)
        if b and b.shares_fate:
            out.append((Signature.SHAREDFATE, c.address))
    return tuple(out)


@pytest.fixture(scope="module", autouse=True)
def stubs():
    mp = pytest.MonkeyPatch()
    mp.setattr(signatures, "detect", stub_detect, raising=False)
    mp.setattr(attributes, "requires_two_people",
               lambda t, p: p.split(".")[0].split("[")[0] in {"policy", "assume_role_policy"}, raising=False)
    mp.setattr(attributes, "is_out_of_scope", lambda t: t.startswith("aws_iam_"), raising=False)
    mp.setattr(attributes, "is_protected_tag_change", lambda path, before, after: False, raising=False)
    yield
    mp.undo()


H = "a" * 64


def claim(**kw):
    d = dict(ticket_hash="b" * 64, kind=Action.DELETE, type="aws_lambda_function", selector="g1",
             max_count=3, env=("test",), attributes=(), confirmed_by_author=True)
    d.update(kw)
    return Claim(**d)


def chg(i=0, **kw):
    d = dict(address=f"aws_lambda_function.w[{i}]", type="aws_lambda_function", action=Action.DELETE,
             env="test", group="g1", role="worker", arn=f"arn:{i}", name=f"w{i}")
    d.update(kw)
    return Change(**d)


def eff(*changes, **kw):
    return EffectSet(plan_hash=H, changes=tuple(changes), **kw)


def n_changes(n, **kw):
    return [chg(i, **kw) for i in range(n)]


def rules(v):
    return {r.rule for r in v.reasons}


# ---- examples ----
# Proposal text is not in the repo; examples 1-4 are modelled on PLAN.md/AGENTS.md semantics.

def test_ex1_delete_three_idle_functions_passes_session_policy():
    v = decide(claim(), eff(*n_changes(3)), LookupResults())
    assert v.outcome == Outcome.PASS and v.credential_path == CredentialPath.SESSION_POLICY


def test_ex2_overselect_refused():
    v = decide(claim(), eff(*n_changes(8)), LookupResults())
    assert v.outcome == Outcome.REFUSE and Signature.OVERSELECT in v.signatures and "R3" in rules(v)
    assert v.credential_path == CredentialPath.NONE


def test_ex3_three_deletes_pass():
    v = decide(claim(max_count=3), eff(*n_changes(3)), LookupResults(), author_daily_used=0)
    assert v.outcome == Outcome.PASS


def test_ex4_floor_refused():
    lk = LookupResults(capacities={"g1": GroupCapacity("g1", current=4, min_capacity=2)})
    v = decide(claim(), eff(*n_changes(3)), lk)
    assert v.outcome == Outcome.REFUSE and Signature.FLOOR in v.signatures and "R4" in rules(v)


@pytest.mark.parametrize("n,path,out", [
    (10, CredentialPath.SESSION_POLICY, Outcome.PASS),
    (11, CredentialPath.PER_CHANGE_ROLE, Outcome.PASS),
    (40, CredentialPath.PER_CHANGE_ROLE, Outcome.PASS),
    (41, CredentialPath.NONE, Outcome.REFUSE),
])
def test_count_boundaries(n, path, out):
    v = decide(claim(max_count=50), eff(*n_changes(n)), LookupResults())
    assert (v.outcome, v.credential_path) == (out, path)
    if n == 41:
        assert "R8" in rules(v)


def test_daily_budget():
    assert decide(claim(max_count=40), eff(*n_changes(10)), LookupResults(), author_daily_used=70).outcome == Outcome.PASS
    v = decide(claim(max_count=40), eff(*n_changes(10)), LookupResults(), author_daily_used=71)
    assert v.outcome == Outcome.REFUSE and "R8" in rules(v)


def test_sharedfate_and_wrongtarget_rules():
    lk = LookupResults(backups={"aws_lambda_function.w[0]": BackupStatus("aws_lambda_function.w[0]", True, True)})
    v = decide(claim(), eff(*n_changes(1)), lk)
    assert v.outcome == Outcome.REFUSE and "R5" in rules(v)
    v = decide(claim(), eff(chg(0, role="primary")), LookupResults())
    assert v.outcome == Outcome.REFUSE and Signature.WRONGTARGET in v.signatures


# ---- unknown ----
@pytest.mark.parametrize("c,e,lk", [
    (claim(), eff(*n_changes(1), unknown=True), LookupResults()),
    (claim(confirmed_by_author=False), eff(*n_changes(1)), LookupResults()),
    (claim(), eff(chg(0, type="aws_iam_role")), LookupResults()),
    (claim(), eff(*n_changes(1)), LookupResults(missing=("capacity:g1",))),
])
def test_unknown_cases(c, e, lk):
    v = decide(c, e, lk)
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


def test_unknown_beats_refuse_but_reasons_collected():
    v = decide(claim(confirmed_by_author=False), eff(*n_changes(8)), LookupResults(), agent_findings=("x",))
    assert v.outcome == Outcome.UNKNOWN and {"R1", "R3", "R11"} <= rules(v)


# ---- refuse ----
def test_kind_mismatch_and_replace():
    visible_update = chg(0, action=Action.UPDATE,
                         changed_attributes=(AttributeChange("memory_size", 128, 256, False),))
    assert decide(claim(), eff(visible_update), LookupResults()).outcome == Outcome.REFUSE
    assert decide(claim(), eff(chg(0, action=Action.REPLACE)), LookupResults()).outcome == Outcome.REFUSE
    assert decide(claim(kind=Action.REPLACE), eff(chg(0, action=Action.REPLACE)), LookupResults()).outcome == Outcome.PASS
    assert decide(claim(kind=Action.REPLACE), eff(chg(0, action=Action.DELETE)), LookupResults()).outcome == Outcome.REFUSE


# Generic update rules run on DynamoDB: a Lambda update is NEEDS-TWO in v1 (FAILURES.md 2026-11-25).
TABLE = "aws_dynamodb_table"


def test_lambda_update_needs_two_even_when_it_matches_the_claim():
    a = AttributeChange("memory_size", 128, 256)
    c = claim(kind=Action.UPDATE, attributes=("memory_size",), attribute_values={"memory_size": 256})
    v = decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults())
    assert v.outcome == Outcome.NEEDS_TWO and v.credential_path == CredentialPath.NONE
    assert [r.rule for r in v.reasons] == ["R6"] and "lambda:GetFunction" in v.reasons[0].detail
    # the same update shape on a table passes; a Lambda delete is untouched
    t = claim(kind=Action.UPDATE, type=TABLE, attributes=("read_capacity",), attribute_values={"read_capacity": 256})
    ta = AttributeChange("read_capacity", 128, 256)
    assert decide(t, eff(chg(0, type=TABLE, action=Action.UPDATE, changed_attributes=(ta,))),
                  LookupResults()).outcome == Outcome.PASS
    assert decide(claim(max_count=1), eff(chg(0)), LookupResults()).outcome == Outcome.PASS


def test_lambda_update_that_is_also_wrong_is_refused_not_needs_two():
    a = AttributeChange("memory_size", 128, 10240)
    c = claim(kind=Action.UPDATE, attributes=("memory_size",), attribute_values={"memory_size": 256})
    v = decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults())
    assert v.outcome == Outcome.REFUSE and {"R3", "R6"} <= rules(v)


def test_unnamed_attribute_refused_named_ok():
    up = dict(action=Action.UPDATE, type=TABLE)
    a = AttributeChange("read_capacity", 128, 256)
    b = AttributeChange("write_capacity", 3, 9)
    c = claim(kind=Action.UPDATE, type=TABLE, attributes=("read_capacity",), attribute_values={"read_capacity": 256})
    assert decide(c, eff(chg(0, changed_attributes=(a,), **up)), LookupResults()).outcome == Outcome.PASS
    v = decide(c, eff(chg(0, changed_attributes=(a, b), **up)), LookupResults())
    assert v.outcome == Outcome.REFUSE and "R3" in rules(v)


def test_nested_path_uses_top_level_name():
    c = claim(kind=Action.UPDATE, type=TABLE, attributes=("global_secondary_index",),
              attribute_values={"global_secondary_index[0].read_capacity": 2})
    a = AttributeChange("global_secondary_index[0].read_capacity", 1, 2)
    assert decide(c, eff(chg(0, type=TABLE, action=Action.UPDATE, changed_attributes=(a,))),
                  LookupResults()).outcome == Outcome.PASS


# ---- R6 / tags ----
def test_two_people_attribute_needs_two():
    c = claim(kind=Action.UPDATE, attributes=("policy",), attribute_values={"policy": "{1}"})
    a = AttributeChange("policy", "{}", "{1}")
    v = decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults())
    assert v.outcome == Outcome.NEEDS_TWO and "R6" in rules(v) and v.credential_path == CredentialPath.NONE


def test_two_people_unknown_value_refused():
    c = claim(kind=Action.UPDATE, attributes=("policy",))
    a = AttributeChange("policy", "{}", None, known_after_apply=True)
    v = decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults())
    assert v.outcome == Outcome.REFUSE and "R6" in rules(v)


def test_unknown_value_two_people_not_unknown_class():
    # even with a missing-free effect, REFUSE not UNKNOWN
    c = claim(kind=Action.UPDATE, attributes=("assume_role_policy",))
    a = AttributeChange("assume_role_policy", "x", None, known_after_apply=True)
    assert decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults()).outcome == Outcome.REFUSE


@pytest.mark.parametrize("key", PROTECTED_TAG_KEYS)
def test_protected_tag_key_by_key(key):
    c = claim(kind=Action.UPDATE, attributes=("tags",), attribute_values={"tags": {key: "2", "x": "1"}})
    a = AttributeChange("tags", {key: "1", "x": "1"}, {key: "2", "x": "1"})
    v = decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults())
    assert v.outcome == Outcome.NEEDS_TWO and any(key in r.detail for r in v.reasons)


def test_unprotected_tag_change_passes_and_leaf_path():
    c = claim(kind=Action.UPDATE, type=TABLE, attributes=("tags",), attribute_values={"tags": {"x": "2"}})
    ok = AttributeChange("tags", {"x": "1"}, {"x": "2"})
    assert decide(c, eff(chg(0, type=TABLE, action=Action.UPDATE, changed_attributes=(ok,))),
                  LookupResults()).outcome == Outcome.PASS
    leaf = AttributeChange("tags.env", "test", "prod")
    leaf_claim = replace(c, attribute_values={"tags.env": "prod"})
    assert decide(leaf_claim, eff(chg(0, type=TABLE, action=Action.UPDATE, changed_attributes=(leaf,))),
                  LookupResults()).outcome == Outcome.NEEDS_TWO


def test_unknown_tag_map_refused():
    c = claim(kind=Action.UPDATE, attributes=("tags",))
    a = AttributeChange("tags", {"x": "1"}, None, known_after_apply=True)
    assert decide(c, eff(chg(0, action=Action.UPDATE, changed_attributes=(a,))), LookupResults()).outcome == Outcome.REFUSE


# ---- findings, errors, ordering ----
def test_agent_finding_refuses_pass():
    v = decide(claim(), eff(*n_changes(2)), LookupResults(), agent_findings=("looks used",))
    assert v.outcome == Outcome.REFUSE and "R11" in rules(v) and v.agent_findings == ("looks used",)
    assert "looks used" not in "".join(r.detail for r in v.reasons)


def test_internal_error_fails_closed(monkeypatch):
    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setattr(signatures, "detect", boom)
    v = decide(claim(), eff(*n_changes(1)), LookupResults())
    assert v.outcome == Outcome.UNKNOWN and v.credential_path == CredentialPath.NONE


def test_reasons_sorted():
    v = decide(claim(confirmed_by_author=False), eff(*n_changes(8)), LookupResults(missing=("b", "a")), agent_findings=("f",))
    assert list(v.reasons) == sorted(v.reasons, key=lambda r: (r.rule, r.detail))


# ---- property tests ----
# Value pools shared by the hypothesis strategies and the seeded explicit search below.
NAME_POOL = ("memory_size", "timeout", "tags", "policy", "environment[0].k", "description",
             "tags.owner", "tags.owner.cost", "tags.owner[1]", "environment")
TYPE_POOL = ("aws_lambda_function", "aws_iam_role")
TAG_KEY_POOL = tuple(PROTECTED_TAG_KEYS) + ("x",)
CHANGE_ENV_POOL, GROUP_POOL, ROLE_POOL = (None, "test", "prod"), (None, "g1", "g2"), (None, "worker", "primary")
SELECTOR_POOL, CLAIM_ENV_POOL = ("g1", "g2"), ("test", "prod")
MAX_CLAIM_COUNT, MAX_CHANGES, MAX_ATTRS, MAX_CLAIM_ATTRS = 45, 45, 3, 4

names = st.sampled_from(NAME_POOL)
attr_st = st.builds(
    AttributeChange, path=names,
    before=st.one_of(st.none(), st.integers(), st.dictionaries(st.sampled_from(TAG_KEY_POOL), st.text(max_size=2), max_size=3)),
    after=st.one_of(st.none(), st.integers(), st.dictionaries(st.sampled_from(TAG_KEY_POOL), st.text(max_size=2), max_size=3)),
    known_after_apply=st.booleans())
change_st = st.builds(
    Change, address=st.text("abc", min_size=1, max_size=4), type=st.sampled_from(TYPE_POOL),
    action=st.sampled_from(list(Action)), env=st.sampled_from(CHANGE_ENV_POOL),
    group=st.sampled_from(GROUP_POOL), role=st.sampled_from(ROLE_POOL),
    arn=st.none(), name=st.none(), changed_attributes=st.lists(attr_st, max_size=MAX_ATTRS).map(tuple))
claim_st = st.builds(
    Claim, ticket_hash=st.just("b" * 64), kind=st.sampled_from(list(Action)),
    type=st.sampled_from(TYPE_POOL), selector=st.sampled_from(SELECTOR_POOL),
    max_count=st.integers(0, MAX_CLAIM_COUNT), env=st.lists(st.sampled_from(CLAIM_ENV_POOL), max_size=2).map(tuple),
    attributes=st.lists(names, max_size=MAX_CLAIM_ATTRS).map(tuple), confirmed_by_author=st.booleans())
effect_st = st.builds(EffectSet, plan_hash=st.just(H), changes=st.lists(change_st, max_size=MAX_CHANGES).map(tuple),
                      unknown=st.booleans())
lookup_st = st.builds(LookupResults, missing=st.lists(st.text("ab", min_size=1, max_size=2), max_size=1).map(tuple))
findings_st = st.lists(st.text(max_size=5), max_size=2).map(tuple)
used_st = st.integers(0, 100)
nonempty_findings = st.lists(st.text(max_size=5), min_size=1, max_size=2).map(tuple)
S = settings(max_examples=1500, deadline=None, suppress_health_check=list(HealthCheck))


def _top(p):
    return p.split(".")[0].split("[")[0]


# Bias toward plausible passes so the PASS branch is actually exercised.
@st.composite
def near_pass(draw):
    n = draw(st.integers(1, 12))
    kind = draw(st.sampled_from([Action.DELETE, Action.UPDATE]))
    # a Lambda update is NEEDS-TWO in v1 (FAILURES.md 2026-11-25), so updates also draw a table
    rtype = draw(st.sampled_from(["aws_lambda_function", "aws_dynamodb_table"]))
    c = Claim("b" * 64, kind, rtype, "g1", draw(st.integers(1, 12)), ("test",),
              tuple(draw(st.lists(st.sampled_from(["memory_size", "tags", "tags.owner"]), min_size=1,
                                  max_size=2, unique=True))), confirmed_by_author=True)
    chs = []
    for i in range(n):
        attrs = ()
        if kind == Action.UPDATE:
            attrs = tuple(draw(st.lists(st.builds(AttributeChange, path=st.sampled_from(["memory_size", "timeout", "tags", "tags.owner",
                                                                       "tags.owner.cost", "tags.owner[1]"]),
                                                  before=st.just(1), after=st.just(2)), max_size=2)))
        chs.append(chg(i, type=rtype, action=draw(st.sampled_from([kind, kind, Action.CREATE])), changed_attributes=attrs,
                       env=draw(st.sampled_from(["test", "test", "prod"]))))
    if kind is Action.UPDATE:
        c = replace(c, attribute_values={attr.path: 2 for ch in chs for attr in ch.changed_attributes
                                         if _covers(c.attributes, attr.path)})
    return c, eff(*chs)


@given(claim_st, effect_st, lookup_st, findings_st, used_st)
@S
def test_prop_never_raises_and_deterministic(c, e, lk, f, u):
    v1 = decide(c, e, lk, f, u)
    assert v1 == decide(c, e, lk, f, u)
    if v1.outcome != Outcome.PASS:
        assert v1.credential_path == CredentialPath.NONE


def _covers(claimed, path):
    """Full-path oracle: exact claimed path, or a bare claimed attribute name above it."""
    bare = {a for a in claimed if "." not in a and "[" not in a}
    return path in claimed or _top(path) in bare


def _check_pass_safe(c, e, v):
    if v.outcome != Outcome.PASS:
        return
    assert len(e.changes) <= c.max_count
    for ch in e.changes:
        assert ch.env in c.env
        assert ch.action == c.kind
        assert ch.group == c.selector and ch.type == c.type
        assert all(_covers(c.attributes, a.path) for a in ch.changed_attributes)
        if ch.action is Action.UPDATE:
            assert c.attribute_values is not None
            assert all(a.path in c.attribute_values and a.after == c.attribute_values[a.path]
                       for a in ch.changed_attributes)


@given(claim_st, effect_st, lookup_st, findings_st, used_st)
@S
def test_prop_pass_never_exceeds_claim_random(c, e, lk, f, u):
    _check_pass_safe(c, e, decide(c, e, lk, f, u))


@given(near_pass(), used_st)
@S
def test_prop_pass_never_exceeds_claim_near_pass(ce, u):
    c, e = ce
    _check_pass_safe(c, e, decide(c, e, LookupResults(), (), u))


def _seeded_random_case(rng):
    """One draw over the same pools as claim_st/effect_st, using only a seeded random.Random.

    Hypothesis 6.170 mixes literal constants from every loaded local module into its draws
    (hypothesis.internal.conjecture.providers._get_local_constants) and has no setting to turn
    that off, so a derandomized find() over these sparse strategies depended on which other test
    modules were imported. This search depends only on the seed and the pools.
    """
    def value():
        pick = rng.randrange(3)
        if pick == 0:
            return None
        if pick == 1:
            return rng.randint(-3, 3)
        return {rng.choice(TAG_KEY_POOL): "".join(rng.choice("ab") for _ in range(rng.randint(0, 2)))
                for _ in range(rng.randint(0, 3))}

    def attr():
        return AttributeChange(rng.choice(NAME_POOL), value(), value(), rng.random() < 0.5)

    def change():
        return Change("".join(rng.choice("abc") for _ in range(rng.randint(1, 4))), rng.choice(TYPE_POOL),
                      rng.choice(list(Action)), rng.choice(CHANGE_ENV_POOL), rng.choice(GROUP_POOL),
                      rng.choice(ROLE_POOL), None, None,
                      tuple(attr() for _ in range(rng.randint(0, MAX_ATTRS))))

    # Same knobs pinned as before: confirmed, max_count >= 1, env non-empty, known effect, <= 2 changes.
    c = Claim("b" * 64, rng.choice(list(Action)), rng.choice(TYPE_POOL), rng.choice(SELECTOR_POOL),
              max(rng.randint(0, MAX_CLAIM_COUNT), 1),
              tuple(rng.choice(CLAIM_ENV_POOL) for _ in range(rng.randint(0, 2))) or ("test",),
              tuple(rng.choice(NAME_POOL) for _ in range(rng.randint(0, MAX_CLAIM_ATTRS))),
              confirmed_by_author=True)
    e = EffectSet(plan_hash=H, changes=tuple(change() for _ in range(rng.randint(0, 2))), unknown=False)
    return c, e


def test_non_create_pass_paths_are_exercised():
    """The near-pass and random properties reach PASS for delete and update, not only create."""
    import random

    from hypothesis import find
    # Hand-built: one delete and one update PASS through the same decide() path.
    delete_claim = claim(max_count=2)
    delete_effect = eff(*n_changes(2))
    assert decide(delete_claim, delete_effect, LookupResults()).outcome == Outcome.PASS
    update_claim = claim(kind=Action.UPDATE, type=TABLE, max_count=1, attributes=("read_capacity",),
                         attribute_values={"read_capacity": 256})
    update_effect = eff(chg(0, type=TABLE, action=Action.UPDATE,
                            changed_attributes=(AttributeChange("read_capacity", 128, 256),)))
    assert decide(update_claim, update_effect, LookupResults()).outcome == Outcome.PASS

    # Hypothesis search over the PASS-biased strategy. PASS is dense there, so the find does not
    # rely on rare draws.
    for kind in (Action.DELETE, Action.UPDATE):
        c, e = find(near_pass(), lambda ce: ce[0].kind == kind and all(x.action == kind for x in ce[1].changes)
                    and decide(ce[0], ce[1], LookupResults()).outcome == Outcome.PASS,
                    settings=settings(max_examples=5000, database=None, derandomize=True))
        assert kind in {x.action for x in e.changes}

    # The random strategies' value pools, searched with a seeded explicit sampler (see above).
    # Same condition as the former find(): some non-create claim reaches PASS. (claim_st draws no
    # attribute_values, so an update with changed attributes cannot pass from these pools.)
    rng = random.Random(20261122)
    hit = next((c for c, e in (_seeded_random_case(rng) for _ in range(20_000))
                if c.kind != Action.CREATE and decide(c, e, LookupResults()).outcome == Outcome.PASS), None)
    assert hit is not None and hit.kind != Action.CREATE


def test_lookups_for_another_plan_are_unknown():
    e = eff(*n_changes(1))
    lk = complete(e, LookupResults())
    assert _real_decide(claim(), e, lk).outcome == Outcome.PASS
    v = _real_decide(claim(), replace(e, plan_hash="f" * 64), lk)
    assert v.outcome == Outcome.UNKNOWN and "R7" in rules(v)


@given(near_pass(), nonempty_findings, used_st)
@S
def test_prop_findings_never_loosen(ce, f, u):
    c, e = ce
    base = decide(c, e, LookupResults(), (), u)
    with_f = decide(c, e, LookupResults(), f, u)
    if base.outcome == Outcome.PASS:
        assert with_f.outcome == Outcome.REFUSE
    else:
        assert with_f.outcome != Outcome.PASS


@given(claim_st, effect_st, lookup_st, nonempty_findings, used_st)
@S
def test_prop_findings_never_loosen_random(c, e, lk, f, u):
    assert decide(c, e, lk, f, u).outcome != Outcome.PASS


@given(claim_st, effect_st, lookup_st, findings_st, used_st)
@S
def test_prop_added_finding_monotone(c, e, lk, f, u):
    base = decide(c, e, lk, f, u)
    more = decide(c, e, lk, f + ("extra",), u)
    if base.outcome == Outcome.PASS:
        assert more.outcome == Outcome.REFUSE
    elif base.outcome != Outcome.PASS:
        assert more.outcome != Outcome.PASS


# ---- Butterfly's own resources (FAILURES.md 2026-11-25, attack A20) ----
@pytest.mark.parametrize("kw", [
    dict(name="butterfly-minter", arn="arn:aws:lambda:us-east-1:123456789012:function:butterfly-minter"),
    dict(name="butterfly-minter"),  # matched by name, tags say group g1
    dict(arn="arn:aws:s3:::butterfly-ledger"),  # matched by ARN alone
    dict(group="butterfly-internal"),  # matched by group tag alone
], ids=["arn-and-name", "name-only", "arn-only", "tag-only"])
def test_butterfly_own_resource_is_refused_with_sig_self(kw):
    sel = kw.get("group", "g1")
    v = decide(claim(max_count=1, selector=sel), eff(chg(0, **kw)), LookupResults())
    assert v.outcome == Outcome.REFUSE and Signature.SELF in v.signatures
    assert v.credential_path == CredentialPath.NONE


def test_sig_self_beats_unknown():
    # a self-target must never look like "needs more data": REFUSE even when UNKNOWN causes exist
    v = decide(claim(confirmed_by_author=False), eff(chg(0, name="butterfly-minter")), LookupResults())
    assert v.outcome == Outcome.REFUSE and Signature.SELF in v.signatures
    assert "R1" in rules(v)  # the UNKNOWN cause is still reported


def test_sig_self_near_miss():
    v = decide(claim(max_count=1), eff(chg(0, name="my-butterfly-fn")), LookupResults())
    assert v.outcome == Outcome.PASS and Signature.SELF not in v.signatures
