"""Comparator: the verdict, computed by plain code. Pure, deterministic, no I/O.

Fail closed: any internal error becomes UNKNOWN (never PASS). Agent findings can only add refusals.

Rule codes used in Reason.rule (details are code-derived; free text never enters a detail):
  R1 claim not confirmed by author     R2 effect unknown or empty
  R3 scope or value differs from claim, or a change outside the estate's account or region R4 floor / protected tag change
  R5 backup shares fate with target    R6 protected attribute or unverifiable update value, or an
     update Terraform can only finish with a denied read (Lambda: GetFunction) -> NEEDS-TWO
  R7 mandatory lookup missing          R8 count over 40 or daily budget (stage it)
  R9 change type out of scope (UNKNOWN), or a change to Butterfly's own resources (SIG-SELF):
     REFUSE, and it wins over UNKNOWN, so a self-target never reads as "needs more data"
  R10 internal error (fail closed)
  R11 agent finding present            R12 live dependent outside the plan

Defence in depth: decide() does not trust its inputs to be well formed or complete. A malformed
claim, a change that is not a Change, an action that is not an Action, or a mandatory lookup
that is neither present in `lookups` nor listed in `lookups.missing` is UNKNOWN.
"""
from __future__ import annotations

import re
from datetime import datetime

from engine import attributes, claims, lookups as lookups_mod, signatures, tagkeys
from engine.types import (
    PER_CHANGE_ROLE_MAX_RESOURCES,
    DAILY_BUDGET_PER_AUTHOR,
    PROTECTED_TAG_KEYS,
    SESSION_POLICY_MAX_RESOURCES,
    UPDATE_NEEDS_DENIED_READ,
    Action,
    Change,
    Claim,
    CredentialPath,
    EffectSet,
    LookupResults,
    Outcome,
    Reason,
    Signature,
    Verdict,
)

_SIG_RULE = {
    Signature.OVERSELECT: "R3",
    Signature.ENV: "R3",
    Signature.WRONGTARGET: "R3",
    Signature.FLOOR: "R4",
    Signature.SHAREDFATE: "R5",
    Signature.SELF: "R9",
}
_TAG_ATTRS = ("tags", "tags_all")


_DESTRUCTIVE = (Action.DELETE, Action.REPLACE)


def _claim_problems(claim) -> list[str]:
    """Structural checks the type hints do not enforce. Any problem -> UNKNOWN (R1)."""
    probs = []
    if not isinstance(claim, Claim):
        return ["claim is not a Claim"]
    if not isinstance(claim.kind, Action):
        probs.append("kind")
    if not isinstance(claim.type, str) or not claim.type:
        probs.append("type")
    if not isinstance(claim.selector, str) or not claim.selector:
        probs.append("selector")
    if isinstance(claim.max_count, bool) or not isinstance(claim.max_count, int) or claim.max_count < 1:
        probs.append("max_count")
    if (not isinstance(claim.env, (tuple, list, frozenset, set)) or not claim.env
            or not all(isinstance(e, str) and e for e in claim.env)):
        probs.append("env")
    if (not isinstance(claim.attributes, (tuple, list, frozenset, set))
            or not all(isinstance(a, str) and a for a in claim.attributes)):
        probs.append("attributes")
    return probs


def _absent_lookups(changes, lookups) -> list[str]:
    """Mandatory lookups that are neither in the results nor reported missing."""
    out = []
    for c in changes:
        needed = lookups_mod.mandatory_for(c)
        if needed is None:
            out.append(f"action:{c.address}")
            continue
        for name in needed:
            if name == "capacity":
                cap = lookups.capacities.get(c.group) if isinstance(c.group, str) else None
                ok = cap is not None and cap.group == c.group
            elif name == "dependents":
                ok = c.address in lookups.dependents
            elif name == "backup":
                ok = c.address in lookups.backups
            else:
                ok = False
            if not ok:
                out.append(f"{name}:{c.address}")
    return out


def _is_two_people(rtype: str, path: str) -> bool:
    return bool(attributes.requires_two_people(rtype, path))


def _protected_tag_keys_changed(attr) -> list[str]:
    """Protected tag keys touched by this attribute change, found by code (key by key)."""
    top = claims.top_path(attr.path)
    if top not in _TAG_ATTRS:
        return []
    if attr.known_after_apply:
        return list(PROTECTED_TAG_KEYS)  # unknown new tag map could set any key
    if attr.path == top:
        b = attr.before if isinstance(attr.before, dict) else {}
        a = attr.after if isinstance(attr.after, dict) else {}
        if not isinstance(attr.before, (dict, type(None))) or not isinstance(attr.after, (dict, type(None))):
            return list(PROTECTED_TAG_KEYS)
        return tagkeys.changed_protected(b, a)  # every spelling (A310, A311)
    key = re.sub(r"^[^.\[]*[.\[]", "", attr.path).strip("[]'\"")
    return [p] if (p := tagkeys.protected_name(key)) else []


_ACCOUNT = re.compile(r"\d{12}")
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")


def _outside_estate(c: Change, account: str, region: str) -> bool:
    """True if the change's ARN or region names another account or region than the estate's.

    ARN form arn:partition:service:region:account:resource; S3 ARNs leave both empty, and S3 relies
    on Change.region plus the parser's alias rule (engine.effect)."""
    if isinstance(c.region, str) and c.region != region:
        return True
    if isinstance(c.arn, str):
        parts = c.arn.split(":", 5)
        if len(parts) < 6 or parts[0] != "arn":
            return True
        if (parts[3] and parts[3] != region) or (parts[4] and parts[4] != account):
            return True
    return False


def _decide(claim, effect, lookups, agent_findings, author_daily_used, now, own_arns=(),
            estate=None) -> Verdict:
    unknown: set[tuple[str, str]] = set()
    refuse: set[tuple[str, str]] = set()
    two: set[tuple[str, str]] = set()
    sigs: set[Signature] = set()
    changes = tuple(effect.changes)
    count = len(changes)

    # 1. UNKNOWN
    used_ok = (isinstance(author_daily_used, int) and not isinstance(author_daily_used, bool)
               and author_daily_used >= 0)
    if not used_ok:
        unknown.add(("R8", "daily usage malformed"))
    lk_hash = getattr(lookups, "plan_hash", "")
    if not isinstance(lk_hash, str) or not lk_hash or lk_hash != effect.plan_hash:
        unknown.add(("R7", "lookups not bound to this plan hash"))
    if effect.unknown or effect.unknown_reasons:
        unknown.add(("R2", "effect is unknown"))
    if not changes:
        unknown.add(("R2", "effect has no changes"))
    for p in _claim_problems(claim):
        unknown.add(("R1", f"claim malformed: {p}"))
    if unknown & {("R1", "claim malformed: claim is not a Claim")}:
        raise TypeError("claim is not a Claim")
    if claim.confirmed_by_author is not True:
        unknown.add(("R1", "claim not confirmed by author"))
    for c in changes:
        if not isinstance(c, Change):
            raise TypeError("change is not a Change")
        if not isinstance(c.action, Action):
            unknown.add(("R2", f"action of {c.address} is not an Action"))
        elif c.action == Action.UPDATE and not c.changed_attributes:
            # an update with nothing visible to compare cannot be judged; the policy
            # builder refuses it too, so both layers agree
            unknown.add(("R2", f"update of {c.address} has no visible changes"))
    for t in sorted({c.type for c in changes}):
        if attributes.is_out_of_scope(t):
            unknown.add(("R9", f"type out of scope: {t}"))
    for m in sorted(lookups.missing):
        unknown.add(("R7", f"lookup missing: {m}"))
    if not any(r == "R2" for r, _ in unknown):
        for m in sorted(set(_absent_lookups(changes, lookups)) - set(lookups.missing)):
            unknown.add(("R7", f"lookup absent: {m}"))

    # 2. REFUSE
    if count > PER_CHANGE_ROLE_MAX_RESOURCES:
        refuse.add(("R8", f"count {count} over {PER_CHANGE_ROLE_MAX_RESOURCES}: stage the change"))
    if not used_ok or author_daily_used + count > DAILY_BUDGET_PER_AUTHOR:
        refuse.add(("R8", f"daily budget {DAILY_BUDGET_PER_AUTHOR} exceeded"))
    if count > claim.max_count:
        refuse.add(("R3", f"count {count} over claimed {claim.max_count}"))

    claimed_attrs = frozenset(map(claims.claim_path, claim.attributes))
    try:
        expected = claims.attribute_values(claim.attributes, claim.attribute_values)
        if expected is not None and claim.kind is not Action.UPDATE:
            raise ValueError("attribute_values is only for updates")
    except (TypeError, ValueError):
        expected = None
        unknown.add(("R1", "claim malformed: attribute_values"))
    destroyed_arns = {c.arn for c in changes if c.action in _DESTRUCTIVE and c.arn}
    if estate is not None:
        ok = (isinstance(estate, tuple) and len(estate) == 2 and all(isinstance(x, str) for x in estate)
              and _ACCOUNT.fullmatch(estate[0]) and _REGION.fullmatch(estate[1]))
        if not ok:
            unknown.add(("R1", "estate account/region malformed"))
        else:
            for c in changes:
                if _outside_estate(c, estate[0], estate[1]):
                    refuse.add(("R3", f"{c.address} is outside the estate's account or region"))
    for c in changes:
        if c.type != claim.type:
            refuse.add(("R3", f"type {c.type} differs from claim"))
        if c.env is None or c.env not in claim.env:
            refuse.add(("R3", f"env of {c.address} not claimed"))
        if c.group != claim.selector:
            refuse.add(("R3", f"group of {c.address} not claimed"))
        if c.action != claim.kind:
            refuse.add(("R3", f"action {c.action.value} of {c.address} differs from claim {claim.kind.value}"))
        if c.action == Action.UPDATE and c.type in UPDATE_NEEDS_DENIED_READ:
            # Terraform cannot finish this update without a read every key denies (FAILURES.md 2026-11-25)
            two.add(("R6", f"update of {c.address} needs {UPDATE_NEEDS_DENIED_READ[c.type]} read-back, "
                           "denied in every key"))
        if c.action in _DESTRUCTIVE:
            outside = [d for d in lookups.dependents.get(c.address, ()) if d not in destroyed_arns]
            if outside:
                refuse.add(("R12", f"{len(outside)} live dependent(s) of {c.address} outside the plan"))
        for a in c.changed_attributes:
            problem = claims.attribute_problem(c, a, claimed_attrs, expected)
            if problem:
                rule, detail = problem
                refuse.add((rule, f"{detail}: {a.path} of {c.address}"))
            # 3. R6 unknown new value -> REFUSE
            if _is_two_people(c.type, a.path) and a.known_after_apply:
                refuse.add(("R6", f"unknown new value for {a.path} of {c.address}"))
            elif _is_two_people(c.type, a.path):
                two.add(("R6", f"two-person attribute {a.path} of {c.address}"))
            for k in tagkeys.variants_created(a.path, a.before, a.after):  # A310, A311
                refuse.add(("R4", f"second spelling of protected tag key {k} on {c.address}"))
            if claims.top_path(a.path) in _TAG_ATTRS and a.known_after_apply:
                refuse.add(("R6", f"unknown tag value in {a.path} of {c.address}"))
            elif _protected_tag_keys_changed(a) or attributes.is_protected_tag_change(a.path, a.before, a.after):
                for k in _protected_tag_keys_changed(a) or ["unspecified"]:
                    two.add(("R6", f"protected tag key {k} changed on {c.address}"))

    # Butterfly's own resources: checked on every plan, outside signatures.detect (which runs only
    # when nothing is UNKNOWN), one reason per change. `own_arns` adds configured patterns such as
    # the state bucket (minter.runner passes them); the prefix rule applies always.
    self_hit = False
    for c in changes:
        if signatures.is_butterfly_resource(c, tuple(own_arns)):
            self_hit = True
            sigs.add(Signature.SELF)
            refuse.add(("R9", f"signature {Signature.SELF.value}: {c.address}"))

    if not unknown:
        for sig, _detail in signatures.detect(claim, effect, lookups):
            if sig is Signature.SELF:
                continue  # already recorded above, per change
            sigs.add(sig)
            refuse.add((_SIG_RULE[sig], f"signature {sig.value}"))

    for c in changes:
        status = lookups_mod.qualifier_status(claim, c, lookups, effect.plan_hash, now)
        if status is lookups_mod.QualifierStatus.UNKNOWN:
            unknown.add(("R7", "qualifier evidence missing, unsupported or invalid"))
        elif status is lookups_mod.QualifierStatus.CONTRADICTED:
            refuse.add(("R3", "Lambda invocations exceed the confirmed idle condition"))

    findings = tuple(agent_findings)
    if findings:
        refuse.add(("R11", f"{len(findings)} agent finding(s)"))

    if self_hit:
        outcome, path = Outcome.REFUSE, CredentialPath.NONE
    elif unknown:
        outcome, path = Outcome.UNKNOWN, CredentialPath.NONE
    elif refuse:
        outcome, path = Outcome.REFUSE, CredentialPath.NONE
    elif two:
        outcome, path = Outcome.NEEDS_TWO, CredentialPath.NONE
    else:
        outcome = Outcome.PASS
        path = (
            CredentialPath.SESSION_POLICY
            if count <= SESSION_POLICY_MAX_RESOURCES
            else CredentialPath.PER_CHANGE_ROLE
        )
    reasons = tuple(Reason(r, d) for r, d in sorted(unknown | refuse | two))
    return Verdict(
        plan_hash=effect.plan_hash,
        ticket_hash=claim.ticket_hash,
        outcome=outcome,
        reasons=reasons,
        signatures=tuple(sorted(sigs, key=lambda s: s.value)),
        credential_path=path,
        agent_findings=findings,
    )


def decide(
    claim: Claim,
    effect: EffectSet,
    lookups: LookupResults,
    agent_findings: tuple[str, ...] = (),
    author_daily_used: int = 0,
    *,
    now: datetime | None = None,
    own_arns: tuple[str, ...] = (),
    estate: tuple[str, str] | None = None,
) -> Verdict:
    """`own_arns`: Butterfly's configured resource patterns (engine.signatures.own_resource_patterns).
    `estate`: (account_id, region) the key would be minted for; the trusted runner always passes it.
    A change whose ARN or region names another account or region is REFUSE (R3)."""
    try:
        return _decide(claim, effect, lookups, agent_findings, author_daily_used, now, own_arns, estate)
    except Exception as e:  # fail closed
        return Verdict(
            plan_hash=str(getattr(effect, "plan_hash", "")),
            ticket_hash=str(getattr(claim, "ticket_hash", "")),
            outcome=Outcome.UNKNOWN,
            reasons=(Reason("R10", f"internal error: {type(e).__name__}"),),
            signatures=(),
            credential_path=CredentialPath.NONE,
            agent_findings=tuple(agent_findings) if isinstance(agent_findings, (tuple, list)) else (),
        )
