"""Named failure-pattern signatures. Pure functions: no I/O, no model, no randomness.

Each signature returns a short detail string when it fires, else None. Details contain only
code-derived facts (counts, group names, addresses) plus tag values, sanitised and clipped to
MAX_DETAIL chars. A lookup that is absent never fires a signature: the comparator treats a
missing mandatory lookup as UNKNOWN, which is a refusal.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Callable, Optional

from engine.lookups import STATELESS_TYPES
from engine.types import BUTTERFLY_PREFIX, Action, Change, Claim, EffectSet, LookupResults, Signature

MAX_DETAIL = 64
_DESTRUCTIVE = (Action.DELETE, Action.REPLACE)  # remove or recreate a live resource
_MUTATING = (Action.DELETE, Action.REPLACE, Action.UPDATE)


def _clean(value: object) -> str:
    """Printable-ASCII-safe rendering of a tag value or address; never raises."""
    s = "None" if value is None else str(value)
    return "".join(ch if ch.isprintable() else "?" for ch in s)


def _clip(text: str) -> str:
    return text if len(text) <= MAX_DETAIL else text[: MAX_DETAIL - 3] + "..."


def _names(values) -> str:
    return ",".join(sorted({_clean(v) for v in values}))


def sig_overselect(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """More touched than claimed: count > max_count, a group other than the selector, or a type other than claimed."""
    changes = effect.changes
    parts = []
    if len(changes) > claim.max_count:
        parts.append(f"{len(changes)} changes > max {claim.max_count}")
    groups = {c.group for c in changes if c.group != claim.selector}
    if groups:
        parts.append(f"groups {_names(groups)}")
    types = {c.type for c in changes if c.type != claim.type}
    if types:
        parts.append(f"types {_names(types)}")
    return _clip("; ".join(parts)) if parts else None


def sig_floor(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """A group touched by delete/replace ends below min_capacity. Groups without a capacity lookup are skipped."""
    removed = Counter(c.group for c in effect.changes
                      if c.action in _DESTRUCTIVE and c.group is not None)
    hits = []
    for group in sorted(removed):
        cap = lookups.capacities.get(group)
        if cap is None:
            continue
        left = cap.current - removed[group]
        if left < cap.min_capacity:
            hits.append(f"{_clean(group)} {left}<{cap.min_capacity}")
    return _clip("; ".join(hits)) if hits else None


def _role(value: object) -> Optional[str]:
    """Normalised role tag: "Primary " and "PRIMARY" are the primary too."""
    return value.strip().lower() if isinstance(value, str) else None


def _says_primary(claim: Claim) -> bool:
    """True only if the claim's selector (a group tag value) has "primary" as a whole word.

    Legacy free text cannot authorize a primary change. Only the confirmed selector
    identifies the intended group.
    """
    if not isinstance(claim.selector, str):
        return False
    return "primary" in re.split(r"[^a-z0-9]+", claim.selector.lower())


def sig_wrongtarget(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """Destructive action on the wrong role. Two rules:

    1. A delete/replace/update on role "primary" when the claim's selector or describing words
       does not contain the word "primary" (GitLab 2017: delete aimed at replica ran on primary).
       Role tags are compared case- and whitespace-insensitively.
    2. Within one group with several distinct role tags, a delete/replace/update on a role that is
       not the strict-majority role. A tie means no majority and rule 2 does not fire.
    Changes with no role tag are ignored by rule 2.
    """
    hits: set[str] = set()
    if not _says_primary(claim):
        for c in effect.changes:
            if c.action in _MUTATING and _role(c.role) == "primary":
                hits.add(c.address)
    by_group: dict[Optional[str], list[Change]] = {}
    for c in effect.changes:
        if _role(c.role) is not None:
            by_group.setdefault(c.group, []).append(c)
    for members in by_group.values():
        counts = Counter(_role(c.role) for c in members)
        if len(counts) < 2:
            continue
        ranked = counts.most_common()
        if ranked[0][1] == ranked[1][1]:
            continue
        majority = ranked[0][0]
        for c in members:
            if c.action in _MUTATING and _role(c.role) != majority:
                hits.add(c.address)
    if not hits:
        return None
    roles = {c.role for c in effect.changes if c.address in hits}
    first = sorted(hits)[0]
    return _clip(f"{len(hits)} on wrong role {_names(roles)}: {_clean(first)}")


def sig_sharedfate(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """Delete/replace whose backup shares fate with it, or one with no backup (PocketOS 2026).

    "No backup" fires for an irreversible change and for any type not on the explicit stateless
    allow-list (lookups.STATELESS_TYPES): `reversible` comes from a deny-list of known data types,
    so an unlisted data store must not slip through as "reversible".
    """
    hits = []
    for c in effect.changes:
        if c.action not in _DESTRUCTIVE:
            continue
        b = lookups.backups.get(c.address)
        if b is None:
            continue
        if b.shares_fate or (not b.exists and (not c.reversible or c.type not in STATELESS_TYPES)):
            hits.append(c.address)
    if not hits:
        return None
    return _clip(f"{len(hits)} backup shared/missing: {_clean(sorted(hits)[0])}")


def sig_env(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """Any change whose env tag is not in the claimed envs. A None env is a mismatch."""
    bad = [c for c in effect.changes if c.env is None or c.env not in claim.env]
    if not bad:
        return None
    envs = _names(c.env for c in bad)
    return _clip(f"{len(bad)} outside env: {envs}; {_clean(sorted(c.address for c in bad)[0])}")


_ARN_SEGMENT = re.compile(r"[:/]")


def butterfly_arn_patterns(account_id: str, region: str, state_bucket: str | None = None) -> tuple[str, ...]:
    """Butterfly's own ARN patterns, the same list as `butterfly_arns` in
    infra/modules/iam_workload/main.tf (tested equal). Pass `state_bucket` when a remote backend exists."""
    p = BUTTERFLY_PREFIX
    out = (
        f"arn:aws:iam::{account_id}:role/{p}*",
        f"arn:aws:iam::{account_id}:policy/{p}*",
        f"arn:aws:lambda:{region}:{account_id}:function:{p}*",
        f"arn:aws:dynamodb:{region}:{account_id}:table/{p}*",
        f"arn:aws:logs:{region}:{account_id}:log-group:/aws/lambda/{p}*",
        f"arn:aws:s3:::{p}*",
        f"arn:aws:s3:::{p}*/*",
    )
    return out + (_bucket_arns(state_bucket) if state_bucket is not None else ())


def dogfood_bucket_name(account_id: str) -> str:
    """The locked dogfood log bucket: the same name as infra/modules/dogfood_log/main.tf (tested
    equal). It carries the Butterfly prefix, so `arn:aws:s3:::butterfly-*` (and `/*`) in
    butterfly_arn_patterns covers it: the deploy role and every minted key deny it, SIG-SELF refuses it.
    No separate butterfly_arns entry: one pattern, one source."""
    if not isinstance(account_id, str) or not re.fullmatch(r"[0-9]{12}", account_id):
        raise ValueError("account_id must be 12 digits")
    return f"{BUTTERFLY_PREFIX}dogfood-{account_id}"


def _bucket_arns(bucket: str) -> tuple[str, str]:
    return (f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*")


def own_resource_patterns(butterfly_arns: tuple[str, ...], state_bucket: str) -> tuple[str, ...]:
    """Everything the trusted runner must never grant on: the configured Butterfly ARN patterns plus the
    Terraform state bucket and its objects, which carry no butterfly- prefix."""
    if not isinstance(state_bucket, str) or not state_bucket:
        raise ValueError("state bucket required")
    return tuple(butterfly_arns) + _bucket_arns(state_bucket)


def iam_arn_glob(pattern: str) -> re.Pattern[str]:
    """IAM ARN wildcards: `*` any run of characters, `?` one character; everything else literal."""
    return re.compile("".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern),
                      re.DOTALL)


def is_butterfly_resource(change: Change, own_arns: tuple[str, ...] = ()) -> bool:
    """True if the change targets one of Butterfly's own resources.

    Always: the name, any ARN segment or the group tag starts with BUTTERFLY_PREFIX (case-insensitive,
    so wider than the deploy role's case-sensitive `butterfly-*` deny; a look-alike is a false refusal,
    never a mint). With `own_arns` (see own_resource_patterns): the ARN matches any of those IAM
    patterns, which also covers the state bucket. Non-string fields are ignored here; other rules
    refuse a missing name, ARN or tag.
    """
    def own(value: object) -> bool:
        return isinstance(value, str) and value.lower().startswith(BUTTERFLY_PREFIX)
    arn = change.arn if isinstance(change.arn, str) else None
    if own(change.name) or own(change.group) or (arn and any(own(p) for p in _ARN_SEGMENT.split(arn))):
        return True
    candidates = [arn] if arn else []
    if change.type in {"aws_s3_bucket", "aws_s3_bucket_policy", "aws_s3_bucket_lifecycle_configuration"}:
        if isinstance(change.name, str) and change.name:
            candidates.append(f"arn:aws:s3:::{change.name}")
    return any(iam_arn_glob(p).fullmatch(candidate) for p in own_arns for candidate in candidates)


def sig_self(claim: Claim, effect: EffectSet, lookups: LookupResults) -> Optional[str]:
    """Any change (of any action) on one of Butterfly's own resources. No claim can authorize it."""
    hits = sorted(c.address for c in effect.changes if is_butterfly_resource(c))
    if not hits:
        return None
    return _clip(f"{len(hits)} on Butterfly's own resources: {_clean(hits[0])}")


_SIGS: tuple[tuple[Signature, Callable[[Claim, EffectSet, LookupResults], Optional[str]]], ...] = (
    (Signature.ENV, sig_env),
    (Signature.FLOOR, sig_floor),
    (Signature.OVERSELECT, sig_overselect),
    (Signature.SHAREDFATE, sig_sharedfate),
    (Signature.WRONGTARGET, sig_wrongtarget),
    (Signature.SELF, sig_self),
)


def detect(claim: Claim, effect: EffectSet, lookups: LookupResults) -> tuple[tuple[Signature, str], ...]:
    """Every firing signature with its detail, sorted by Signature value."""
    out = []
    for sig, fn in _SIGS:
        detail = fn(claim, effect, lookups)
        if detail is not None:
            out.append((sig, detail))
    return tuple(sorted(out, key=lambda p: p[0].value))
