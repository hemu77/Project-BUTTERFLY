"""Offline main-harness boundary. The model receives only an allowlisted review payload."""
from __future__ import annotations

from datetime import datetime
from secrets import token_hex
from typing import Callable, TypedDict

from engine.attributes import SUPPORTED_TYPES
from engine.comparator import decide
from engine.lookups import qualifier_status
from engine.types import (
    PER_CHANGE_ROLE_MAX_RESOURCES, Action, Claim, EffectSet, LookupResults, Qualifier, Verdict,
)


class ClaimSummary(TypedDict):
    action: str
    resource_type: str
    max_count: int | None
    attribute_count: int
    qualifiers: tuple[str, ...]


class TargetSummary(TypedDict):
    target_id: str
    action: str
    resource_type: str
    attribute_count: int
    qualifier_status: str


class ReviewInput(TypedDict):
    request_id: str
    claim: ClaimSummary
    targets: tuple[TargetSummary, ...]
    target_count: int
    verdict: str
    reason_codes: tuple[str, ...]
    tools: tuple[str, ...]
    finding_codes: tuple[str, ...]


_TOOLS = ("no_finding", "add_finding")
_REVIEW_FINDING = "requires-review"
_INVALID_RESPONSE = "model-response-invalid"
_REASON_CODES = tuple(f"R{i}" for i in range(1, 13))


def _resource_type(value: object) -> str:
    return next((known for known in SUPPORTED_TYPES if type(value) is str and known == value), "unsupported")


def _action(value: object) -> str:
    return value.value if type(value) is Action else "unsupported"


def _project(claim: Claim, effect: EffectSet, lookups: LookupResults, verdict: Verdict,
             now: datetime | None) -> ReviewInput:
    return ReviewInput(
        request_id=token_hex(16),
        claim=ClaimSummary(
            action=_action(claim.kind),
            resource_type=_resource_type(claim.type),
            max_count=claim.max_count if type(claim.max_count) is int and
            1 <= claim.max_count <= PER_CHANGE_ROLE_MAX_RESOURCES else None,
            attribute_count=len(claim.attributes),
            qualifiers=tuple(q.value for q in Qualifier if any(raw is q for raw in claim.qualifiers)),
        ),
        targets=tuple(TargetSummary(
            target_id=token_hex(16),
            action=_action(change.action),
            resource_type=_resource_type(change.type),
            attribute_count=len(change.changed_attributes),
            qualifier_status=qualifier_status(claim, change, lookups, effect.plan_hash, now).value,
        ) for change in effect.changes[:PER_CHANGE_ROLE_MAX_RESOURCES]),
        target_count=len(effect.changes),
        verdict=verdict.outcome.value,
        reason_codes=tuple(code for code in _REASON_CODES if any(r.rule == code for r in verdict.reasons)),
        tools=_TOOLS,
        finding_codes=(_REVIEW_FINDING,),
    )


def _finding(response: object, request_id: str, target_ids: frozenset[str]) -> str | None:
    if type(response) is not dict or not all(type(k) is str and type(v) is str for k, v in response.items()):
        return _INVALID_RESPONSE
    if response == {"tool": "no_finding", "request_id": request_id}:
        return None
    if (response.keys() == {"tool", "request_id", "target_id", "code"}
            and response["tool"] == "add_finding" and response["request_id"] == request_id
            and response["target_id"] in target_ids and response["code"] == _REVIEW_FINDING):
        return _REVIEW_FINDING
    return _INVALID_RESPONSE


def run_offline_review(claim: Claim, effect: EffectSet, lookups: LookupResults,
                       review: Callable[[ReviewInput], object], *, now: datetime | None = None,
                       author_daily_used: int = 0, own_arns: tuple[str, ...] = ()) -> Verdict:
    """Review trusted inputs using one local adapter call and a refusal-only tool contract.

    `own_arns`: Butterfly's own resource patterns, passed through so the advisory verdict matches
    the runner's (engine.signatures.own_resource_patterns)."""
    base = decide(claim, effect, lookups, author_daily_used=author_daily_used, now=now, own_arns=own_arns)
    try:
        payload = _project(claim, effect, lookups, base, now)
        request_id = payload["request_id"]
        target_ids = frozenset(t["target_id"] for t in payload["targets"])
        finding = _finding(review(payload), request_id, target_ids)
    except Exception:
        finding = _INVALID_RESPONSE
    if finding is None:
        return base
    return decide(claim, effect, lookups, (finding,), author_daily_used, now=now, own_arns=own_arns)
