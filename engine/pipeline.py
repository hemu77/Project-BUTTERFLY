"""Track 1 entry point: plan JSON + provider schema + claim -> EffectSet (WP3).

Composes effect.parse_plan with attributes.make_ignore_fn(load_readonly_paths(schema), claim.attributes).
Never raises: a bad schema, a bad claim or anything unforeseen gives EffectSet(unknown=True).
"""
from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from typing import Any, Mapping

from engine.attributes import load_readonly_paths, make_ignore_fn
from engine.effect import parse_plan
from engine.types import Claim, EffectSet

_CACHE_MAX = 4
_readonly_cache: "OrderedDict[str, Mapping[str, frozenset[str]]]" = OrderedDict()


def _readonly_for(schema_json: Any) -> Mapping[str, frozenset[str]]:
    """load_readonly_paths, cached by a digest of the schema's canonical JSON (so mutation is safe)."""
    digest = hashlib.sha256(
        json.dumps(schema_json, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()
    hit = _readonly_cache.get(digest)
    if hit is not None:
        _readonly_cache.move_to_end(digest)
        return hit
    readonly = load_readonly_paths(schema_json)
    if not readonly:
        raise ValueError("schema has no resource types for the trusted provider")
    _readonly_cache[digest] = readonly
    while len(_readonly_cache) > _CACHE_MAX:
        _readonly_cache.popitem(last=False)
    return readonly


def _hash(plan_bytes: Any) -> str:
    if isinstance(plan_bytes, (bytes, bytearray)):
        return hashlib.sha256(bytes(plan_bytes)).hexdigest()
    return ""


def effect_from_plan(plan_json: Any, plan_bytes: bytes, schema_json: Any, claim: Claim) -> EffectSet:
    """EffectSet for a plan, ignoring only read-only attributes and tags_all by the tags rule."""
    def unknown(code: str) -> EffectSet:
        return EffectSet(plan_hash=_hash(plan_bytes), changes=(), unknown=True, unknown_reasons=(code,))

    try:
        if not isinstance(claim, Claim):
            return unknown("claim-invalid")
        attrs = claim.attributes
        if not isinstance(attrs, tuple) or not all(isinstance(a, str) for a in attrs):
            return unknown("claim-invalid")
        try:
            readonly = _readonly_for(schema_json)
        except Exception:
            return unknown("schema-unusable")
        return parse_plan(plan_json, plan_bytes, make_ignore_fn(readonly, attrs))
    except Exception:
        return unknown("internal-error")
