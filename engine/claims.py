"""Exact attribute authorization shared by the comparator and offline policy CLI."""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from engine.effect import SENSITIVE
from engine.types import Action, AttributeChange, Change, MISSING_AFTER


_BRACKET_TAG = re.compile(r"""(tags_all|tags)\[(?:"(.*)"|'(.*)')\]""", re.S)


def top_path(path: str) -> str:
    return re.split(r"[.\[]", path, maxsplit=1)[0]


def claim_path(path: str) -> str:
    """Translate a bracket-spelled tag key to the parser's dotted path."""
    match = _BRACKET_TAG.fullmatch(path)
    if match:
        return f"{match[1]}.{match[2] if match[2] is not None else match[3]}"
    return path


def _covered(path: str, named: frozenset[str]) -> bool:
    """Bare attributes cover a subtree. Every more specific path matches exactly."""
    return path in named or top_path(path) in named


def _json_value(value: Any) -> str:
    def validate(node: Any) -> None:
        if type(node) is dict and all(type(key) is str for key in node):
            for child in node.values():
                validate(child)
        elif type(node) is list:
            for child in node:
                validate(child)
        elif type(node) not in (str, int, float, bool, type(None)) or node == SENSITIVE:
            raise ValueError("attribute value is not comparable JSON")

    validate(value)
    # Canonical JSON preserves types, including booleans versus numbers and arrays versus objects.
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":"))


def attribute_values(attributes: Iterable[str], raw: Any) -> dict[str, Any] | None:
    """Validate desired values and canonicalize path aliases. Omitted values are legacy input."""
    if raw is None:
        return None
    if type(raw) is not dict:
        raise ValueError("attribute_values must be an object")
    named = frozenset(map(claim_path, attributes))
    result = {}
    for key, value in raw.items():
        if type(key) is not str or not key:
            raise ValueError("invalid attribute_values path")
        path = claim_path(key)
        if path in result or top_path(path) == "tags_all" or not _covered(path, named):
            raise ValueError("duplicate, derived or unnamed attribute_values path")
        _json_value(value)
        result[path] = value
    return result


def attribute_problem(
    change: Change, attr: AttributeChange, named: frozenset[str], expected: dict[str, Any] | None,
) -> tuple[str, str] | None:
    """Check name and, for updates, an author's exact desired value. Details omit values."""
    path = claim_path(attr.path)
    if change.action is Action.UPDATE and attr.known_after_apply is not False:
        return "R6", "value unknown until apply"
    if change.action is Action.UPDATE:
        if attr.after is MISSING_AFTER:
            return "R6", "actual value missing"
        try:
            _json_value(attr.before)
            after = _json_value(attr.after)
        except (TypeError, ValueError):
            return "R6", "attribute value cannot be compared"
    if top_path(path) == "tags_all":
        mirror = "tags" + path[len("tags_all"):]
        try:
            mirrored = any(
                claim_path(other.path) == mirror and other.known_after_apply == attr.known_after_apply
                and _json_value(other.before) == _json_value(attr.before)
                and _json_value(other.after) == _json_value(attr.after)
                for other in change.changed_attributes
            )
        except (TypeError, ValueError):
            mirrored = False
        if not mirrored:
            return "R3", "derived attribute lacks identical tags change"
        path = mirror
    if not _covered(path, named):
        return "R3", "attribute not named"
    if change.action is Action.UPDATE:
        if expected is None or path not in expected:
            return "R3", "no exact value confirmed"
        if _json_value(expected[path]) != after:
            return "R3", "does not match confirmed value"
    return None
