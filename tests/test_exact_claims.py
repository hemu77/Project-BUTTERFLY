"""Exact-value approval through the Terraform effect parser and decision engine."""
from dataclasses import replace
import json
from pathlib import Path

import pytest

from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.types import Action, AttributeChange, Claim, Outcome


SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "engine" /
                     "fixtures_aws_schema_subset.json").read_text())
LAMBDA = "aws_lambda_function"
TABLE = "aws_dynamodb_table"
ESTATE = FakeEstate({"groups": {"g": {"count": 1, "min_capacity": 0}}})


def _claim(path, resource_type=LAMBDA):
    return Claim("c" * 64, Action.UPDATE, resource_type, "g", 1, ("test",),
                 attributes=(path,), confirmed_by_author=True)


def _effect(claim, before_value, after_value, *, unknown=False, sensitive=False):
    path = claim.attributes[0]
    arn = ("arn:aws:dynamodb:us-east-1:111122223333:table/name" if claim.type == TABLE
           else "arn:aws:lambda:us-east-1:111122223333:function:name")
    base = {"name": "name", "arn": arn, "tags": {"group": "g", "env": "test", "role": "worker"}}
    change = {
        "actions": ["update"],
        "before": {**base, path: before_value}, "after": {**base, path: after_value},
        "after_unknown": {path: True} if unknown else {},
        "before_sensitive": {}, "after_sensitive": {path: True} if sensitive else {},
    }
    plan = {"resource_changes": [{"address": claim.type + ".name", "type": claim.type,
                                 "mode": "managed", "provider_name": "registry.terraform.io/hashicorp/aws", "change": change}]}
    effect = effect_from_plan(plan, b"saved plan", SCHEMA, claim)
    assert not effect.unknown
    return effect


def _decide(claim, effect):
    return decide(claim, effect, run_mandatory(effect, ESTATE))


def _verdict(claim, before, after, **flags):
    return _decide(claim, _effect(claim, before, after, **flags))


@pytest.mark.parametrize("path,before,after", [
    ("memory_size", 128, 256),
    ("description", "old", "new"),
    ("stream_enabled", False, True),
])
def test_legacy_update_without_values_refuses(path, before, after):
    assert _verdict(_claim(path), before, after).outcome == Outcome.REFUSE


def test_deletion_protection_field_is_in_two_person_rules():
    from engine.attributes import requires_two_people

    assert requires_two_people(TABLE, "deletion_protection_enabled")


@pytest.mark.parametrize("before,after", [(False, True), (True, False)])
def test_dynamodb_deletion_protection_requires_two_with_exact_value(before, after):
    claim = replace(_claim("deletion_protection_enabled", TABLE),
                    attribute_values={"deletion_protection_enabled": after})
    verdict = _verdict(claim, before, after)
    assert verdict.outcome == Outcome.NEEDS_TWO
    assert any(reason.rule == "R6" for reason in verdict.reasons)


@pytest.mark.parametrize("confirmed,actual,outcome", [
    (256, 256, Outcome.PASS),
    (256, 1024, Outcome.REFUSE),
    (1, True, Outcome.REFUSE),
    ("256", 256, Outcome.REFUSE),
    ([1, False], [1, 0], Outcome.REFUSE),
    (["value"], {"0": "value"}, Outcome.REFUSE),
    (None, None, Outcome.PASS),
])
def test_exact_comparison_checks_value_and_json_type(confirmed, actual, outcome):
    # on a table: a Lambda update is NEEDS-TWO in v1 (FAILURES.md 2026-11-25), checked below
    claim = replace(_claim("read_capacity", TABLE), attribute_values={"read_capacity": confirmed})
    assert _verdict(claim, 128, actual).outcome == outcome


def test_exact_lambda_update_through_the_parser_needs_two():
    claim = replace(_claim("memory_size"), attribute_values={"memory_size": 256})
    verdict = _verdict(claim, 128, 256)
    assert verdict.outcome == Outcome.NEEDS_TWO
    assert [r.rule for r in verdict.reasons] == ["R6"]
    assert "lambda:GetFunction" in verdict.reasons[0].detail
    wrong = replace(claim, attribute_values={"memory_size": 1024})
    assert _verdict(wrong, 128, 256).outcome == Outcome.REFUSE


@pytest.mark.parametrize("flags", [{"unknown": True}, {"sensitive": True}])
def test_unobservable_value_refuses_without_echoing_value(flags):
    secret = "synthetic value never shown"
    claim = replace(_claim("description"), attribute_values={"description": secret})
    verdict = _verdict(claim, "before", secret, **flags)
    assert verdict.outcome == Outcome.REFUSE
    assert secret not in repr(verdict)
    assert secret not in repr(claim)


def test_omitted_effect_value_cannot_match_confirmed_null():
    claim = replace(_claim("description"), attribute_values={"description": None})
    effect = _effect(claim, "old", None)
    omitted = replace(effect.changes[0], changed_attributes=(AttributeChange("description", "old"),))
    verdict = _decide(claim, replace(effect, changes=(omitted,)))
    assert verdict.outcome == Outcome.REFUSE
    assert any(reason.rule == "R6" and "actual value missing" in reason.detail for reason in verdict.reasons)


@pytest.mark.parametrize("desired", [
    {},
    {"memory_size": 256, "description": "unnamed"},
    {"memory_size": float("nan")},
    {"memory_size": (256,)},
])
def test_missing_or_invalid_confirmed_values_cannot_authorize(desired):
    claim = replace(_claim("memory_size"), attribute_values=desired)
    assert _verdict(claim, 128, 256).outcome in (Outcome.REFUSE, Outcome.UNKNOWN)
