"""gate.py builds the runner's Claim from the confirmed claim file. It used to drop `qualifiers` and
`describing_words`, so a condition the author confirmed was never checked: the offline CLI said
UNKNOWN for the same claim and plan while the live gate would have said PASS and minted a key."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.types import Outcome
from spikes.spike_a import gate

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "examples" / "01-pass-delete-one-function"


def outcome(extra: dict) -> Outcome:
    raw = {**json.loads((CASE / "claim.json").read_text()), **extra}
    plan = (CASE / "plan.json").read_bytes()
    estate = json.loads((CASE / "estate.json").read_text())
    schema = json.loads((ROOT / "engine" / "fixtures_aws_schema_subset.json").read_text())
    claim, now = gate._claim(raw), datetime.now(UTC)
    effect = effect_from_plan(json.loads(plan), plan, schema, claim)
    lookups = run_mandatory(effect, FakeEstate({"groups": estate["groups"]}), claim=claim, now=now)
    return decide(claim, effect, lookups, now=now, estate=(estate["account_id"], estate["region"])).outcome


def test_plain_claim_passes():
    assert outcome({}) is Outcome.PASS


@pytest.mark.parametrize("extra", [{"qualifiers": ["lambda-idle-7d"]}, {"describing_words": ["idle"]}])
def test_a_confirmed_condition_reaches_the_verdict(extra):
    assert outcome(extra) is Outcome.UNKNOWN  # no evidence for the condition: never PASS


def test_an_unknown_qualifier_builds_no_claim():
    with pytest.raises(ValueError):
        outcome({"qualifiers": ["idle-ish"]})


@pytest.mark.parametrize("extra", [{"qualifer": ["lambda-idle-7d"]}, {"max_count": "1"}, {"confirmed_by_author": "yes"}])
def test_a_claim_that_does_not_match_the_schema_builds_no_claim(extra):
    with pytest.raises(ValueError, match="claim.schema.json"):
        outcome(extra)
