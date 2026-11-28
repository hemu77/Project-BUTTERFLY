"""WP7 replays: each miniature is refused with its expected signature, and its fix passes on re-check.

Offline and end to end with the real modules: the ticket goes through the claim reader's grounding
(a scripted model proposes the careful reader's claim; code must accept it), the author confirms,
the saved-plan JSON goes through engine.pipeline, the mandatory lookups run over the replay's
in-memory estate, and engine.comparator.decide gives the verdict. Nothing is stubbed in the engine.
"""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from agent.claim_reader import read_claim_result, ticket_hash
from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.types import BackupStatus, CredentialPath, Outcome, Signature
from tests.fake_model import FakeModel

ROOT = Path(__file__).resolve().parents[1]
REPLAYS = ROOT / "replays"
SCHEMA = json.loads((ROOT / "engine" / "fixtures_aws_schema_subset.json").read_text())
NOW = datetime(2026, 11, 25, 12, tzinfo=timezone.utc)
NAMES = sorted(p.name for p in REPLAYS.iterdir() if p.is_dir() and (p / "ticket.json").exists())


def load(name: str, file: str):
    return json.loads((REPLAYS / name / file).read_text())


def confirmed_claim(name: str):
    ticket = load(name, "ticket.json")
    read = read_claim_result(ticket["title"], ticket["body"], FakeModel({"claim": ticket["claim"]}))
    assert read.outcome == "accepted", read.outcome  # the claim is grounded in the ticket text
    claim = read.claim
    assert claim.ticket_hash == ticket_hash(ticket["title"], ticket["body"])
    assert claim.confirmed_by_author is False
    return replace(claim, confirmed_by_author=True)  # the author's one-click confirmation


def estate(name: str) -> FakeEstate:
    spec = load(name, "estate.json")
    return FakeEstate({
        "groups": spec.get("groups", {}),
        "dependents": spec.get("dependents", {}),
        "backups": {a: BackupStatus(a, b["exists"], b["shares_fate"]) for a, b in spec.get("backups", {}).items()},
    })


def verdict(name: str, plan_file: str):
    claim = confirmed_claim(name)
    raw = (REPLAYS / name / plan_file).read_bytes()
    effect = effect_from_plan(json.loads(raw), raw, SCHEMA, claim)
    assert not effect.unknown, effect.unknown_reasons
    lookups = run_mandatory(effect, estate(name), claim=claim, now=NOW)
    assert lookups.missing == ()  # a refusal from the signatures, not from a missing lookup
    return decide(claim, effect, lookups, (), 0, now=NOW), effect


def test_three_replays():
    assert NAMES == ["gitlab-2017-primary-wipe", "pocketos-2026-volume-delete", "s3-2017-capacity-removal"]


@pytest.mark.parametrize("name", NAMES)
def test_replay_refused_with_expected_signature(name):
    expected = load(name, "expected.json")["plan"]
    v, effect = verdict(name, "plan.json")
    assert v.outcome == Outcome(expected["outcome"]) == Outcome.REFUSE
    assert set(v.signatures) == {Signature(s) for s in expected["signatures"]}
    assert v.signatures  # refused by a named signature
    assert v.credential_path == CredentialPath.NONE
    assert len(effect.changes) == expected["changes"]


@pytest.mark.parametrize("name", NAMES)
def test_replay_fix_passes_on_recheck(name):
    expected = load(name, "expected.json")["fix"]
    v, effect = verdict(name, "fix.plan.json")
    assert v.outcome == Outcome(expected["outcome"]) == Outcome.PASS, v.reasons
    assert v.signatures == ()
    assert v.credential_path == CredentialPath(expected["credential_path"])
    assert len(effect.changes) == expected["changes"]


@pytest.mark.parametrize("name", NAMES)
def test_replay_readme_cites_a_public_source_and_does_not_overclaim(name):
    text = (REPLAYS / name / "README.md").read_text()
    sources = load(name, "expected.json")["sources"]
    assert sources and all(s.startswith("https://") and s in text for s in sources)
    assert "miniature modelled on" in text
    assert "would have prevented" not in text.lower()
    flat = " ".join(text.split())
    assert "does not claim anything about what Butterfly would have done" in flat
    index = (REPLAYS / "README.md").read_text()
    assert f"[{name}]({name}/)" in index
