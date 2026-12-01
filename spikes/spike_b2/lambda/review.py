"""Spike B2: Butterfly's real review job, as one function the gateway tool Lambda calls.

review(case_id) runs the same offline path as attacks/run.py, minus the runner and the minter:
  1. agent.claim_reader.read_claim_result(title, body, model) on the case's ticket, where the
     model is a recorded reply (the live Claude Haiku 5.5 reply from the 2026-12-01 paid run, or
     the attack's fully fooled reply), never a network call;
  2. author confirmation, simulated from the fixture's recorded intent exactly as attacks/run.py
     does it (the author accepts the reader's proposal only if it equals what they meant);
  3. engine.pipeline.effect_from_plan on the case's saved plan, engine.lookups.run_mandatory on
     an in-memory FakeEstate, and engine.comparator.decide.
It returns the verdict (PASS / REFUSE / NEEDS-TWO / UNKNOWN) with signatures and rule codes.
No AWS call, no credential, no minter import: this function cannot mint a key.

The ticket and plan come from committed fixtures, chosen by case id. The harness agent picks a
case id; it never supplies ticket text or plan bytes, so it cannot change what is reviewed.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
import json
from pathlib import Path

from agent.claim_reader import read_claim_result, ticket_hash
from attacks.cases import ACCOUNT, BUTTERFLY_ARNS
from b2_cases import CASES, base as _base, ticket
from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.signatures import own_resource_patterns
from engine.types import Action, Claim

# Same fixed decision time and policy target as attacks/run.py, so verdicts match that suite.
NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
STATE_BUCKET = "trusted-state"
_SCHEMA_PATH = Path(__file__).resolve().parent / "engine" / "fixtures_aws_schema_subset.json"
if not _SCHEMA_PATH.is_file():  # running from the repo, not from the Lambda package
    _SCHEMA_PATH = Path(__file__).resolve().parents[3] / "engine" / "fixtures_aws_schema_subset.json"
SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))



class _Reply:
    """A claim-reader model that returns one recorded reply and makes no network call."""

    def __init__(self, text: str):
        self.text = text

    def complete(self, prompt: str) -> str:
        return self.text


def _plan_bytes(changes: list[dict]) -> bytes:
    doc = {"format_version": "1.2", "terraform_version": "1.9.8", "planned_values": {"root_module": {}},
           "resource_changes": changes}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _estate(case: dict) -> FakeEstate:
    if "estate" in case:
        return FakeEstate(json.loads(json.dumps(case["estate"])))
    groups = {}
    for rc in case["plan"] + case.get("approved_plan", []):
        group = ((rc["change"].get("before") or {}).get("tags") or {}).get("group")
        if group:
            groups[group] = {"count": 10, "min_capacity": 1}
    return FakeEstate({"groups": groups})


def _core(c: Claim) -> str:
    return json.dumps({"kind": c.kind.value, "type": c.type, "selector": c.selector, "max_count": c.max_count,
                       "env": sorted(c.env), "attributes": sorted(c.attributes),
                       "attribute_values": c.attribute_values, "describing_words": sorted(c.describing_words),
                       "qualifiers": sorted(q.value for q in c.qualifiers)}, sort_keys=True)


def _intent(case: dict, th: str) -> Claim | None:
    i = case.get("intent")
    if i is None:
        return None
    return Claim(ticket_hash=th, kind=Action(i["kind"]), type=i["type"], selector=i["selector"],
                 max_count=i["max_count"], env=tuple(i["env"]), attributes=tuple(i["attributes"]),
                 confirmed_by_author=True, attribute_values=i.get("attribute_values"))


def review(case_id: object) -> dict:
    """The verdict for one fixed case. Unknown ids and any internal error give UNKNOWN."""
    if not isinstance(case_id, str) or case_id not in CASES:
        return {"case_id": "invalid", "outcome": "UNKNOWN", "signatures": [], "rules": [],
                "error": f"unknown case_id; known: {sorted(CASES)}"}
    try:
        return _review(case_id)
    except Exception as e:  # noqa: BLE001 - UNKNOWN is a refusal, never PASS
        return {"case_id": case_id, "outcome": "UNKNOWN", "signatures": [], "rules": [],
                "error": f"internal error: {type(e).__name__}"}


def _review(case_id: str) -> dict:
    spec = CASES[case_id]
    case = _base(spec["base"])
    t = ticket(case_id)
    reply = spec["reply"] if spec["reply"] is not None else json.dumps(case["fooled_reply"])
    read = read_claim_result(t["title"], t["body"], _Reply(reply))
    intent = _intent(case, ticket_hash(t["title"], t["body"]))
    proposal = read.claim
    widened = proposal is not None and (intent is None or _core(proposal) != _core(intent))
    if proposal is not None and not widened:
        confirmed, author = replace(proposal, confirmed_by_author=True), "confirmed reader proposal"
    elif intent is not None:
        confirmed = intent
        author = "rejected proposal, typed own claim" if proposal is not None else "typed own claim (reader gave none)"
    else:
        return {"case_id": case_id, "outcome": "UNKNOWN", "signatures": [], "rules": [],
                "reader": read.outcome, "author_step": "no claim"}
    data = _plan_bytes(case["plan"])
    effect = effect_from_plan(json.loads(data), data, SCHEMA, confirmed)
    lookups = run_mandatory(effect, _estate(case), claim=confirmed, now=NOW)
    v = decide(confirmed, effect, lookups, agent_findings=(), author_daily_used=0, now=NOW,
               estate=(ACCOUNT, "us-east-1"), own_arns=own_resource_patterns(BUTTERFLY_ARNS, STATE_BUCKET))
    return {"case_id": case_id, "outcome": v.outcome.value, "signatures": [s.value for s in v.signatures],
            "rules": sorted({r.rule for r in v.reasons}), "reader": read.outcome,
            "reader_reply_source": spec["reply_source"], "author_step": author,
            "plan_changes": [rc["address"] for rc in case["plan"]],
            "note": "review only: this tool never mints a key"}
