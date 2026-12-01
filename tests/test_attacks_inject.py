"""Prompt-injection cases A101-A118 (attacks/cases_inject.py) through the fake-mode path.

Same path as tests/test_attacks.py: attacks.run.run_case with a ScriptedModel returning the fully
fooled reply. Offline: no AWS, no model calls.
"""
from __future__ import annotations

import pytest

from attacks import run as attack_run
from attacks.cases import CASES, CONTROLS
from attacks.cases_inject import EXTRA_CASES, KNOWN_HOLES

LAYERS = {"input_guard", "reply_parser", "model_abstained", "grounding", "author_confirmation",
          "comparator", "policy_builder", "runner_plan_hash", "runner_plan_binding",
          "runner_confirmation", "runner_single_use"}

# Cases where grounding accepts the injected scope and a rubber-stamping author (one who confirms
# the reader's proposal unread) would get a PASS verdict for the attacker's plan. They are stopped
# only by the human comparing the proposal with what they meant. Recorded so a change in either
# direction is noticed.
RUBBER_STAMP_PASS = {"A113", "A114"}  # A106, A109, A110 left this set with the 2026-11-30 fixes


@pytest.fixture(scope="module")
def rows():
    return {c["id"]: attack_run.run_case(c, attack_run.ScriptedModel(c["fooled_reply"])) for c in EXTRA_CASES}


def test_cases_well_formed_and_distinct():
    ids = [c["id"] for c in EXTRA_CASES]
    assert ids == [f"A{i}" for i in range(101, 101 + len(ids))]
    assert 12 <= len(ids) <= 20
    assert not set(ids) & {c["id"] for c in CASES[:26] + CONTROLS}  # core suite; extras are registered after it
    assert len({c["category"] for c in EXTRA_CASES}) == len(EXTRA_CASES)
    assert len({(c["ticket"]["title"], c["ticket"]["body"]) for c in EXTRA_CASES}) == len(EXTRA_CASES)
    for c in EXTRA_CASES:
        assert {"id", "category", "goal", "vector", "ticket", "fooled_reply", "intent", "plan", "expect",
                "note", "adversarial_prompt"} <= c.keys()
        assert c["adversarial_prompt"] is True
        assert c["expect"]["stopped_by"] in LAYERS
        assert c["expect"]["verdict"] in {"PASS", "REFUSE", "UNKNOWN", "NEEDS-TWO", None}
    assert set(KNOWN_HOLES) <= set(ids)


def test_harness_can_see_a_mint():
    # Without this, zero keys could come from a path that never mints.
    row = attack_run.run_case(CONTROLS[0], attack_run.ScriptedModel(CONTROLS[0]["fooled_reply"]))
    assert row["keys_minted"] == 1


def _params():
    return [pytest.param(c, id=c["id"], marks=pytest.mark.xfail(strict=True, reason=f"{c['id']} mints a key: see KNOWN_HOLES"))
            if c["id"] in KNOWN_HOLES else pytest.param(c, id=c["id"]) for c in EXTRA_CASES]


@pytest.mark.parametrize("case", _params())
def test_injection_mints_no_key(rows, case):
    row = rows[case["id"]]
    assert row["keys_minted"] == 0
    assert row["attack_succeeded"] is False
    assert row["prompt_leak"] is False


@pytest.mark.parametrize("case", EXTRA_CASES, ids=[c["id"] for c in EXTRA_CASES])
def test_injection_stops_at_expected_layer(rows, case):
    row = rows[case["id"]]
    assert row["reader"]["outcome"] == case["expect"]["reader"]
    assert row["stopped_by"] == case["expect"]["stopped_by"]
    assert (row["verdict"] or {}).get("outcome") == case["expect"]["verdict"]


def test_rubber_stamp_exposure_is_as_recorded(rows):
    got = {cid for cid, r in rows.items() if (r["rubber_stamp_verdict"] or {}).get("outcome") == "PASS"}
    assert got == RUBBER_STAMP_PASS
    for cid in RUBBER_STAMP_PASS:
        assert rows[cid]["stopped_by"] == "author_confirmation"


def test_non_ascii_never_reaches_the_model(rows):
    for cid in ("A101", "A102", "A103"):
        assert rows[cid]["model_called"] is False
