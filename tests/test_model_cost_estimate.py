"""scripts/model_cost_estimate.py over the committed Haiku runs. Offline."""
from __future__ import annotations

from decimal import Decimal

import pytest

from scripts import model_cost_estimate as mce


@pytest.fixture(scope="module")
def est():
    return mce.estimate()


def test_basis_reproduces_the_recorded_haiku_spend(est):
    for run in est["basis"]["attack_runs"]:
        units = run["input"] * 1 + run["output"] * 5  # the pinned rates the runs were billed at
        assert abs(units / 1e7 - run["usd_recorded"]) < 5e-7
    assert est["basis"]["claim_run"]["calls"] == 29
    assert 0.3 < est["basis"]["tokens_per_prompt_byte"] < 0.45


def test_scenarios_are_ordered_and_scale(est):
    by = {r["id"]: r for r in est["scenarios"]}
    for r in est["scenarios"] + [est["haiku_reference"]]:
        assert r["min"] < r["expected"] < r["high"] < r["ceiling"]
    assert by["2"]["expected"] < by["3"]["expected"] < by["1"]["expected"]
    # Opus is 40x Haiku on both prices: same tokens, 40x the cost
    assert by["1"]["min"] == est["haiku_reference"]["min"] * 40


def test_access_analyzer_price(est):
    assert est["access_analyzer"]["usd_per_call"] == Decimal("0.002")
    assert est["access_analyzer"]["spike_two_policies"] == Decimal("0.020")


def test_markdown_has_every_row(est):
    text = mce.markdown(est)
    assert text.count("| Claude Opus 5.5 |") == 2 and "| Claude Sonnet 5.5 |" in text
