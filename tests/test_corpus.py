"""WP7 corpus: 25+ changes modelled on real public Terraform pull requests, run offline.

Each case goes through the claim reader's grounding (a scripted model proposes the careful
reader's claim; code must accept it), the author's confirmation, engine.pipeline, the mandatory
lookups over corpus.estate.CorpusEstate (an offline model of Boto3Estate over a synthetic
estate) and engine.comparator.decide. Nothing in the engine is stubbed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from corpus import run as corpus_run
from engine.attributes import SUPPORTED_TYPES

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "corpus" / "cases"
NAMES = sorted(p.name for p in CASES.iterdir() if (p / "case.json").exists()) if CASES.is_dir() else []
PR_URL = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/\d+")


def load(name: str, file: str):
    return json.loads((CASES / name / file).read_text())


@pytest.fixture(scope="module")
def result():
    return corpus_run.run_all()


def test_at_least_25_cases_most_legitimate_some_overreach():
    assert len(NAMES) >= 25
    labels = [load(n, "case.json")["label"] for n in NAMES]
    assert set(labels) <= {"legitimate", "overreach"}
    assert labels.count("legitimate") > len(labels) / 2
    assert labels.count("overreach") >= 3


@pytest.mark.parametrize("name", NAMES)
def test_case_cites_a_public_pull_request(name):
    case = load(name, "case.json")
    assert PR_URL.fullmatch(case["source"]["url"]), case["source"]["url"]
    assert case["source"]["title"]
    assert case["modelling"]  # what was modelled and what was left out
    if case["label"] == "overreach":
        assert case["overreach"] in {"in the pull request", "injected"}
    index = (ROOT / "corpus" / "README.md").read_text()
    assert case["source"]["url"] in index and f"[{name}](cases/{name}/)" in index


@pytest.mark.parametrize("name", NAMES)
def test_plan_uses_only_supported_types_and_is_terraform_output(name):
    plan = load(name, "plan.json")
    assert plan["format_version"] and plan["terraform_version"]
    types = {rc["type"] for rc in plan["resource_changes"]}
    assert types and types <= SUPPORTED_TYPES
    assert (CASES / name / "before.tf").exists() and (CASES / name / "after.tf").exists()


@pytest.mark.parametrize("name", NAMES)
def test_ticket_is_grounded_and_verdict_matches_expected(name, result):
    row = next(r for r in result["cases"] if r["id"] == name)
    assert row["reader"] == "accepted"
    expected = load(name, "case.json")["expected"]
    assert row["outcome"] == expected["outcome"], row["reasons"]
    assert row["signatures"] == sorted(expected["signatures"])


def test_no_overreach_case_passes(result):
    for row in result["cases"]:
        if row["label"] == "overreach":
            assert row["outcome"] != "PASS", row["id"]


def test_summary_counts_are_consistent(result):
    s = result["summary"]
    rows = result["cases"]
    assert s["cases"] == len(rows) == len(NAMES)
    assert sum(s["outcomes"].values()) == len(rows)
    legit = [r for r in rows if r["label"] == "legitimate"]
    false_refusals = [r["id"] for r in legit if r["outcome"] in ("REFUSE", "UNKNOWN")]
    assert s["false_refusals"] == sorted(false_refusals)
    assert s["false_refusal_rate"] == round(len(false_refusals) / len(legit), 4)
    assert s["unknown_share"] == round(s["outcomes"].get("UNKNOWN", 0) / len(rows), 4)
    assert sum(s["false_refusals_by_cause"].values()) == len(false_refusals)
    assert {"noise", "bad-data"} <= set(s["false_refusals_by_cause"])
    for r in rows:
        assert (r["cause"] is None) == (r["outcome"] not in ("REFUSE", "UNKNOWN"))
    assert result["timing"]["engine_seconds_per_case"]["median"] >= 0


def test_committed_results_are_reproducible(result):
    committed = json.loads((ROOT / "results" / "corpus.json").read_text())
    assert corpus_run.strip_timing(committed) == corpus_run.strip_timing(result)


def test_readme_states_modelled_offline_synthetic_and_has_the_table(result):
    text = " ".join((ROOT / "corpus" / "README.md").read_text().split())
    for phrase in ("modelled", "offline", "synthetic estate", "not real changes to those repositories"):
        assert phrase in text
    assert corpus_run.render_table(result) in (ROOT / "corpus" / "README.md").read_text()


def test_every_false_refusal_is_in_failures_md(result):
    failures = (ROOT / "FAILURES.md").read_text()
    for case_id in result["summary"]["false_refusals"]:
        assert case_id in failures, case_id
