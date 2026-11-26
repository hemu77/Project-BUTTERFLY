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


# ---- review fixes (Fable, a60c29f) -------------------------------------------------------------
from engine.types import Action, Change  # noqa: E402


def _change(address, rtype, env="prod", group="g", arn="arn:x"):
    return Change(address=address, type=rtype, action=Action.DELETE, env=env, group=group, role=None,
                  arn=arn, name="n")


@pytest.mark.parametrize("rule,detail,changes,want", [
    ("R3", "derived attribute lacks identical tags change: tags_all.k of a.b", {}, "noise"),
    ("R3", "attribute not named: memory_size of a.b", {}, "rule"),
    ("R3", "no exact value confirmed: ingress of a.b", {}, "rule"),
    ("R7", "lookup missing: capacity:a.sg", {"a.sg": _change("a.sg", "aws_security_group")}, "lookup-gap"),
    ("R7", "lookup missing: backup:a.sg", {"a.sg": _change("a.sg", "aws_security_group")}, "lookup-gap"),
    ("R7", "lookup missing: capacity:a.fn", {"a.fn": _change("a.fn", "aws_lambda_function")}, "bad-data"),
    ("R7", "lookup missing: dependents:a.p",
     {"a.p": _change("a.p", "aws_s3_bucket_policy", env=None, group=None, arn=None)}, "lookup-gap"),
    ("R3", "env of a.fn not claimed", {"a.fn": _change("a.fn", "aws_lambda_function", env=None)}, "bad-data"),
    ("R3", "env of a.fn not claimed", {"a.fn": _change("a.fn", "aws_lambda_function", env="dev")}, "rule"),
    ("R3", "group of a.p not claimed",
     {"a.p": _change("a.p", "aws_s3_bucket_policy", env=None, group=None, arn=None)}, "lookup-gap"),
    ("R12", "1 live dependent(s) of a.fn outside the plan", {}, "rule"),
])
def test_classify_each_reason(rule, detail, changes, want):
    assert corpus_run._classify(rule, detail, changes, {}) == want


def test_no_overreach_row_is_called_noise(result):
    for row in result["cases"]:
        if row["label"] == "overreach":
            assert row["cause"] != "noise" and "noise" not in row["causes"], row["id"]


def test_unknown_rows_keep_secondary_causes(result):
    rows = {r["id"]: r for r in result["cases"]}
    assert rows["l38-sg-ingress-eice"]["cause"] == "lookup-gap"
    assert "rule" in rows["l38-sg-ingress-eice"]["causes"]
    sec = result["summary"]["false_refusals_secondary"]
    for primary, others in sec.items():
        n = result["summary"]["false_refusals_by_cause"][primary]
        assert all(0 < v <= n and o != primary for o, v in others.items())
    assert sec["lookup-gap"].get("rule", 0) >= 1


def test_some_legitimate_cases_meet_a_binding_floor_or_a_real_dependent():
    binding = []
    for name in NAMES:
        case, estate = load(name, "case.json"), load(name, "estate.json")
        if case["label"] != "legitimate":
            continue
        claim = load(name, "ticket.json")["claim"]
        group = estate["groups"].get(claim["selector"], {})
        floor = group.get("min_capacity")
        tight = (claim["kind"] == "delete" and floor is not None and floor > 0
                 and group["count"] - claim["max_count"] <= floor)
        if tight or any(estate["dependents"].values()):
            binding.append(name)
    assert len(binding) >= 2, binding


def _copy_outputs(tmp_path):
    results, readme = tmp_path / "corpus.json", tmp_path / "README.md"
    results.write_text((ROOT / "results" / "corpus.json").read_text())
    readme.write_text((ROOT / "corpus" / "README.md").read_text())
    return results, readme


def test_cli_check_writes_nothing_and_passes_when_in_sync(tmp_path):
    results, readme = _copy_outputs(tmp_path)
    before = (results.read_bytes(), readme.read_bytes())
    assert corpus_run.main(["--check"], results_path=results, readme_path=readme) == 0
    assert (results.read_bytes(), readme.read_bytes()) == before


def test_cli_check_fails_on_drift_and_writes_nothing(tmp_path):
    results, readme = _copy_outputs(tmp_path)
    data = json.loads(results.read_text())
    data["summary"]["cases"] += 1
    results.write_text(json.dumps(data))
    before = (results.read_bytes(), readme.read_bytes())
    assert corpus_run.main(["--check"], results_path=results, readme_path=readme) != 0
    assert (results.read_bytes(), readme.read_bytes()) == before


def test_cli_help_and_default_write_nothing(tmp_path, capsys):
    results, readme = _copy_outputs(tmp_path)
    before = (results.read_bytes(), readme.read_bytes())
    with pytest.raises(SystemExit) as exc:
        corpus_run.main(["--help"], results_path=results, readme_path=readme)
    assert exc.value.code == 0
    assert corpus_run.main([], results_path=results, readme_path=readme) == 0
    assert (results.read_bytes(), readme.read_bytes()) == before


def test_readme_says_the_estate_is_favourable_and_the_mapping_is_ours():
    text = " ".join((ROOT / "corpus" / "README.md").read_text().split())
    assert "favourable" in text and "untagged" in text
    assert "sandbox mapping" in text and "not stated in the pull requests" in text


@pytest.mark.parametrize("detail,two", [
    ("two-person attribute runtime of a.b", True),
    ("protected tag key env changed on a.b", True),
    ("update of a.b needs lambda:GetFunction read-back, denied in every key", True),
    ("unknown new value for source_code_hash of a.b", False),
    ("value unknown until apply: x of a.b", False),
])
def test_needs_two_reasons_are_not_refusal_causes(detail, two):
    assert corpus_run._needs_two_reason("R6", detail) is two
    assert corpus_run._needs_two_reason("R3", detail) is False


# ---- review fix (Fable, a0f8716): injected estate conditions come from an explicit flag ----------
INJECTED = sorted(n for n in NAMES if load(n, "case.json").get("injected_estate_condition") is True)


def test_injected_estate_conditions_are_flagged_in_case_json():
    assert INJECTED == ["d01-lambda-timeout-floor-tag-missing", "d02-lambda-delete-env-tag-missing",
                        "l42-lambda-delete-s3-file-transfer-floor"]
    for n in NAMES:
        assert "estate_defect" not in load(n, "case.json")
    src = (ROOT / "corpus" / "run.py").read_text()
    assert not any(n in src or n[:3] + "-" in src for n in INJECTED)  # no hard-coded ids


def test_rate_without_injected_estate_conditions_uses_the_flag(result):
    rows = [r for r in result["cases"] if r["label"] == "legitimate" and r["id"] not in INJECTED]
    refused = [r for r in rows if r["outcome"] in ("REFUSE", "UNKNOWN")]
    s = result["summary"]
    assert s["injected_estate_conditions"] == INJECTED
    assert s["false_refusal_rate_without_injected_estate_conditions"] == round(len(refused) / len(rows), 4)
    assert (len(refused), len(rows)) == (16, 41)
    assert "without injected estate conditions (d01, d02, l42)" in corpus_run.render_table(result)


def test_l42_names_a_sibling_the_pull_request_keeps():
    case = load("l42-lambda-delete-s3-file-transfer-floor", "case.json")
    assert "step-function-notification" not in case["modelling"]
    assert "domain-builder" in case["modelling"]
    assert "bf-dpr-domain-builder" in (CASES / "l42-lambda-delete-s3-file-transfer-floor" / "after.tf").read_text()
