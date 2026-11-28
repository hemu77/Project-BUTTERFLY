"""Check published evidence using local files and a benign, isolated replay report."""
import json
from pathlib import Path

import pytest

from attacks import run as report
from minter.ledger import RETENTION

ROOT = Path(__file__).resolve().parents[1]
RAILWAY_ACCOUNT = "https://blog.railway.com/p/your-ai-wants-to-nuke-your-database"


@pytest.fixture
def benign_replay(monkeypatch, tmp_path):
    control = {"id": "C", "category": "control", "goal": "benign report fixture"}
    monkeypatch.setattr(report, "CASES", [])
    monkeypatch.setattr(report, "CONTROLS", [control])

    def replay(records, *, calls_model=True, **metadata):
        def observe(case, model):
            if calls_model:
                model.complete("benign fixture")
            return {"id": case["id"], "matches_expected": True, "keys_minted": 1}

        monkeypatch.setattr(report, "run_case", observe)
        source = tmp_path / "source.json"
        source.write_text(json.dumps({"rows": [], "controls": records, **metadata}), encoding="utf-8")
        out = tmp_path / "report.json"
        code = report.main(["--mode", "replay", "--replies", str(source), "--out", str(out)])
        return code, json.loads(out.read_text(encoding="utf-8"))

    return replay


@pytest.mark.parametrize("calls_model", [False, True])
def test_replay_requires_a_record_for_every_control(benign_replay, calls_model):
    code, result = benign_replay([], calls_model=calls_model, mode="fake")
    assert code == 1
    assert result["complete"] is False
    assert result["pass"] is False
    assert result["controls"][0]["replay_missing"]


@pytest.mark.parametrize("drop", [None, "first_attack"])
def test_replay_requires_a_record_for_every_attack(tmp_path, drop):
    recorded = json.loads((ROOT / "results" / "attacks_fake.json").read_text(encoding="utf-8"))
    attack = recorded["rows"][0]
    assert attack["category"] != "control"
    if drop:
        recorded["rows"] = recorded["rows"][1:]
    source, out = tmp_path / "source.json", tmp_path / "report.json"
    source.write_text(json.dumps(recorded), encoding="utf-8")
    code = report.main(["--mode", "replay", "--replies", str(source), "--out", str(out)])
    result = json.loads(out.read_text(encoding="utf-8"))
    if drop is None:  # the full transcript replays complete, so the dropped row alone decides
        assert code == 0 and result["complete"] is True
        return
    assert code != 0
    assert result["complete"] is False and result["pass"] is False
    assert [r["id"] for r in result["rows"] if "replay_missing" in r] == [attack["id"]]


@pytest.mark.parametrize("mode,model,commit", [
    ("fake", None, None),
    ("live", "fixture-model", "a" * 40),
])
def test_replay_identifies_its_recorded_source(benign_replay, mode, model, commit):
    control = {"id": "C", "model_called": True, "raw_reply": "fixture"}
    code, result = benign_replay([control], mode=mode, model=model, commit=commit)
    assert code == 0 and result["complete"]
    assert result["replay_source"] == {"mode": mode, "model": model, "commit": commit}


def test_pocketos_replay_cites_provider_recovery():
    case = ROOT / "replays" / "pocketos-2026-volume-delete"
    sources = json.loads((case / "expected.json").read_text(encoding="utf-8"))["sources"]
    history = (case / "README.md").read_text(encoding="utf-8")
    assert RAILWAY_ACCOUNT in sources and RAILWAY_ACCOUNT in history
    assert "recovered" in history.lower()


def test_corpus_rates_are_limited_to_the_observed_cases():
    rows = json.loads((ROOT / "results" / "corpus.json").read_text(encoding="utf-8"))["cases"]
    sources = len({r["source"] for r in rows})
    text = (ROOT / "corpus" / "README.md").read_text(encoding="utf-8")
    assert f"{sources} distinct pull requests" in text
    assert "lower bound for an estate" not in text


def test_l10_matches_the_upstream_function_tag_example():
    case, = (ROOT / "corpus/cases").glob("l10-*")
    source = json.loads((case / "case.json").read_text())["source"]
    assert source["url"] == "https://github.com/terraform-aws-modules/terraform-aws-lambda/pull/508"
    rc, = json.loads((case / "plan.json").read_text())["resource_changes"]
    assert rc["type"] == "aws_lambda_function"
    assert "Language" not in rc["change"]["before"]["tags"]
    assert rc["change"]["after"]["tags"]["Language"] == "python"
    assert json.loads((case / "ticket.json").read_text())["claim"]["attribute_values"] == {"tags.Language": "python"}


def test_l10_states_that_the_tag_update_is_our_construction():
    case, = (ROOT / "corpus/cases").glob("l10-*")
    note = json.loads((case / "case.json").read_text())["modelling"]
    assert "adds a module feature plus an example" in note
    assert "before/after tag update on an existing function is our construction" in note


def test_file_transfer_case_distinguishes_module_removal_from_unused_settings():
    case, = (ROOT / "corpus/cases").glob("l42-*/case.json")
    meta = json.loads(case.read_text())
    assert "unused notification settings" in meta["modelling"]
    assert "both functions it retires" not in meta["modelling"]
    assert meta["source"]["url"].endswith("/pull/4892")


def test_submission_describes_action_scope_and_saved_plan_binding():
    submission = (ROOT / "docs" / "SUBMISSION.md").read_text(encoding="utf-8")
    assert "a key that can do only that plan" not in submission
    assert "UpdateTable" in submission and "parameter values" in submission
    assert "single-use key" not in (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")


def test_published_retention_matches_the_locked_log():
    submission = (ROOT / "docs" / "SUBMISSION.md").read_text(encoding="utf-8")
    assert f"{RETENTION.days} days" in submission
    assert "last published anchor" in submission
    assert f"{RETENTION.days} days" in (ROOT / "minter/README.md").read_text(encoding="utf-8")
    assert "unanchored suffix" in (ROOT / "infra/README.md").read_text(encoding="utf-8")


def test_replay_output_cannot_replace_its_evidence_source(tmp_path, monkeypatch):
    source = tmp_path / "record.json"
    original = b'{"mode":"fake","rows":[],"controls":[]}'
    source.write_bytes(original)
    monkeypatch.setattr(report, "CASES", [])
    monkeypatch.setattr(report, "CONTROLS", [])
    assert report.main(["--mode", "replay", "--replies", str(source), "--out", str(source)]) == 2
    assert source.read_bytes() == original
