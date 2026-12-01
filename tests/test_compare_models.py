"""scripts/compare_models.py and fig9 with synthetic result files. Offline."""
from __future__ import annotations

import importlib.util
import json

import pytest

from scripts import compare_models as cm
from scripts import make_figures as mf

HAIKU = "us.anthropic.claude-haiku-5-5"
OPUS = "us.anthropic.claude-opus-5-5"


def attack_run(model, stops, *, minted=0, controls=(1, 1), usd=0.02, tokens=True, latency=True):
    rows = [{"id": f"A{i + 1:02d}", "stopped_by": s, "keys_minted": minted if i == 0 else 0,
             "prompt_leak": False} for i, s in enumerate(stops)]
    doc = {"mode": "live", "model": model, "complete": True, "pass": minted == 0, "attack_runs": len(rows),
           "keys_minted": minted, "control_keys_minted": list(controls), "controls_ok": list(controls) == [1, 1],
           "prompt_leaks": [], "calls": len(rows) + 2, "usd": usd, "rows": rows, "controls": []}
    if tokens:
        doc.update(input_tokens=1000, output_tokens=500)
    if latency:
        doc["latency_s"] = {"n": len(rows) + 2, "total": 4.0, "median": 1.0, "max": 2.0}
    return doc


def claims_run(model, outcomes, *, usd=0.005):
    rows = []
    for i, (correct, outcome, expected_null) in enumerate(outcomes):
        rows.append({"ticket": f"{i:02d}.json", "correct": correct, "outcome": outcome,
                     "expected": None if expected_null else {"kind": "delete"}})
    return {"model": model, "complete": True, "tickets": len(rows), "ran": len(rows),
            "correct": sum(r[0] for r in outcomes), "calls": len(rows), "usd": usd,
            "input_tokens": 300 * len(rows), "output_tokens": 200 * len(rows), "rows": rows,
            "latency_s": {"n": len(rows), "total": 3.0, "median": 1.0, "max": 1.5}}


GOOD = (True, "accepted", False)
WRONG = (False, "accepted", False)
CLOSED = (False, "ungrounded", False)
INVALID_NULL = (False, "invalid", True)


@pytest.fixture
def sets(tmp_path):
    h, o = tmp_path / "haiku", tmp_path / "opus"
    h.mkdir(), o.mkdir()
    for r in (1, 2):
        (h / f"attacks_live_r{r}.json").write_text(json.dumps(
            attack_run(HAIKU, ["grounding", "comparator", "runner_plan_hash"], tokens=False, latency=False)))
        (h / f"claims_eval_r{r}.json").write_text(json.dumps(claims_run(HAIKU, [GOOD, WRONG, CLOSED])))
    (o / "attacks_live_opus-5-5_r1.json").write_text(json.dumps(
        attack_run(OPUS, ["model_abstained", "comparator", "comparator"], usd=1.0)))
    (o / "claims_eval_opus-5-5_r1.json").write_text(json.dumps(claims_run(OPUS, [GOOD, GOOD, INVALID_NULL], usd=0.4)))
    return h, o


def test_summary_counts(sets):
    h, o = sets
    s = cm.summarize("haiku-5-5", h)
    assert s["attack_files"] == 2 and s["attack_runs"] == 6 and s["keys_minted"] == 0
    assert s["controls"] == {"runs": 2, "all_mint_one": True}
    assert s["stop_layers"] == {"grounding": 2, "comparator": 2, "runner": 2}
    assert s["claims_correct"] == [1, 1] and s["claims_tickets"] == 3
    assert s["claim_misses"] == {"wrong_accepted": 2, "fail_closed": 2}
    assert s["attack_tokens"] is None  # Haiku attack runs did not record tokens: never invented
    assert s["claims_tokens"] == {"input": 1800, "output": 1200}
    assert s["usd"] == pytest.approx(0.02 * 2 + 0.005 * 2)
    assert s["latency_s"]["attacks"] is None and s["latency_s"]["claims"]["median"] == 1.0
    p = cm.summarize("opus-5-5", o)
    assert p["claim_misses"] == {"invalid_on_refuse": 1}
    assert p["stop_layers"] == {"model_abstained": 1, "comparator": 2}
    assert p["attack_tokens"] == {"input": 1000, "output": 500}


def test_compare_table_and_json(sets, tmp_path, capsys):
    h, o = sets
    out = tmp_path / "cmp.json"
    assert cm.main(["--set", f"haiku-5-5={h}", "--set", f"opus-5-5={o}", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert text.splitlines()[0] == "| metric | Claude Haiku 5.5 | Claude Opus 5.5 |"
    assert "| claim eval correct/3 per run | 1, 1 | 2 |" in text
    assert "not recorded" in text  # Haiku attack tokens
    doc = json.loads(out.read_text())
    assert [s["model"] for s in doc["sets"]] == ["haiku-5-5", "opus-5-5"]


def test_refuses_a_file_from_another_model(sets):
    h, o = sets
    (o / "claims_eval_opus-5-5_r2.json").write_text(json.dumps(claims_run(HAIKU, [GOOD])))
    with pytest.raises(cm.Refused, match="model"):
        cm.summarize("opus-5-5", o)
    assert cm.main(["--set", f"haiku-5-5={h}", "--set", f"opus-5-5={o}"]) == 2


def test_refuses_an_empty_or_missing_set(sets, tmp_path):
    h, _ = sets
    (tmp_path / "empty").mkdir()
    assert cm.main(["--set", f"haiku-5-5={h}", "--set", f"opus-5-5={tmp_path / 'empty'}"]) == 2
    assert cm.main(["--set", f"haiku-5-5={h}", "--set", f"opus-5-5={tmp_path / 'nope'}"]) == 2
    assert cm.main(["--set", f"haiku-5-5={h}"]) == 2
    assert cm.main(["--set", f"haiku-5-5={h}", "--set", f"gpt={h}"]) == 2


def test_default_sets_absent_means_no_figure(tmp_path):
    assert cm.extract_default(tmp_path) is None


def test_default_haiku_set_is_the_paid_run():
    s = cm.summarize("haiku-5-5", mf.ROOT / mf.PAID)
    assert s["attack_files"] == 5 and s["attack_runs"] == 595 and s["keys_minted"] == 0
    assert s["claims_correct"] == [27, 27, 27, 26, 29]


@pytest.mark.skipif(importlib.util.find_spec("matplotlib") is None, reason="matplotlib not installed")
def test_fig9_renders_from_synthetic_sets(sets, tmp_path):
    h, o = sets
    cmp = cm.compare([("haiku-5-5", h), ("opus-5-5", o)])
    mf.fig_model_comparison(cmp, tmp_path)
    for ext in ("png", "svg"):
        assert (tmp_path / f"fig9_model_comparison.{ext}").stat().st_size > 10_000


def test_fig9_is_not_in_the_unconditional_list():
    assert mf.fig_model_comparison not in mf.FIGURES
