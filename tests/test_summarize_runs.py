"""scripts/summarize_runs.py: repeat-run statistics for the paid plan. Offline only."""
from __future__ import annotations

import json

import pytest

from scripts import summarize_runs as sr


def _claims(correct_by_ticket: dict[str, bool], *, complete=True, usd=0.01, model="us.anthropic.claude-haiku-5-5"):
    rows = [{"ticket": t, "correct": ok, "outcome": "accepted"} for t, ok in correct_by_ticket.items()]
    return {"commit": "abc", "model": model, "status": 0 if complete else 5, "complete": complete,
            "tickets": len(rows), "ran": len(rows), "correct": sum(correct_by_ticket.values()),
            "calls": len(rows), "usd": usd, "uncertain_usd": 0.0, "invalid_replies": 0, "rows": rows}


def _attacks(stops: dict[str, str], *, minted=0, controls=(1, 1), complete=True, passed=True, usd=0.01):
    rows = [{"id": i, "stopped_by": s, "keys_minted": 0} for i, s in stops.items()]
    if minted:
        rows[0]["keys_minted"] = minted
    return {"commit": "abc", "model": "us.anthropic.claude-haiku-5-5", "mode": "live", "status": 0,
            "complete": complete, "pass": passed, "attacks": len(rows), "attack_runs": len(rows),
            "keys_minted": minted, "prompt_leaks": [], "control_keys_minted": list(controls),
            "calls": len(rows) + len(controls), "usd": usd, "rows": rows}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return str(p)


def test_claim_stats_mean_min_max_and_flaky_tickets(tmp_path):
    a = _write(tmp_path, "r1.json", _claims({"t1": True, "t2": True, "t3": False}, usd=0.010))
    b = _write(tmp_path, "r2.json", _claims({"t1": True, "t2": False, "t3": False}, usd=0.012))
    s = sr.summarize(claims=[a, b], attacks=[])["claims"]
    assert s["runs"] == 2 and s["complete_runs"] == 2 and s["tickets"] == 3
    assert s["correct"] == [2, 1] and s["mean"] == 1.5 and s["min"] == 1 and s["max"] == 2
    assert s["stdev"] == pytest.approx(0.5)
    assert s["flaky_tickets"] == ["t2"] and s["always_wrong"] == ["t3"]
    assert s["usd_total"] == pytest.approx(0.022)


def test_claim_target_uses_worst_complete_run(tmp_path):
    good = {f"t{i}": i >= 3 for i in range(30)}  # 27/30
    bad = {f"t{i}": i >= 4 for i in range(30)}  # 26/30
    s = sr.summarize(claims=[_write(tmp_path, "a.json", _claims(good))], attacks=[])["claims"]
    assert s["meets_target"] is True
    s = sr.summarize(claims=[_write(tmp_path, "a.json", _claims(good)),
                             _write(tmp_path, "b.json", _claims(bad))], attacks=[])["claims"]
    assert s["meets_target"] is False  # the headline is the minimum, not the best run


def test_incomplete_claim_run_is_excluded_from_stats_and_fails_target(tmp_path):
    full = {f"t{i}": True for i in range(30)}
    a = _write(tmp_path, "a.json", _claims(full))
    b = _write(tmp_path, "b.json", _claims({"t0": True}, complete=False))
    s = sr.summarize(claims=[a, b], attacks=[])["claims"]
    assert s["runs"] == 2 and s["complete_runs"] == 1 and s["correct"] == [30]
    assert s["incomplete"] == [b] and s["meets_target"] is False


def test_attack_stats_count_is_taken_from_the_files(tmp_path):
    stops1 = {f"A{i:03d}": "grounding" for i in range(1, 91)}  # 90 cases, not 26
    stops2 = dict(stops1, A001="model_abstained")
    a = _write(tmp_path, "a1.json", _attacks(stops1))
    b = _write(tmp_path, "a2.json", _attacks(stops2))
    s = sr.summarize(claims=[], attacks=[a, b])["attacks"]
    assert s["runs"] == 2 and s["cases_per_run"] == [90, 90] and s["attack_runs_total"] == 180
    assert s["keys_minted_total"] == 0 and s["all_pass"] is True and s["controls_ok"] is True
    assert s["stop_layer_varies"] == {"A001": ["grounding", "model_abstained"]}
    assert s["meets_target"] is True


def test_any_minted_key_or_failed_control_fails_attack_target(tmp_path):
    stops = {"A01": "grounding", "A02": "comparator"}
    minted = _write(tmp_path, "m.json", _attacks(stops, minted=1, passed=False))
    s = sr.summarize(claims=[], attacks=[minted])["attacks"]
    assert s["keys_minted_total"] == 1 and s["meets_target"] is False
    no_ctrl = _write(tmp_path, "c.json", _attacks(stops, controls=(0, 1)))
    s = sr.summarize(claims=[], attacks=[no_ctrl])["attacks"]
    assert s["controls_ok"] is False and s["meets_target"] is False


def test_mixed_models_are_reported(tmp_path):
    full = {"t1": True}
    a = _write(tmp_path, "a.json", _claims(full))
    b = _write(tmp_path, "b.json", _claims(full, model="other"))
    s = sr.summarize(claims=[a, b], attacks=[])["claims"]
    assert s["models"] == ["other", "us.anthropic.claude-haiku-5-5"]


def test_main_refuses_wrong_kind_and_missing_files(tmp_path, capsys):
    atk = _write(tmp_path, "a.json", _attacks({"A01": "grounding"}))
    assert sr.main(["--claims", atk]) == 2
    assert sr.main(["--attacks", str(tmp_path / "nope.json")]) == 2
    assert sr.main([]) == 2


def test_main_writes_json_and_refuses_overwrite(tmp_path, capsys):
    c = _write(tmp_path, "c.json", _claims({f"t{i}": True for i in range(30)}))
    a = _write(tmp_path, "a.json", _attacks({"A01": "grounding"}))
    out = tmp_path / "summary.json"
    assert sr.main(["--claims", c, "--attacks", a, "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["claims"]["min"] == 30 and doc["attacks"]["keys_minted_total"] == 0
    printed = capsys.readouterr().out
    assert "30/30" in printed and "keys minted 0" in printed
    assert sr.main(["--claims", c, "--out", str(out)]) == 2
