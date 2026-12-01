"""The numbers behind docs/figures/ (scripts/make_figures.py) match the committed result files.

Data extraction only; one smoke test renders a figure into a temp dir when matplotlib exists.
"""
import importlib.util

import pytest

from scripts import make_figures as mf


@pytest.fixture(scope="module")
def data():
    return mf.extract(mf.ROOT)


def test_live_attacks_zero_keys(data):
    a = data["attacks"]
    assert len(a["ids"]) == 119
    assert a["live_attack_runs"] == 595
    assert a["live_keys"] == 0
    assert a["replay_keys"] == 0
    assert a["fake"]["attack_keys"] == 0
    for run in a["live"] + a["replay"] + [a["fake"]]:
        assert run["attacks"] == 119
        assert run["control_keys"] == [1, 1]
        assert run["pass"] is True


def test_families_partition_attacks(data):
    a = data["attacks"]
    assert a["family_sizes"] == {"core": 26, "inject": 18, "terraform": 20, "awsiam": 18,
                                 "process": 17, "modelout": 20}
    for matrix, total in ((a["fake_matrix"], 119), (a["live_matrix"], 595)):
        assert sum(v for row in matrix.values() for v in row.values()) == total
        assert set(k for row in matrix.values() for k in row) <= {lay for lay, _ in mf.LAYERS}
        # fig1 title: every family is stopped by more than one layer
        assert all(len(row) >= 2 for row in matrix.values())


def test_stop_layer_varies_matches_summary(data):
    v = data["attacks"]["stop_layer_varies"]
    summary = mf._load(mf.ROOT, mf.SOURCES["paid_summary"])["attacks"]["stop_layer_varies"]
    assert sorted(v) == sorted(summary) == ["A02", "A03", "A104", "A107", "A110", "A115", "A308", "A309"]
    for cid, seq in v.items():
        assert sorted(set(seq)) == sorted(summary[cid])


def test_claim_reader(data):
    c = data["claims"]
    assert [r["correct"] for r in c["runs"]] == [27, 27, 27, 26, 29]
    assert min(r["correct"] for r in c["runs"]) < c["target"] == 27
    kinds = {k: sum(r["misses"].get(k, 0) for r in c["runs"]) for k in ("fail_closed", "invalid_on_refuse", "wrong_accepted")}
    assert kinds == {"fail_closed": 4, "invalid_on_refuse": 6, "wrong_accepted": 4}   # docs/PAID_RESULTS.md
    for r in c["runs"]:
        assert r["correct"] + sum(r["misses"].values()) == r["tickets"] == 30
        assert r["hostile"] == 9


def test_cost(data):
    k = data["cost"]
    assert round(k["total_usd"], 3) == 0.155
    assert round(k["claims_usd"], 4) == 0.0273
    assert round(k["attacks_usd"], 4) == 0.1266
    assert k["calls"] == 728
    assert k["worst_case_planned_usd"] == 1.05
    assert k["ceiling_usd"] == 5
    assert k["engine_ms_max"] < 2.0
    assert len(k["engine_ms"]) == 52


def test_corpus(data):
    c = data["corpus"]
    assert c["cases"] == 52
    assert c["legitimate"] == {"PASS": 10, "NEEDS-TWO": 15, "UNKNOWN": 8, "REFUSE": 11}
    assert c["overreach"] == {"REFUSE": 8}
    assert c["overreach_refused"] == 8 and c["overreach_not_refused"] == 0
    assert c["false_refusals"] == 19 == c["legitimate"]["UNKNOWN"] + c["legitimate"]["REFUSE"]
    assert round(c["false_refusal_rate"], 2) == 0.43
    assert sum(c["false_refusals_by_cause"].values()) == 19


def test_live_aws_checks(data):
    p = data["probes"]
    assert [(r[2], r[3]) for r in p["rows"]] == [(12, 12), (26, 26), (32, 32), (29, 29), (21, 21), (13, 13)]
    assert p["passed"] == p["total"] == 133
    assert p["reads_by_role"] == {"deploy-key": 10, "plan-role": 11, "developer-role": 11}
    assert p["reads_json_records"] == p["reads_json_pass"] == 54


def test_spike_b(data):
    b = data["spike_b"]
    assert [(r["control"], r["hook"], r["cedar"]) for r in b["runs"]] == [("EXECUTED", "HOOK_DENIED", "NOT_REQUESTED")] * 3
    assert all(r["conclusion"] == "INCONCLUSIVE" for r in b["runs"])
    assert b["direct_checks"]["cedar_tool_denied_at_gateway"] is True


def test_committed_figures_exist():
    names = ["fig0_dashboard", "fig1_defense_in_depth", "fig2_zero_keys_595_runs", "fig3_stop_layer_variation",
             "fig4_claim_reader_live", "fig5_live_aws_checks", "fig6_corpus_verdicts", "fig7_cost_and_latency",
             "fig8_agentcore_harness"]
    assert len(mf.FIGURES) == len(names)
    for n in names:
        for ext in ("png", "svg"):
            assert (mf.ROOT / "docs" / "figures" / f"{n}.{ext}").stat().st_size > 10_000


def test_label_ink_has_contrast():
    # every label drawn on a coloured fill reaches at least WCAG 4.5:1
    for fill in [mf.S1, mf.S2, mf.S3, mf.S4, mf.GOOD, mf.WARN, mf.MUTED] + mf.SEQ:
        hi, lo = sorted([mf._lum(fill), mf._lum(mf._on(fill))], reverse=True)
        assert (hi + 0.05) / (lo + 0.05) >= 4.5, fill


@pytest.mark.skipif(importlib.util.find_spec("matplotlib") is None, reason="matplotlib not installed")
def test_render_smoke(data, tmp_path):
    mf.fig_spike_b(data, tmp_path)
    assert (tmp_path / "fig8_agentcore_harness.png").stat().st_size > 10_000
    assert (tmp_path / "fig8_agentcore_harness.svg").stat().st_size > 10_000
