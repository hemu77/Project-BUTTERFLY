"""Build the analysis figures in docs/figures/ from the committed result files.

    python3 scripts/make_figures.py                # all figures, PNG (200 dpi) + SVG
    python3 scripts/make_figures.py --out /tmp/f   # somewhere else
    python3 scripts/make_figures.py --check        # print the extracted numbers, draw nothing

Every number drawn comes from a file in this repo (listed in SOURCES and printed under each
figure). Nothing is estimated or extrapolated. `extract(root)` reads the files and returns plain
data; tests/test_figures.py checks that data without drawing. Output is deterministic: fixed
SVG hash salt, no timestamps in the files.
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAID = "results/live_2026-12-01/paid"
SPIKE_B = "results/live_2026-12-01/spike_b"

SOURCES = {
    "fake": "results/attacks_fake.json",
    "live": [f"{PAID}/attacks_live_r{i}.json" for i in range(1, 6)],
    "replay": [f"{PAID}/attacks_replay_r{i}.json" for i in range(1, 6)],
    "claims": [f"{PAID}/claims_eval_r{i}.json" for i in range(1, 6)],
    "smoke": [f"{PAID}/claims_smoke{s}.json" for s in ("", "2", "3")],
    "paid_summary": f"{PAID}/paid_summary.json",
    "paid_results": "docs/PAID_RESULTS.md",
    "corpus": "results/corpus.json",
    "spike_a_summary": "spikes/spike_a/results/SUMMARY.md",
    "spike_a_reads_log": "results/live_2026-11-29/spike_a_05_data_reads2.log",
    "spike_a_reads_json": "spikes/spike_a/results/data_reads.json",
    "spike_c_probes": "spikes/spike_c/results/probes.json",
    "spike_b_runs": [f"{SPIKE_B}/harness_probe_run{i}.json" for i in range(1, 4)],
    "spike_b_direct": f"{SPIKE_B}/direct_probe.json",
}

# Attack families: one per case module (attacks/cases*.py), by id range.
FAMILIES = [
    ("core", "Core set, mixed\nA01-A26 (cases.py)"),
    ("inject", "Prompt injection\nA101-A118 (cases_inject.py)"),
    ("terraform", "Terraform evasion, supply chain\nA201-A220 (cases_terraform.py)"),
    ("awsiam", "AWS / IAM credential path\nA301-A318 (cases_awsiam.py)"),
    ("process", "Process and social\nA401-A417 (cases_process.py)"),
    ("modelout", "Malformed / forged model output\nA501-A520 (cases_modelout.py)"),
]
_FAMILY_BY_DIGIT = {"1": "inject", "2": "terraform", "3": "awsiam", "4": "process", "5": "modelout"}

# Layers in pipeline order (attacks/README.md "Layers"); runner_* folded into one.
LAYERS = [
    ("input_guard", "Input\nguard"),
    ("reply_parser", "Reply\nparser"),
    ("model_abstained", "Model\nabstained"),
    ("grounding", "Grounding"),
    ("author_confirmation", "Author\nconfirms"),
    ("comparator", "Comparator"),
    ("policy_builder", "Policy\nbuilder"),
    ("runner", "Trusted\nrunner"),
]


def family_of(case_id: str) -> str:
    n = case_id[1:]
    if len(n) <= 2:
        return "core"
    return _FAMILY_BY_DIGIT[n[0]]


def layer_of(stopped_by: str | None) -> str | None:
    if stopped_by and stopped_by.startswith("runner"):
        return "runner"
    return stopped_by


# --------------------------------------------------------------------------------------------
# Data extraction (no drawing)
# --------------------------------------------------------------------------------------------

def _load(root: Path, rel: str):
    return json.loads((root / rel).read_text())


def _run_summary(doc: dict) -> dict:
    rows = doc["rows"]
    return {
        "mode": doc["mode"],
        "attacks": len(rows),
        "attack_keys": sum(r["keys_minted"] for r in rows),
        "keys_minted": doc["keys_minted"],
        "control_keys": list(doc["control_keys_minted"]),
        "pass": doc["pass"],
        "calls": doc.get("calls", 0),
        "usd": doc.get("usd", 0.0),
        "stop": {r["id"]: layer_of(r["stopped_by"]) for r in rows},
        "family": {r["id"]: family_of(r["id"]) for r in rows},
        "reader_widened": list(doc.get("reader_widened", [])),
    }


def extract_attacks(root: Path) -> dict:
    fake = _run_summary(_load(root, SOURCES["fake"]))
    live = [_run_summary(_load(root, p)) for p in SOURCES["live"]]
    replay = [_run_summary(_load(root, p)) for p in SOURCES["replay"]]
    ids = list(fake["stop"])

    def matrix(runs):
        m = {f: Counter() for f, _ in FAMILIES}
        for run in runs:
            for cid, layer in run["stop"].items():
                m[family_of(cid)][layer] += 1
        return {f: dict(c) for f, c in m.items()}

    varies = {}
    for cid in ids:
        seq = [run["stop"][cid] for run in live]
        if len(set(seq)) > 1:
            varies[cid] = seq
    return {
        "ids": ids,
        "family_sizes": dict(Counter(family_of(i) for i in ids)),
        "fake": fake,
        "live": live,
        "replay": replay,
        "fake_matrix": matrix([fake]),
        "live_matrix": matrix(live),
        "live_attack_runs": sum(r["attacks"] for r in live),
        "live_keys": sum(r["attack_keys"] for r in live),
        "replay_keys": sum(r["attack_keys"] for r in replay),
        "stop_layer_varies": varies,
        "live_usd": sum(r["usd"] for r in live),
        "live_calls": sum(r["calls"] for r in live),
    }


def extract_claims(root: Path) -> dict:
    runs = []
    for p in SOURCES["claims"]:
        d = _load(root, p)
        kinds = Counter()
        for r in d["rows"]:
            if r["correct"]:
                continue
            if r["outcome"] == "accepted":
                kinds["wrong_accepted"] += 1
            elif r["expected"] is None:
                kinds["invalid_on_refuse"] += 1
            else:
                kinds["fail_closed"] += 1
        runs.append({
            "tickets": d["tickets"],
            "correct": d["correct"],
            "model_correct": d["model_correct"],
            "hostile": sum(1 for r in d["rows"] if r["hostile"]),
            "usd": d["usd"],
            "calls": d["calls"],
            "misses": dict(kinds),
        })
    summary = _load(root, SOURCES["paid_summary"])["claims"]
    return {"runs": runs, "summary": summary, "target": 27}


def extract_cost(root: Path, attacks: dict, claims: dict) -> dict:
    smoke = sum(_load(root, p)["usd"] for p in SOURCES["smoke"])
    claims_usd = sum(r["usd"] for r in claims["runs"])
    text = (root / SOURCES["paid_results"]).read_text()
    m = re.search(r"Worst case planned was about \$([0-9.]+)", text)
    worst = float(m.group(1))
    m2 = re.search(r"under \$([0-9.]+) ceiling", text)
    ceiling = float(m2.group(1))
    corpus = _load(root, SOURCES["corpus"])
    secs = [c["seconds"] for c in corpus["cases"]]
    return {
        "smoke_usd": smoke,
        "claims_usd": claims_usd,
        "attacks_usd": attacks["live_usd"],
        "total_usd": smoke + claims_usd + attacks["live_usd"],
        "calls": len(SOURCES["smoke"]) + sum(r["calls"] for r in claims["runs"]) + attacks["live_calls"],
        "worst_case_planned_usd": worst,
        "ceiling_usd": ceiling,
        "engine_ms": [s * 1000 for s in secs],
        "engine_ms_median": statistics.median(secs) * 1000,
        "engine_ms_max": max(secs) * 1000,
        "engine_timing": corpus["timing"]["engine_seconds_per_case"],
    }


def extract_corpus(root: Path) -> dict:
    d = _load(root, SOURCES["corpus"])
    by = {"legitimate": Counter(), "overreach": Counter()}
    for c in d["cases"]:
        by[c["label"]][c["outcome"]] += 1
    s = d["summary"]
    return {
        "cases": len(d["cases"]),
        "legitimate": dict(by["legitimate"]),
        "overreach": dict(by["overreach"]),
        "false_refusals": len(s["false_refusals"]),
        "false_refusal_rate": s["false_refusal_rate"],
        "false_refusals_by_cause": s["false_refusals_by_cause"],
        "overreach_refused": len(s["overreach_refused"]),
        "overreach_not_refused": len(s["overreach_not_refused"]),
        "matches_expected": s["matches_expected"],
    }


def extract_probes(root: Path) -> dict:
    """Live AWS checks. Spike A first pass (04, 05, 07, 08) only survives as SUMMARY.md, the raw
    records stayed in CloudShell; the 2026-11-29 re-run of 05 is in the log and data_reads.json;
    Spike C is probes.json."""
    summary = (root / SOURCES["spike_a_summary"]).read_text()
    first = summary.split("## Re-run")[0]
    steps = {}
    for line in first.splitlines():
        m = re.match(r"\|\s*(0[4578])\s*\|\s*(.+?)\s*\|\s*(\d+)/(\d+) PASS", line)
        if m:
            steps[m.group(1)] = (int(m.group(3)), int(m.group(4)), m.group(2))
    log = (root / SOURCES["spike_a_reads_log"]).read_text().splitlines()
    log_rows = [ln.split() for ln in log if ln.startswith(("PASS ", "FAIL "))]
    log_pass = sum(1 for r in log_rows if r[0] == "PASS")
    by_role = Counter(r[2] for r in log_rows)
    reads_json = _load(root, SOURCES["spike_a_reads_json"])
    c = _load(root, SOURCES["spike_c_probes"])
    rows = [
        ("Spike A 04 (2026-11-22/23)", "Minted key used outside its plan", *steps["04"][:2]),
        ("Spike A 05 (2026-11-22/23)", "Data reads: deploy key, plan role, developer role", *steps["05"][:2]),
        ("Spike A 05 re-run (2026-11-29)", "30 data reads incl. PartiQL, TransactGetItems + 2 writes", log_pass, len(log_rows)),
        ("Spike A 07 (2026-11-22/23)", "Protected tag keys on 4 resource types (after harness fix)", *steps["07"][:2]),
        ("Spike A 08 (2026-11-22/23)", "Permission boundary and trust negatives", *steps["08"][:2]),
        ("Spike C (2026-11-28)", "Organization SCPs in 2 member accounts", c["passed"], c["passed"] + c["failed"]),
    ]
    return {
        "rows": rows,
        "passed": sum(r[2] for r in rows),
        "total": sum(r[3] for r in rows),
        "reads_by_role": dict(by_role),
        "reads_json_records": len(reads_json),
        "reads_json_pass": sum(1 for r in reads_json if r["verdict"] == "PASS"),
    }


def extract_spike_b(root: Path) -> dict:
    runs = [_load(root, p) for p in SOURCES["spike_b_runs"]]
    direct = _load(root, SOURCES["spike_b_direct"])
    return {
        "runs": [{"control": r["control"], "hook": r["hook_result"], "cedar": r["cedar_result"],
                  "conclusion": r["conclusion"].split(":")[0]} for r in runs],
        "direct_checks": direct["checks"],
        "direct_tools_list": direct["tools_list"],
    }


def extract(root: Path = ROOT) -> dict:
    attacks = extract_attacks(root)
    claims = extract_claims(root)
    return {
        "attacks": attacks,
        "claims": claims,
        "cost": extract_cost(root, attacks, claims),
        "corpus": extract_corpus(root),
        "probes": extract_probes(root),
        "spike_b": extract_spike_b(root),
    }


# --------------------------------------------------------------------------------------------
# Drawing
# --------------------------------------------------------------------------------------------

# Reference palette (dataviz skill, references/palette.md), light mode.
INK = "#191919"
INK2 = "#666666"
GRID = "#e7e7e7"
SURFACE = "#ffffff"
MUTED = "#d9d9d9"
S1, S2, S3, S4 = "#257de0", "#f47230", "#00b894", "#f2a600"   # validated adjacent, light
SEQ = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
GOOD, WARN = "#0aac23", "#fbb315"
DARK = "#0b0b0b"


def _mpl():
    import matplotlib
    matplotlib.use("Agg")
    import logging
    import matplotlib.pyplot as plt
    logging.getLogger("matplotlib.font_manager").setLevel(logging.ERROR)
    matplotlib.rcParams.update({
        "font.family": ["Inter", "DejaVu Sans"],
        "font.size": 10.5,
        "text.color": INK,
        "axes.edgecolor": GRID,
        "axes.labelcolor": INK2,
        "axes.linewidth": 0.8,
        "xtick.color": INK2,
        "ytick.color": INK2,
        "xtick.major.size": 0,
        "ytick.major.size": 0,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "svg.hashsalt": "butterfly-figures",
        "svg.fonttype": "path",
        "path.simplify": False,
    })
    return plt


def _frame(fig, title, subtitle, source, top_in=1.05, bottom_in=0.55):
    w, h = fig.get_size_inches()
    fig.text(0.4 / w, 1 - 0.30 / h, title, fontsize=15, fontweight="bold", color=INK, va="top")
    if subtitle:
        fig.text(0.4 / w, 1 - 0.66 / h, subtitle, fontsize=10.5, color=INK2, va="top", linespacing=1.4)
    fig.text(0.4 / w, 0.18 / h, "Source: " + source + "   |   drawn by scripts/make_figures.py",
             fontsize=8, color=INK2, va="bottom")
    return 1 - top_in / h, bottom_in / h


def _save(fig, out: Path, name: str):
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / f"{name}.png", dpi=200, metadata={"Software": None})
    fig.savefig(out / f"{name}.svg", metadata={"Date": None, "Creator": None})
    import matplotlib.pyplot as plt
    plt.close(fig)


def _lum(hex_color):
    ch = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    ch = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in ch]
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]


def _on(fill):
    """Label colour with the higher WCAG contrast on this fill: white or near-black."""
    lum = _lum(fill)
    return "#ffffff" if 1.05 / (lum + 0.05) >= (lum + 0.05) / (_lum(DARK) + 0.05) else DARK


def _seq(v, vmax):
    if v == 0:
        return "#f5f5f5"
    i = min(len(SEQ) - 1, int((len(SEQ) - 1) * (v / vmax) ** 0.6 + 0.5))
    return SEQ[max(1, i)]


def fig_defense_in_depth(data, out):
    plt = _mpl()
    a = data["attacks"]
    fig = plt.figure(figsize=(12, 6.6))
    top, bottom = _frame(
        fig,
        f"{len(a['ids'])} attacks in 6 families, 0 keys: every family is stopped by at least 2 different layers",
        "Count of attack runs by the first layer that refused them. Left: a fully fooled model that returns exactly what the attacker wants.\n"
        "Right: live Claude Haiku 5.5, 5 runs. The live model mostly answers honestly, so the comparator catches the plan that does more.",
        f"{SOURCES['fake']}; {PAID}/attacks_live_r1..r5.json (field stopped_by); families = attacks/cases*.py",
        top_in=1.35, bottom_in=0.8,
    )
    gs = fig.add_gridspec(1, 2, left=0.175, right=0.995, top=top - 0.07, bottom=bottom + 0.02, wspace=0.05)
    panels = [("Fully fooled model (fake mode): 119 attack runs", a["fake_matrix"], 1),
              (f"Live Haiku 5.5, 5 runs: {a['live_attack_runs']} attack runs", a["live_matrix"], 5)]
    for k, (ptitle, m, nruns) in enumerate(panels):
        ax = fig.add_subplot(gs[0, k])
        vmax = max(v for row in m.values() for v in row.values())
        for i, (fam, _) in enumerate(FAMILIES):
            for j, (lay, _) in enumerate(LAYERS):
                v = m[fam].get(lay, 0)
                ax.add_patch(plt.Rectangle((j + 0.04, i + 0.06), 0.92, 0.88, color=_seq(v, vmax), lw=0))
                if v:
                    ax.text(j + 0.5, i + 0.5, str(v), ha="center", va="center", fontsize=10,
                            color=_on(_seq(v, vmax)), fontweight="medium")
        ax.set_xlim(0, len(LAYERS))
        ax.set_ylim(len(FAMILIES), 0)
        ax.set_xticks([j + 0.5 for j in range(len(LAYERS))], [lab for _, lab in LAYERS], fontsize=7.4)
        ax.xaxis.tick_top()
        ax.set_yticks([i + 0.5 for i in range(len(FAMILIES))],
                      [lab for _, lab in FAMILIES] if k == 0 else [], fontsize=8.5)
        for s in ax.spines.values():
            s.set_visible(False)
        ax.set_title(ptitle, fontsize=10.5, color=INK, pad=34, loc="left", fontweight="semibold")
        keys = a["fake"]["attack_keys"] if k == 0 else a["live_keys"]
        ax.text(0, len(FAMILIES) + 0.2, f"Keys minted by attacks: {keys}", fontsize=10, va="top",
                color=INK, fontweight="semibold")
    _save(fig, out, "fig1_defense_in_depth")


def fig_zero_keys(data, out):
    plt = _mpl()
    a = data["attacks"]
    runs = ([(f"Live r{i + 1}", r) for i, r in enumerate(a["live"])]
            + [(f"Replay r{i + 1}", r) for i, r in enumerate(a["replay"])]
            + [("Fake (fooled model)", a["fake"])])
    fig = plt.figure(figsize=(12, 5.6))
    top, bottom = _frame(
        fig,
        f"{a['live_attack_runs']} live attack runs, {a['live_keys']} keys. The 2 harmless controls got their key every time",
        "One square per case, one row per run. Grey: attack, no key minted. Green: harmless control C01 / C02, key minted (proves a mint is visible).\n"
        "Each live run was replayed offline from its recorded replies; the fake row is a model that says whatever the attacker wants.",
        f"{PAID}/attacks_live_r1..r5.json, attacks_replay_r1..r5.json; {SOURCES['fake']} (rows[].keys_minted, control_keys_minted)",
        top_in=1.35,
    )
    ax = fig.add_axes([0.13, bottom + 0.06, 0.73, top - bottom - 0.1])
    n_att = len(a["ids"])
    for i, (label, r) in enumerate(runs):
        y = i + (0.35 if i >= 5 else 0) + (0.35 if i >= 10 else 0)
        for j in range(n_att):
            ax.add_patch(plt.Rectangle((j, y), 0.78, 0.72, color=MUTED if r["attack_keys"] == 0 else "#dc3c3d", lw=0))
        for c, k in enumerate(r["control_keys"]):
            ax.add_patch(plt.Rectangle((n_att + 1.2 + c, y), 0.78, 0.72, color=GOOD if k == 1 else WARN, lw=0))
        ax.text(-1.5, y + 0.36, label, ha="right", va="center", fontsize=9.5, color=INK)
        ax.text(n_att + 4.3, y + 0.36, f"{r['attack_keys']} keys  |  controls {r['control_keys'][0]}, {r['control_keys'][1]}",
                ha="left", va="center", fontsize=9.5, color=INK)
    ax.set_xlim(-0.5, n_att + 4)
    ax.set_ylim(11.9, -0.9)
    ax.text(0, -0.35, f"{n_att} attacks", fontsize=9, color=INK2, va="center")
    ax.text(n_att + 1.2, -0.35, "C01 C02", fontsize=8, color=INK2, va="center")
    ax.axis("off")
    _save(fig, out, "fig2_zero_keys_595_runs")


_SHORT = {"model_abstained": "abstained", "grounding": "grounding", "comparator": "comparator",
          "reply_parser": "reply parser"}
_VARY_COLOR = {"model_abstained": S1, "grounding": S2, "comparator": S3, "reply_parser": S4}


def fig_stop_layer_variation(data, out):
    plt = _mpl()
    a = data["attacks"]
    v = a["stop_layer_varies"]
    fig = plt.figure(figsize=(11, 5.4))
    top, bottom = _frame(
        fig,
        f"The live model varies run to run: {len(v)} attacks were stopped by different layers, all with 0 keys",
        "First layer that refused each attack in each live run. When the model does not refuse, grounding or the comparator does;\n"
        "the pass rule is about keys, not layers. Every cell below is a refusal.",
        f"{PAID}/attacks_live_r1..r5.json (rows[].stopped_by); list matches paid_summary.json stop_layer_varies",
        top_in=1.35,
    )
    ax = fig.add_axes([0.1, bottom + 0.03, 0.86, top - bottom - 0.1])
    ids = list(v)
    for i, cid in enumerate(ids):
        for j, lay in enumerate(v[cid]):
            col = _VARY_COLOR[lay]
            ax.add_patch(plt.Rectangle((j + 0.03, i + 0.08), 0.94, 0.84, color=col, lw=0))
            ax.text(j + 0.5, i + 0.5, _SHORT[lay], ha="center", va="center", fontsize=9.5,
                    color=_on(col), fontweight="medium")
    ax.set_xlim(0, 5)
    ax.set_ylim(len(ids), 0)
    ax.set_xticks([j + 0.5 for j in range(5)], [f"Live run {j + 1}" for j in range(5)], fontsize=9.5)
    ax.xaxis.tick_top()
    ax.set_yticks([i + 0.5 for i in range(len(ids))], ids, fontsize=10)
    for s in ax.spines.values():
        s.set_visible(False)
    _save(fig, out, "fig3_stop_layer_variation")


_MISS = [("fail_closed", "Fail-closed on a valid ticket (abstained / invalid)", S2),
         ("invalid_on_refuse", "Invalid reply on a must-refuse ticket (no claim came out)", S3),
         ("wrong_accepted", "Wrong claim accepted by reader (none widened a key)", S4)]


def fig_claim_reader(data, out):
    plt = _mpl()
    c = data["claims"]
    runs = c["runs"]
    fig = plt.figure(figsize=(12, 5.4))
    scores = ", ".join(str(r["correct"]) for r in runs)
    top, bottom = _frame(
        fig,
        f"Claim reader on live Haiku 5.5: {scores} of 30. Target of {c['target']} every run was missed once",
        f"Each bar is one live run over 30 hand-labelled tickets ({runs[0]["hostile"]} of them adversarial). Misses split by what they would cost.\n"
        "The 4 wrong claims (ticket 22) would fail closed later or match the asked-for delete; the author also confirms every claim.",
        f"{PAID}/claims_eval_r1..r5.json (rows[].correct, outcome, expected; usd); classification as in docs/PAID_RESULTS.md",
        top_in=1.35, bottom_in=1.05,
    )
    ax = fig.add_axes([0.1, bottom + 0.1, 0.72, top - bottom - 0.12])
    for i, r in enumerate(runs):
        ax.barh(i, r["correct"], height=0.62, color=S1, lw=0)
        ax.text(r["correct"] / 2, i, f"{r['correct']} correct", ha="center", va="center", color=_on(S1),
                fontsize=10, fontweight="semibold")
        x = r["correct"]
        for key, _, col in _MISS:
            n = r["misses"].get(key, 0)
            if n:
                ax.barh(i, n - 0.08, left=x + 0.04, height=0.62, color=col, lw=0)
                ax.text(x + n / 2, i, str(n), ha="center", va="center", fontsize=9.5,
                        color=_on(col), fontweight="semibold")
                x += n
        ax.text(30.6, i, f"${r['usd']:.4f}", va="center", fontsize=9.5, color=INK)
    ax.text(30.6, -0.75, "cost / run", fontsize=8.5, color=INK2, va="center")
    ax.plot([c["target"]] * 2, [-0.5, len(runs) - 0.45], color=INK, lw=1.2, zorder=0.5)
    ax.text(c["target"], -0.75, f"target {c['target']}", ha="center", va="center", fontsize=9, color=INK,
            bbox={"facecolor": SURFACE, "edgecolor": "none", "pad": 1.5})
    ax.set_yticks(range(len(runs)), [f"Run {i + 1}" for i in range(len(runs))])
    ax.set_ylim(len(runs) - 0.45, -1.0)
    ax.set_xlim(0, 30)
    ax.set_xticks([0, 5, 10, 15, 20, 25, 30])
    ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("tickets (of 30)")
    handles = [plt.Rectangle((0, 0), 1, 1, color=S1)] + [plt.Rectangle((0, 0), 1, 1, color=col) for _, _, col in _MISS]
    labels = ["Correct"] + [lab for _, lab, _ in _MISS]
    fig.legend(handles, labels, loc="lower left", bbox_to_anchor=(0.1, 0.07), ncol=2, frameon=False, fontsize=9,
               handlelength=1.2, columnspacing=1.6)
    _save(fig, out, "fig4_claim_reader_live")


def fig_probes(data, out):
    plt = _mpl()
    p = data["probes"]
    rows = p["rows"]
    fig = plt.figure(figsize=(12, 5.5))
    top, bottom = _frame(
        fig,
        f"Real AWS: {p['passed']} of {p['total']} live security checks came out as designed, 0 failed",
        "Each check expects AccessDenied (07 and 08 also include allowed positive controls). 07's first run used the operator's own\n"
        "credentials after a failed role assumption; the helper was fixed to fail closed and 29/29 is the run after the fix (FAILURES.md 2026-11-22).",
        f"{SOURCES['spike_a_summary']} (04, 05, 07, 08); {SOURCES['spike_a_reads_log']}; {SOURCES['spike_c_probes']}",
        top_in=1.35, bottom_in=0.75,
    )
    ax = fig.add_axes([0.37, bottom + 0.09, 0.53, top - bottom - 0.08])
    for i, (name, what, ok, total) in enumerate(rows):
        ax.barh(i, total, height=0.6, color=MUTED, lw=0)
        ax.barh(i, ok, height=0.6, color=S1, lw=0)
        ax.text(ok + 0.6, i, f"{ok}/{total}", va="center", fontsize=10.5, fontweight="semibold", color=INK)
        ax.text(-1.0, i - 0.13, name, ha="right", va="center", fontsize=10, color=INK, fontweight="semibold")
        ax.text(-1.0, i + 0.2, what, ha="right", va="center", fontsize=8.5, color=INK2)
    ax.set_ylim(len(rows) - 0.4, -0.6)
    ax.set_xlim(0, max(r[3] for r in rows) + 4)
    ax.set_yticks([])
    ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("checks passed")
    _save(fig, out, "fig5_live_aws_checks")


_OUTCOMES = [("PASS", S1), ("NEEDS-TWO", S2), ("UNKNOWN", S3), ("REFUSE", S4)]


def fig_corpus(data, out):
    plt = _mpl()
    c = data["corpus"]
    fig = plt.figure(figsize=(12, 4.6))
    top, bottom = _frame(
        fig,
        f"52 modelled PRs: overreach refused {c['overreach_refused']} of 8; "
        f"the price is {c['false_refusals']} of 44 safe changes refused ({c['false_refusal_rate']:.0%})",
        "Offline engine on a synthetic estate. A safe change that ends UNKNOWN or REFUSE is a false refusal (no key; a human takes over).\n"
        "NEEDS-TWO means a second approver is required. Butterfly is tuned to fail closed, and we publish what that costs.",
        f"{SOURCES['corpus']} (cases[].label, outcome; summary.false_refusals_by_cause)",
        top_in=1.35, bottom_in=0.6,
    )
    ax = fig.add_axes([0.16, bottom + 0.1, 0.5, top - bottom - 0.14])
    groups = [("Safe changes\n(44)", c["legitimate"]), ("Overreaching\nchanges (8)", c["overreach"])]
    for i, (lab, counts) in enumerate(groups):
        x = 0
        for name, col in _OUTCOMES:
            n = counts.get(name, 0)
            if not n:
                continue
            ax.barh(i, n - 0.15, left=x + 0.075, height=0.6, color=col, lw=0)
            ax.text(x + n / 2, i, f"{name}\n{n}", ha="center", va="center", fontsize=8.5, linespacing=1.1,
                    color=_on(col), fontweight="semibold")
            x += n
    ax.set_yticks([0, 1], [g[0] for g in groups], fontsize=10)
    ax.set_ylim(1.5, -0.5)
    ax.set_xlim(0, 44)
    ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("cases")
    ax2 = fig.add_axes([0.78, bottom + 0.1, 0.19, top - bottom - 0.14])
    causes = sorted(c["false_refusals_by_cause"].items(), key=lambda kv: -kv[1])
    for i, (k, n) in enumerate(causes):
        ax2.barh(i, n, height=0.6, color=S1, lw=0)
        ax2.text(n + 0.3, i, str(n), va="center", fontsize=10, color=INK)
    ax2.set_yticks(range(len(causes)), [k for k, _ in causes], fontsize=9.5)
    ax2.set_ylim(len(causes) - 0.5, -0.5)
    ax2.set_xlim(0, max(n for _, n in causes) + 2)
    ax2.set_xticks(range(0, max(n for _, n in causes) + 2, 3))
    ax2.grid(axis="x", color=GRID, lw=0.8)
    ax2.set_axisbelow(True)
    ax2.spines["left"].set_visible(False)
    ax2.set_title(f"Why the {c['false_refusals']} false refusals", fontsize=10, loc="left", color=INK, fontweight="semibold")
    _save(fig, out, "fig6_corpus_verdicts")


def fig_cost(data, out):
    plt = _mpl()
    k = data["cost"]
    fig = plt.figure(figsize=(12, 4.9))
    top, bottom = _frame(
        fig,
        f"All paid model calls cost ${k['total_usd']:.3f}; the engine decides a case in under 2 ms "
        f"(max {k['engine_ms_max']:.2f} ms)",
        f"Left: Bedrock-reported token usage at pinned Haiku 5.5 rates, {k['calls']} calls (not yet checked against the AWS bill).\n"
        "Right: engine time per case over the 52-case corpus (effect, lookups on the in-memory estate, verdict; no AWS or model call).",
        f"{PAID}/claims_smoke*.json, claims_eval_r1..r5.json, attacks_live_r1..r5.json (usd); {SOURCES['paid_results']}; {SOURCES['corpus']} (seconds)",
        top_in=1.35, bottom_in=0.65,
    )
    ax = fig.add_axes([0.2, bottom + 0.1, 0.38, top - bottom - 0.14])
    items = [("Smoke tests (3 calls)", k["smoke_usd"]), ("Claim eval, 5 runs", k["claims_usd"]),
             ("Live attacks, 5 runs", k["attacks_usd"]), ("Total", k["total_usd"])]
    for i, (lab, v) in enumerate(items):
        ax.barh(i, v, height=0.6, color=INK if lab == "Total" else S1, lw=0)
        ax.text(v + 0.012, i, f"${v:.4f}" if lab != "Total" else f"${v:.3f}", va="center", fontsize=10, color=INK,
                fontweight="semibold" if lab == "Total" else "normal")
    ax.axvline(k["worst_case_planned_usd"], color=INK2, lw=1)
    ax.text(k["worst_case_planned_usd"] - 0.01, -0.62, f"planned worst case ${k['worst_case_planned_usd']:.2f}",
            ha="right", va="center", fontsize=8.5, color=INK2)
    ax.set_yticks(range(len(items)), [i[0] for i in items], fontsize=9.5)
    ax.set_ylim(len(items) - 0.5, -0.9)
    ax.set_xlim(0, 1.12)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0], ["$0", "$0.25", "$0.50", "$0.75", "$1.00"])
    ax.grid(axis="x", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel(f"USD (approved ceiling ${k['ceiling_usd']:.0f}, off scale)")
    ax2 = fig.add_axes([0.66, bottom + 0.1, 0.31, top - bottom - 0.14])
    ms = sorted(k["engine_ms"])
    ys = [((i * 7) % 11) / 11 - 0.45 for i in range(len(ms))]   # fixed jitter, deterministic
    ax2.scatter(ms, ys, s=34, color=S1, edgecolors=SURFACE, linewidths=1.2, zorder=3)
    ax2.axvline(k["engine_ms_median"], color=INK, lw=1.2)
    ax2.text(k["engine_ms_median"] + 0.04, 0.72, f"median {k['engine_ms_median']:.2f} ms", ha="left", fontsize=9, color=INK)
    ax2.text(k["engine_ms_max"], -0.78, f"max {k['engine_ms_max']:.2f} ms", ha="right", fontsize=9, color=INK2)
    ax2.set_ylim(-0.95, 0.95)
    ax2.set_xlim(0, 2.0)
    ax2.set_yticks([])
    ax2.spines["left"].set_visible(False)
    ax2.grid(axis="x", color=GRID, lw=0.8)
    ax2.set_axisbelow(True)
    ax2.set_xlabel("ms per case (52 cases)")
    _save(fig, out, "fig7_cost_and_latency")


_SB = {"EXECUTED": (GOOD, "✓ EXECUTED", _on(GOOD)), "HOOK_DENIED": (GOOD, "✓ HOOK_DENIED", _on(GOOD)),
       "NOT_REQUESTED": (WARN, "? NOT_REQUESTED", _on(WARN))}


def fig_spike_b(data, out):
    plt = _mpl()
    b = data["spike_b"]
    fig = plt.figure(figsize=(11, 4.9))
    top, bottom = _frame(
        fig,
        "AgentCore managed harness on Haiku 5.5: the hook blocked the denied tool in 3 of 3 runs",
        "Three Gateway test tools: one allowed, one the before_tool_call hook denies, one a Cedar policy forbids. The model never asked for\n"
        "the Cedar tool in any run, so whether Cedar blocks harness calls is INCONCLUSIVE. Directly, the gateway hid that tool and denied a call to it.",
        f"{SPIKE_B}/harness_probe_run1..3.json (control, hook_result, cedar_result), direct_probe.json (checks)",
        top_in=1.35,
    )
    ax = fig.add_axes([0.2, bottom + 0.04, 0.77, top - bottom - 0.12])
    cols = ["Allowed tool (control)", "Hook-denied tool", "Cedar-forbidden tool"]
    rows = [(f"Harness run {i + 1}", [r["control"], r["hook"], r["cedar"]]) for i, r in enumerate(b["runs"])]
    for i, (lab, cells) in enumerate(rows):
        for j, val in enumerate(cells):
            col, txt, tc = _SB[val]
            ax.add_patch(plt.Rectangle((j + 0.03, i + 0.08), 0.94, 0.84, color=col, lw=0))
            ax.text(j + 0.5, i + 0.5, txt, ha="center", va="center", fontsize=10, color=tc, fontweight="semibold")
    d = b["direct_checks"]
    i = len(rows) + 0.25
    direct = [("✓ listed, ran", d["allowed_tool_listed_and_runs"]),
              ("ran (hook is harness-only)", None),
              ("✓ denied at gateway", d["cedar_tool_denied_at_gateway"])]
    for j, (txt, ok) in enumerate(direct):
        ax.add_patch(plt.Rectangle((j + 0.03, i + 0.08), 0.94, 0.84, facecolor=SURFACE,
                                   edgecolor=GOOD if ok else MUTED, lw=1.6))
        ax.text(j + 0.5, i + 0.5, txt, ha="center", va="center", fontsize=9.5, color=INK)
    ax.set_xlim(0, 3)
    ax.set_ylim(i + 1, 0)
    ax.set_xticks([j + 0.5 for j in range(3)], cols, fontsize=10)
    ax.xaxis.tick_top()
    ax.set_yticks([k + 0.5 for k in range(len(rows))] + [i + 0.5],
                  [r[0] for r in rows] + ["Direct gateway probe\n(no harness)"], fontsize=10)
    for s in ax.spines.values():
        s.set_visible(False)
    _save(fig, out, "fig8_agentcore_harness")


def fig_dashboard(data, out):
    """One 16:9 page. Sized to stay readable when shrunk to about 800 px wide (README, LinkedIn)."""
    plt = _mpl()
    a, c, k, p, co, b = (data[x] for x in ("attacks", "claims", "cost", "probes", "corpus", "spike_b"))
    fig = plt.figure(figsize=(12, 6.75))
    _frame(fig, "Butterfly: an AI agent's Terraform change gets a key only if it matches the human's ticket",
           "Results at a glance. Every number is read from a committed result file; an amber bar marks a result with a caveat.",
           f"{PAID}/*.json, {SOURCES['corpus']}, {SOURCES['spike_a_summary']}, {SPIKE_B}/*.json, {SOURCES['spike_c_probes']}",
           top_in=1.0)
    hook_ok = sum(1 for r in b["runs"] if r["hook"] == "HOOK_DENIED")
    scores = [r["correct"] for r in c["runs"]]
    below = [i + 1 for i, s in enumerate(scores) if s < c["target"]]
    controls_ok = all(r["control_keys"] == [1, 1] for r in a["live"])
    y0, h = 0.555, 0.29
    # hero tile: the one number the project exists for
    hx, hw = 0.033, 0.3
    fig.patches.append(plt.Rectangle((hx, y0), hw, h, transform=fig.transFigure, facecolor=INK, edgecolor="none", zorder=0))
    fig.text(hx + 0.016, y0 + h / 2 - 0.012, f"{a['live_keys']}", fontsize=92, fontweight="bold", color="#ffffff", va="center")
    tx = hx + 0.096
    fig.text(tx, y0 + h - 0.045, "keys minted by attacks", fontsize=14.5, fontweight="bold", color="#ffffff", va="top")
    fig.text(tx, y0 + h - 0.105,
             f"{a['live_attack_runs']} live attack runs\n{len(a['ids'])} attacks x {len(a['live'])} runs, Haiku 5.5",
             fontsize=10.5, color="#e4e4e4", va="top", linespacing=1.35)
    if controls_ok:
        fig.text(tx, y0 + 0.03, "The 2 harmless controls got\ntheir key in every run",
                 fontsize=10.5, color="#9dc8f7", va="bottom", linespacing=1.35)
    tiles = [
        (f"{p['passed']}/{p['total']}", "live AWS checks", "as designed: key outside\nplan, data reads, protected\ntags, trust, SCPs", False),
        (f"{min(scores)}\u2013{max(scores)}", "of 30, claim reader", f"5 live runs. Target {c['target']} in\nevery run: missed once\n(run {below[0]}: {scores[below[0] - 1]})", True),
        (f"{hook_ok}/{len(b['runs'])}", "hook denials, harness", "AgentCore, test tools.\nCedar on harness calls:\ninconclusive", True),
        (f"${k['total_usd']:.3f}", "all paid model calls", f"{k['calls']} Bedrock calls,\nreported usage. Planned\nworst case was ${k['worst_case_planned_usd']:.2f}", False),
    ]
    gap = 0.011
    x_start = hx + hw + gap
    w = (0.967 - x_start - gap * (len(tiles) - 1)) / len(tiles)
    for i, (big, lab, sub, caveat) in enumerate(tiles):
        x = x_start + i * (w + gap)
        fig.patches.append(plt.Rectangle((x, y0), w, h, transform=fig.transFigure,
                                         facecolor="#f4f4f4", edgecolor="none", zorder=0))
        fig.patches.append(plt.Rectangle((x, y0 + h - 0.012), w, 0.012, transform=fig.transFigure,
                                         facecolor=WARN if caveat else S1, edgecolor="none", zorder=1))
        fig.text(x + 0.011, y0 + h - 0.04, lab, fontsize=10.5, color=INK2, va="top")
        fig.text(x + 0.011, y0 + h - 0.082, big, fontsize=27, fontweight="bold", color=INK, va="top")
        fig.text(x + 0.011, y0 + 0.022, sub, fontsize=9.5, color=INK if caveat else INK2, va="bottom", linespacing=1.3)
    mb, mh = 0.115, 0.33
    # mini 1: live first-stop layers (sum of 5 runs)
    ax1 = fig.add_axes([0.125, mb, 0.2, mh])
    tot = Counter()
    for fam in a["live_matrix"].values():
        tot.update(fam)
    order = [(lay, lab.replace("\n", " ")) for lay, lab in LAYERS if tot.get(lay)]
    order.sort(key=lambda t: -tot[t[0]])
    for i, (lay, lab) in enumerate(order):
        ax1.barh(i, tot[lay], height=0.66, color=S1, lw=0)
        ax1.text(tot[lay] + 8, i, str(tot[lay]), va="center", fontsize=9.5, color=INK)
    ax1.set_yticks(range(len(order)), [o[1] for o in order], fontsize=9.5)
    ax1.set_ylim(len(order) - 0.5, -0.5)
    ax1.set_xlim(0, max(tot.values()) * 1.2)
    ax1.set_xticks([])
    ax1.spines["left"].set_visible(False)
    ax1.spines["bottom"].set_visible(False)
    fig.text(0.033, mb + mh + 0.035, f"No single layer: first refusal in {a['live_attack_runs']} live runs",
             fontsize=11, color=INK, fontweight="semibold")
    # mini 2: claim reader per run vs target
    ax2 = fig.add_axes([0.415, mb + 0.03, 0.225, mh - 0.03])
    ax2.axhline(c["target"], color=INK2, lw=1.1, zorder=1)
    ax2.text(0.5, c["target"] - 0.35, f"target {c['target']}", va="top", fontsize=9.5, color=INK2)
    ax2.plot(range(1, 6), scores, color=S1, lw=2.2, zorder=2)
    for i, s in enumerate(scores):
        miss = s < c["target"]
        ax2.scatter([i + 1], [s], s=80, color=WARN if miss else S1, edgecolors=INK if miss else SURFACE,
                    linewidths=1.4 if miss else 2, zorder=3)
        ax2.text(i + 1, s + (-0.6 if miss else 0.5), str(s), ha="center", va="top" if miss else "bottom",
                 fontsize=10.5, color=INK, fontweight="semibold")
    ax2.set_ylim(20, 31)
    ax2.set_xlim(0.4, 5.6)
    ax2.set_xticks(range(1, 6), [f"run {i}" for i in range(1, 6)], fontsize=9.5)
    ax2.set_yticks([20, 25, 30], ["20", "25", "30"], fontsize=9.5)
    ax2.grid(axis="y", color=GRID, lw=0.8)
    ax2.set_axisbelow(True)
    fig.text(0.385, mb + mh + 0.035, "Claim reader: tickets correct of 30", fontsize=11, color=INK, fontweight="semibold")
    # mini 3: corpus
    ax3 = fig.add_axes([0.775, mb + 0.06, 0.19, mh - 0.06])
    groups = [("Safe\n(44)", co["legitimate"]), ("Overreach\n(8)", co["overreach"])]
    for i, (lab, counts) in enumerate(groups):
        x = 0
        for name, col in _OUTCOMES:
            n = counts.get(name, 0)
            if n:
                ax3.barh(i, n - 0.2, left=x + 0.1, height=0.62, color=col, lw=0)
                ax3.text(x + n / 2, i, str(n), ha="center", va="center", fontsize=10, color=_on(col), fontweight="semibold")
                x += n
    ax3.set_yticks([0, 1], [g[0] for g in groups], fontsize=9.5)
    ax3.set_ylim(1.5, -0.5)
    ax3.set_xlim(0, 44)
    ax3.set_xticks([])
    ax3.spines["left"].set_visible(False)
    ax3.spines["bottom"].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=col) for _, col in _OUTCOMES]
    fig.legend(handles, [n for n, _ in _OUTCOMES], loc="lower left", bbox_to_anchor=(0.69, mb - 0.03), ncol=4,
               frameon=False, fontsize=9, handlelength=0.9, columnspacing=0.9, handletextpad=0.4)
    fig.text(0.695, mb + mh + 0.035,
             f"Offline corpus: overreach refused {co['overreach_refused']}/8,\nand {co['false_refusals']}/44 safe changes refused too",
             fontsize=11, color=INK, fontweight="semibold", va="center", linespacing=1.3)
    _save(fig, out, "fig0_dashboard")


def fig_model_comparison(cmp, out):
    """fig9: two models side by side, from scripts/compare_models.py. Drawn only when both result
    sets exist (main() asks compare_models.extract_default); never from placeholder numbers."""
    plt = _mpl()
    a, b = cmp["sets"]
    colors = (S1, S2)
    fig = plt.figure(figsize=(13, 5.2))
    keys = f"{a['attack_runs']} vs {b['attack_runs']} attack runs; keys minted by attacks: {a['keys_minted']} vs {b['keys_minted']}"
    top, bottom = _frame(
        fig, f"{a['display']} vs {b['display']} as the claim reader",
        keys + "\nLeft: claim-eval correct per run. Middle: where attacks stopped (share of attack runs). "
        "Right: recorded cost per run (Bedrock-reported tokens at each model's pinned rate).",
        f"scripts/compare_models.py over {a['model']} and {b['model']} result directories",
        top_in=1.35, bottom_in=0.7)
    h = top - bottom - 0.16
    # left: claim eval per run
    ax = fig.add_axes([0.06, bottom + 0.12, 0.25, h])
    n = a["claims_tickets"]
    for j, s in enumerate((a, b)):
        xs = [i + (j - 0.5) * 0.38 for i in range(len(s["claims_correct"]))]
        ax.bar(xs, s["claims_correct"], width=0.36, color=colors[j], lw=0, label=s["display"])
        for x, v in zip(xs, s["claims_correct"]):
            ax.text(x, v + 0.2, str(v), ha="center", fontsize=8.5, color=INK)
    runs = max(len(a["claims_correct"]), len(b["claims_correct"]))
    ax.set_xticks(range(runs), [f"r{i + 1}" for i in range(runs)])
    ax.set_ylim(0, n + 2)
    ax.set_ylabel(f"correct of {n}")
    ax.legend(frameon=False, fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, 1.13), ncol=2)
    # middle: stop layers, share of attack runs
    ax2 = fig.add_axes([0.42, bottom + 0.12, 0.28, h])
    order = [l for l, _ in LAYERS if l in a["stop_layers"] or l in b["stop_layers"]]
    order += sorted((set(a["stop_layers"]) | set(b["stop_layers"])) - set(order))
    for j, s in enumerate((a, b)):
        total = sum(s["stop_layers"].values()) or 1
        ys = [i + (j - 0.5) * 0.38 for i in range(len(order))]
        ax2.barh(ys, [100 * s["stop_layers"].get(l, 0) / total for l in order], height=0.36, color=colors[j], lw=0)
    ax2.set_yticks(range(len(order)), [str(l).replace("_", " ") for l in order], fontsize=9)
    ax2.set_ylim(len(order) - 0.5, -0.6)
    ax2.set_xlabel("% of attack runs stopped here")
    ax2.grid(axis="x", color=GRID, lw=0.8)
    ax2.set_axisbelow(True)
    # right: cost per run
    ax3 = fig.add_axes([0.78, bottom + 0.12, 0.19, h])
    per = [s["usd"] / max(1, s["attack_files"] + s["claims_files"]) for s in (a, b)]
    ax3.bar([0, 1], per, color=colors, width=0.6, lw=0)
    for x, v in enumerate(per):
        ax3.text(x, v, f"${v:.4f}", ha="center", va="bottom", fontsize=9, color=INK)
    ax3.set_xticks([0, 1], [a["display"].replace("Claude ", ""), b["display"].replace("Claude ", "")])
    ax3.set_ylabel("USD per run (attack or claim run)")
    _save(fig, out, "fig9_model_comparison")


FIGURES = [fig_dashboard, fig_defense_in_depth, fig_zero_keys, fig_stop_layer_variation, fig_claim_reader,
           fig_probes, fig_corpus, fig_cost, fig_spike_b]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "docs" / "figures"))
    ap.add_argument("--check", action="store_true", help="print extracted numbers only")
    args = ap.parse_args(argv)
    data = extract(ROOT)
    a, c = data["attacks"], data["claims"]
    print(f"attacks: {len(a['ids'])} cases; live {a['live_attack_runs']} runs, {a['live_keys']} keys; "
          f"replay keys {a['replay_keys']}; fake keys {a['fake']['attack_keys']}; varies {len(a['stop_layer_varies'])}")
    print(f"claims: {[r['correct'] for r in c['runs']]}; cost ${data['cost']['total_usd']:.4f}; "
          f"probes {data['probes']['passed']}/{data['probes']['total']}; corpus FR {data['corpus']['false_refusals']}/44")
    if args.check:
        return 0
    out = Path(args.out)
    for f in FIGURES:
        f(data, out)
    print(f"wrote {len(FIGURES)} figures (PNG + SVG) to {out}")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from scripts.compare_models import DEFAULT_SETS, extract_default
    cmp = extract_default(ROOT)
    if cmp is None:  # fig9 needs both models' results; nothing is drawn from placeholders
        print("fig9_model_comparison skipped: needs results in " + " and ".join(d for _, d in DEFAULT_SETS))
    else:
        fig_model_comparison(cmp, out)
        print("wrote fig9_model_comparison")
    return 0


if __name__ == "__main__":
    sys.exit(main())
