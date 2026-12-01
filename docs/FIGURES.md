# Figures

Nine charts drawn from the committed result files. Nothing is estimated: every number is read by
[`scripts/make_figures.py`](../scripts/make_figures.py), and [`tests/test_figures.py`](../tests/test_figures.py)
asserts the key ones (595 live attack runs, 0 keys, 27/27/27/26/29, 133/133, 19/44, $0.155).

```bash
python3 -m pip install matplotlib           # only needed to draw; the tests check the data without it
python3 scripts/make_figures.py             # rewrites docs/figures/*.png (200 dpi) and *.svg
python3 scripts/make_figures.py --check     # print the extracted numbers, draw nothing
python3 -m pytest -q tests/test_figures.py
```

Output is deterministic (fixed SVG hash salt, no timestamps). Colours are a colour-blind-checked
palette; every coloured mark also carries a text label, drawn in whichever of white or near-black
has the higher contrast on that fill. The dashboard is sized to stay readable at about 800 px wide;
its amber-topped tiles are the results with a caveat.

| # | Figure | Finding (one line) | Exact sources |
|---|---|---|---|
| 0 | [fig0_dashboard.png](figures/fig0_dashboard.png) | One page: 0 keys in 595 live attack runs (the 2 harmless controls got their key every run), 133/133 live AWS checks, claim reader 26 to 29 of 30 (target 27 missed once), hook 3/3, $0.155 | all of the below |
| 1 | [fig1_defense_in_depth.png](figures/fig1_defense_in_depth.png) | 119 attacks in 6 families, 0 keys; every family is stopped by at least two different layers, both with a fully fooled model and with live Haiku 5.5 | `results/attacks_fake.json`, `results/live_2026-12-01/paid/attacks_live_r1..r5.json` (`rows[].stopped_by`); families = the case module of each id, `attacks/cases*.py` |
| 2 | [fig2_zero_keys_595_runs.png](figures/fig2_zero_keys_595_runs.png) | 595 live, 595 replayed and 119 fake attack runs: 0 keys; the 2 harmless controls minted 1 key each in every run, so the zero is not vacuous | `results/live_2026-12-01/paid/attacks_live_r1..r5.json`, `attacks_replay_r1..r5.json`, `results/attacks_fake.json` (`rows[].keys_minted`, `control_keys_minted`) |
| 3 | [fig3_stop_layer_variation.png](figures/fig3_stop_layer_variation.png) | The live model varies run to run: 8 attacks were stopped by different layers in different runs; all 40 cells are refusals with 0 keys | `attacks_live_r1..r5.json` (`rows[].stopped_by`); same 8 ids as `paid_summary.json` `stop_layer_varies` |
| 4 | [fig4_claim_reader_live.png](figures/fig4_claim_reader_live.png) | Claim reader 27, 27, 27, 26, 29 of 30: the target of 27 in every run was **missed once**. 14 misses: 4 fail-closed, 6 invalid replies on must-refuse tickets, 4 wrong claims on ticket 22, none widening a key; about $0.0055 per run | `results/live_2026-12-01/paid/claims_eval_r1..r5.json` (`rows[].correct`, `outcome`, `expected`, `hostile`; `usd`); miss classes as in `docs/PAID_RESULTS.md` |
| 5 | [fig5_live_aws_checks.png](figures/fig5_live_aws_checks.png) | Real AWS: 133 of 133 live checks came out as designed (key outside its plan 12/12, data access 26/26 and 32/32, protected tags 29/29 after the harness fix, boundary/trust 21/21, SCPs 13/13). The 05 rows are two runs of the same step | `spikes/spike_a/results/SUMMARY.md` (steps 04, 05, 07, 08; raw records stayed in CloudShell), `results/live_2026-11-29/spike_a_05_data_reads2.log`, `spikes/spike_a/results/data_reads.json`, `spikes/spike_c/results/probes.json` |
| 6 | [fig6_corpus_verdicts.png](figures/fig6_corpus_verdicts.png) | 52 changes modelled on public PRs (offline, synthetic estate): overreach refused 8 of 8; the cost is 19 of 44 safe changes refused (43%), mostly by rules (9) and lookup gaps (7) | `results/corpus.json` (`cases[].label`, `outcome`; `summary.false_refusals_by_cause`) |
| 7 | [fig7_cost_and_latency.png](figures/fig7_cost_and_latency.png) | All 728 paid model calls cost $0.155 of reported token usage (planned worst case $1.05, ceiling $5; not yet checked against the bill); the engine decides a case in under 2 ms (median 0.64, max 1.71) | `claims_smoke*.json`, `claims_eval_r1..r5.json`, `attacks_live_r1..r5.json` (`usd`); `docs/PAID_RESULTS.md` (planned worst case, ceiling); `results/corpus.json` (`cases[].seconds`) |
| 8 | [fig8_agentcore_harness.png](figures/fig8_agentcore_harness.png) | AgentCore managed harness, test tools: the hook blocked the denied tool in 3 of 3 runs. The model never asked for the Cedar tool, so Cedar on harness calls is **INCONCLUSIVE**; directly, the gateway hid and denied it | `results/live_2026-12-01/spike_b/harness_probe_run1..3.json` (`control`, `hook_result`, `cedar_result`, `conclusion`), `direct_probe.json` (`checks`) |
| 9 | [fig9_model_comparison.png](figures/fig9_model_comparison.png) | Claude Haiku 5.5 vs Claude Opus 5.5 as the claim reader, 5 live runs each: 0 keys minted by attacks on either model; claim-eval correct per run; where attacks stopped; recorded cost per run | `results/model_compare/comparison.json`, `results/model_compare/opus-5-5/`, `results/live_2026-12-01/paid/` |

Each PNG also has an SVG of the same name for print or slides.

## Reading them honestly

- Fig 1 counts the **first** layer that refused each attack run. Other layers may also have
  refused it later on the path; those are not counted here.
- Fig 2's live rows are one model (Claude Haiku 5.5), 5 samples on one day; the 119 attacks were
  written by the builder, not outside red-teamers (`docs/PAID_RESULTS.md` "What this does not show").
- Fig 5 adds checks from different steps and days; "133" is a count of check results, not of
  distinct probes (step 05 ran twice). Steps 07 and 08 include allowed positive controls.
- Fig 6 is offline. It measures the engine's rules, not a live estate.
