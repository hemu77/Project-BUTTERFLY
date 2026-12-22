# results

Committed run results. These files are evidence: they are written by the tools and never edited
by hand. Tests and docs read several of them, so do not rename or move them.

| Path | What it holds |
|---|---|
| `attacks_fake.json` | 119 attacks and 2 controls in fake mode (`attacks/run.py --mode fake`) |
| `corpus.json` | Verdicts on the authored corpus (`corpus/run.py`; table in `corpus/README.md`) |
| `access_analyzer.json`, `access_analyzer_2.json` | IAM Access Analyzer runs 1 (failed, then fixed) and 2 (passed) (`scripts/validate_policies.py --live`) |
| `bedrock_access_check.md` | Transcribed Bedrock model-access check, 2026-11-25 |
| `live_2026-11-29/` | Raw logs of the live Spike A and dogfood runs on AWS |
| `live_2026-12-01/paid/` | Paid Claude Haiku 5.5 runs: claim-reader eval and live attacks, 5 runs each, plus replays (summary in `docs/PAID_RESULTS.md`) |
| `live_2026-12-01/access_analyzer_checks.json` | Live formal check of three policies, 15 calls (`spikes/spike_aa/`) |
| `model_compare/` | The same attacks and claim tickets on Claude Opus 5.5, and the comparison (`comparison.json`) |
| `live_2026-12-01/spike_b/`, `spike_b2/` | AgentCore managed-harness runs (see `spikes/spike_b*/README.md`) |

Checks on these files: `tests/test_figures.py`, `tests/test_attacks.py`, `tests/test_corpus.py`,
`tests/test_validate_policies.py`, `tests/test_summarize_runs.py`.
