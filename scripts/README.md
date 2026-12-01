# scripts

Command-line tools around the gate. Offline by default; anything that calls AWS needs an explicit
`I_APPROVE=...` variable and, for paid calls, a USD cap.

| File | What it does | Tests |
|---|---|---|
| `eval_claims.py` | Scores the claim reader on the 30 labelled tickets (dry-run cost estimate by default; `--live` only inside the scoped session) | `tests/test_bedrock_model.py`, `tests/test_scoped_session.py` |
| `bedrock_eval_role.sh` | Creates, uses and deletes the scoped `butterfly-bedrock-eval` role for paid runs (CloudShell, us-east-1) | `tests/test_bedrock_eval_role.py` |
| `summarize_runs.py` | Repeat-run statistics over paid result files (offline) | `tests/test_summarize_runs.py` |
| `validate_policies.py` | Renders the gate's policy inventory; `--live` sends it to IAM Access Analyzer ValidatePolicy | `tests/test_validate_policies.py` |
| `export_dogfood.py` | Exports `DOGFOOD.md` from the Object Lock log, or re-verifies it offline (`--verify-file`) | `tests/test_dogfood.py`, `tests/test_ledger.py` |
| `make_figures.py` | Draws `docs/figures/` from committed results. Needs `matplotlib` (optional; `--check` does not) | `tests/test_figures.py` |
| `make_architecture_v2.py` | Draws `docs/architecture.svg`/`.png`. Optional `diagrams` package and `rsvg-convert` | none |

Run from the repo root, for example `python3 scripts/make_figures.py --check`.
