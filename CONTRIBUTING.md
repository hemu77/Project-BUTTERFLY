# Contributing

Butterfly is a research prototype. Issues and pull requests are welcome; keep changes small and
tested. Read [AGENTS.md](AGENTS.md) first: its fixed decisions are not changed without asking
the author.

## Run the tests

Python 3.12 or newer. No AWS account or network needed.

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
```

The suite includes the CLI tests, `tests/test_cli_examples.py`: they run `python3 -m butterfly check`
on every case in `examples/` and check that each folder still matches its source fixture. If you
change the engine, the CLI or an example, run them first: `python3 -m pytest -q tests/test_cli_examples.py`.
Example files are copied by `examples/build_examples.py`; do not edit them by hand.

Some tests run `terraform validate`. Install Terraform and point `TF_PLUGIN_CACHE_DIR` at a
directory with a cached AWS provider (CI uses Terraform 1.10.5; see `.github/workflows/tests.yml`);
without a provider and network those tests skip. Run the whole suite before you open a pull request,
not only your tests. Never weaken a test to make it pass.

Optional tools, not needed by the tests: `matplotlib` for `scripts/make_figures.py` (its one
rendering test skips without it), and `diagrams` plus `rsvg-convert` for
`scripts/make_architecture_v2.py`.

## Design rules (from AGENTS.md)

- Verdicts are computed by plain code. No model output may loosen a verdict.
- UNKNOWN is a refusal; every error path fails closed.
- Any changed attribute the ticket did not name is a refusal.
- Never add a mutating permission to make something work. Ask before anything that changes IAM,
  Organizations or billing, or deletes a resource.
- Write the acceptance tests first, then the code.

## FAILURES.md is append only

When a rule or test breaks, add a row to the end of the table in [FAILURES.md](FAILURES.md):
date, what broke, cause, fix (with the test that now covers it). Never edit or delete an earlier
row; if an entry turns out wrong, append a new row that corrects it. `DOGFOOD.md` is exported
from the locked log by `scripts/export_dogfood.py`; never edit it by hand.

## Commits and pull requests

- One logical change per commit. Subject line in the imperative or as `Area: what changed`
  (for example `Spike B2 live: record both runs`), under about 72 characters.
- Say in the body what was verified, with the test command and its result.
- Files under `results/` are evidence written by tools: do not hand-edit, rename or move them.
- No secrets, account IDs or credentials in commits.
