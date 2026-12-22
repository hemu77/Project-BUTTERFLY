# Documentation index

Every document in the repo, grouped by what you want to do. Paths are relative to this folder.

## Start here

- [../README.md](../README.md): what Butterfly is, the proof table, a 60-second offline demo and the repo map
- [GETTING_STARTED.md](GETTING_STARTED.md): install and run the offline checks step by step
- [USING_BUTTERFLY.md](USING_BUTTERFLY.md): how a ticket and a plan go through the gate
- [FAQ.md](FAQ.md): short answers to common questions
- [../examples/README.md](../examples/README.md): five ready-to-run cases for the offline CLI, `python3 -m butterfly check` (code in `../butterfly/`), and how to check your own ticket and plan

## How it works

- [architecture.md](architecture.md): accounts, components and where each one runs today ([architecture.svg](architecture.svg), text version [architecture.mmd](architecture.mmd))
- [../AGENTS.md](../AGENTS.md): fixed design decisions and working rules
- [../PLAN.md](../PLAN.md): the build plan, work packages and spikes
- Component READMEs: [engine](../engine/README.md), [minter](../minter/README.md), [agent](../agent/README.md), [contracts](../contracts/README.md), [infra](../infra/README.md), [scripts](../scripts/README.md)

## Evidence and results

- [STATUS.md](STATUS.md): the detailed status of every part, with its evidence
- [COMMIT_MAP.md](COMMIT_MAP.md): old and new commit IDs, after private values were removed from the history on 2026-12-22
- [PAID_RESULTS.md](PAID_RESULTS.md): paid live runs on Claude Haiku 5.5 (claim reader and 595 attack runs)
- [FIGURES.md](FIGURES.md): every chart in [figures/](figures/), with its finding and source files
- [screenshots/](screenshots/): console and CloudShell screenshots of the live runs
- [../FAILURES.md](../FAILURES.md): every rule or test that broke, why, and the fix (append only)
- [../DOGFOOD.md](../DOGFOOD.md): exported locked log of real changes made through Butterfly
- [../results/README.md](../results/README.md): committed raw run results
- [../attacks/README.md](../attacks/README.md), [../replays/README.md](../replays/README.md), [../corpus/README.md](../corpus/README.md), [../spikes/README.md](../spikes/README.md): attacks, incident replays, corpus and live spikes

## Submission

- [SUBMISSION.md](SUBMISSION.md): the full write-up: rules, enforcement, adversarial prompts, a failed rule, limits and prior art
- [BUILDER_CENTER_ARTICLE.md](BUILDER_CENTER_ARTICLE.md): the article submitted to AWS Builder Center

## Run plans for the paid tests

- [internal/PAID_RUN_PLAN.md](internal/PAID_RUN_PLAN.md): CloudShell run sheet for the paid runs
- [internal/PAID_RUN_RUNBOOK.md](internal/PAID_RUN_RUNBOOK.md): runbook for the first paid claim-reader run
- [internal/MODEL_COMPARE_PLAN.md](internal/MODEL_COMPARE_PLAN.md): plan for the Haiku 5.5 and Opus 5.5 comparison

The author's submission steps, storyboard and review briefs were removed from the main branch after
the hackathon. They remain in [the judged version, `458d794`](https://github.com/hemu77/Project-BUTTERFLY/tree/458d7941add6715c135abf5a8b645a0c921d597f/docs/internal).
