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
- [PAID_RESULTS.md](PAID_RESULTS.md): paid live runs on Claude Haiku 5.5 (claim reader and 595 attack runs)
- [FIGURES.md](FIGURES.md): every chart in [figures/](figures/), with its finding and source files
- [screenshots/](screenshots/): console and CloudShell screenshots of the live runs
- [../FAILURES.md](../FAILURES.md): every rule or test that broke, why, and the fix (append only)
- [../DOGFOOD.md](../DOGFOOD.md): exported locked log of real changes made through Butterfly
- [../results/README.md](../results/README.md): committed raw run results
- [../attacks/README.md](../attacks/README.md), [../replays/README.md](../replays/README.md), [../corpus/README.md](../corpus/README.md), [../spikes/README.md](../spikes/README.md): attacks, incident replays, corpus and live spikes

## Submission

- [SUBMISSION.md](SUBMISSION.md): the full write-up: rules, enforcement, adversarial prompts, a failed rule, limits and prior art
- [BUILDER_CENTER_ARTICLE.md](BUILDER_CENTER_ARTICLE.md): the paste-ready AWS Builder Center article

## Internal (author and reviewer process; kept for the record)

- [internal/PRESENTATION.md](internal/PRESENTATION.md): story arc, photo order and judge's path, for the author
- [internal/DEMO_SCRIPT.md](internal/DEMO_SCRIPT.md): demo video storyboard
- [internal/SUBMISSION_CHECKLIST.md](internal/SUBMISSION_CHECKLIST.md): submission requirements checked against the repo
- [internal/SUBMIT_STEPS.md](internal/SUBMIT_STEPS.md): the author's publishing steps on Builder Center
- [internal/PAID_RUN_PLAN.md](internal/PAID_RUN_PLAN.md): CloudShell run sheet for the paid runs
- [internal/PAID_RUN_RUNBOOK.md](internal/PAID_RUN_RUNBOOK.md): runbook for the first paid claim-reader run
- [internal/REVIEW_BRIEF_BEDROCK.md](internal/REVIEW_BRIEF_BEDROCK.md): reviewer brief for approving the first paid Bedrock run
- [internal/CODEX_REVIEW_BRIEF.md](internal/CODEX_REVIEW_BRIEF.md): reviewer brief for an independent code review
- [internal/CLAUDE_HANDOFF_BEDROCK.md](internal/CLAUDE_HANDOFF_BEDROCK.md): handoff notes for the paid claim-reader evaluation fixes
- [internal/CLAUDE_HANDOFF_OFFLINE_REVIEW.md](internal/CLAUDE_HANDOFF_OFFLINE_REVIEW.md): handoff notes for the offline review fixes
