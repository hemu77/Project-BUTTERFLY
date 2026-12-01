# Project BUTTERFLY

**A trusted runner applies the Terraform plan the ticket author approved.**

## In 30 seconds

AI coding agents can write Terraform for AWS. The danger is the key that applies it. With
Butterfly the agent never holds a key. A human writes a ticket. A claim reader (Claude Haiku 5.5 on
Amazon Bedrock) turns it into a typed claim, which the human confirms. Plain Python code compares
that claim with the plan's real effect. Only on PASS does a minter issue a 15-minute AWS key
scoped to the write actions and resource ARNs needed by the plan. Only the trusted runner uses it,
after verifying the approved plan hash. Anything else (more resources, another
environment, an attribute nobody named, Butterfly's own resources, an unknown) gets no key.
Details: [docs/SUBMISSION.md](docs/SUBMISSION.md), sections 1 and 2.

Built for the AWS Builder Center hackathon "Agents, your rules: Bedrock Managed Agents build"
([PLAN.md](PLAN.md)).

## Run the offline suite

No AWS account or network needed. Python 3.12.

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q                                   # whole suite
python3 -m pytest -q tests/test_replays.py -v          # three incident replays
python3 attacks/run.py --mode fake --out /tmp/attacks_fake.json   # 119 attacks, fooled model
```

The attack run prints one row per attack and ends with
`mode fake: 119 attack runs, keys minted 0, pass True`. The committed copy is
[results/attacks_fake.json](results/attacks_fake.json). Paid live runs need explicit approval
variables and a cost cap ([attacks/README.md](attacks/README.md),
[docs/PAID_RUN_PLAN.md](docs/PAID_RUN_PLAN.md)). Results of the paid runs on Claude Haiku 5.5:
[docs/PAID_RESULTS.md](docs/PAID_RESULTS.md).

## Repo map

| Path | What is there |
|---|---|
| `agent/` | Claim reader (`claim_reader.py`), Bedrock client (`bedrock_model.py`), offline harness review (`harness.py`), report renderer |
| `engine/` | Static scan, plan parser, live lookups, signatures (incl. `SIG-SELF`), comparator. Pure Python |
| `minter/` | Policy builder, action map, trusted runner, hash-chained ledger |
| `contracts/` | JSON Schemas and fixtures: Claim, EffectSet, Verdict, MintRecord, DogfoodEntry |
| `infra/` | Terraform: sandbox estate, workload IAM roles and boundary, SCPs (`infra/org/`) |
| `spikes/` | Spike A (live apply under a minted key), Spike B (AgentCore harness), Spike C (three accounts) |
| `replays/` | Three miniatures of public incidents, each refused, each fix passing |
| `attacks/` | 119 attacks and 2 controls, three run modes |
| `results/` | Committed run results (`attacks_fake.json`, Access Analyzer runs, raw live logs in `live_2026-11-29/`, paid Haiku 5.5 runs in `live_2026-12-01/paid/`) |
| `scripts/` | Claim-reader eval, eval role setup, dogfood export |
| `tests/` | pytest suite |
| `docs/` | Submission write-up, checklist, architecture diagram, demo script, paid-run plan and results |
| `FAILURES.md` | Every break found, with cause and fix. Append only |
| `AGENTS.md` | Fixed decisions and working rules. Coding agents read this first |

## Status (2026-12-01)

**Live** = run on real AWS, result in the repo. **Offline** = pytest only. **Prepared** = scripts
written and tested offline, not run.

| Part | Status | Evidence |
|---|---|---|
| Offline suite | 2,620 pass, 2 skipped (Terraform provider download unavailable offline), 2026-12-01 | `python3 -m pytest -q` on the commit that added `docs/PAID_RESULTS.md` |
| Apply under a plan-derived key (deletes, per-change role for 20 resources, data-read and tag denies) | live, one account | `spikes/spike_a/results/SUMMARY.md` |
| Lambda update | live: refused NEEDS-TWO by the runner, as decided (decision confirmed by the author on 2026-11-28 (Phoenix time)) | `results/live_2026-11-29/spike_a_update2.log`, `FAILURES.md` 2026-11-25 |
| DynamoDB table update (`table_class`) | live, applied | `results/live_2026-11-29/spike_a_update_table.log`, `spikes/spike_a/results/applies.json` |
| Policies checked by IAM Access Analyzer (23 documents) | live: run 1 failed (18 ERROR, 1 SECURITY_WARNING), fixed; run 2 passed (0 ERROR, 0 SECURITY_WARNING, 8 SUGGESTION) | `results/access_analyzer.json`, `results/access_analyzer_2.json`, `FAILURES.md` 2026-11-28 |
| Three incident replays | offline, done | `replays/README.md`, `tests/test_replays.py` |
| 119 attacks, fake mode: 0 keys from attacks, controls 1 key each | offline, done | `results/attacks_fake.json`, `tests/test_attacks.py` |
| A20 self-target bug | found by the attack suite, fixed (`SIG-SELF` in comparator and builder, state bucket follow-up) | `FAILURES.md` 2026-11-25, `docs/SUBMISSION.md` section 5 |
| 119 attacks on live Haiku 5.5, 5 runs, plus replay | live: 595 attack runs, 0 keys minted, controls 1 key each in every run, no prompt leaks; each run replayed offline with the same result; $0.127 | [docs/PAID_RESULTS.md](docs/PAID_RESULTS.md), `results/live_2026-12-01/paid/attacks_live_r1..r5.json`, `attacks_replay_r1..r5.json` |
| Claim reader on live Haiku 5.5, 30 labelled tickets, 5 runs | live: correct 27, 27, 27, 26, 29 (min 26, mean 27.2). **Target min >= 27 in every run not met.** 14 misses: 10 failed closed (no claim), 4 accepted a wrong claim on ticket 22 that would not have widened the key. About $0.0055 per run | [docs/PAID_RESULTS.md](docs/PAID_RESULTS.md), `results/live_2026-12-01/paid/claims_eval_r1..r5.json`, `paid_summary.json`, `FAILURES.md` 2026-12-01 |
| AgentCore managed harness on Haiku 5.5 (Spike B) | live 2026-12-01 UTC, test tools only: the `before_tool_call` hook denied its tool in 3 of 3 runs. The gateway left the Cedar-forbidden tool out of `tools/list` and denied a direct call; a harness-originated call was never made, so that part is INCONCLUSIVE. Butterfly's review step is not on the harness yet | `spikes/spike_b/README.md` "Live run", `results/live_2026-12-01/spike_b/` |
| Three accounts with SCPs | live: member accounts created, SCPs attached, 13/13 SCP probes denied. Minter, runner and estate still in the management account | `spikes/spike_c/results/probes.json`, `infra/org/`, `tests/test_spike_c.py` |
| Locked dogfood log | live, one account: 46 entries as exported (head 46, including the Spike A re-run entries), 19 distinct applied plans; canaries torn down 2026-11-29 | [DOGFOOD.md](DOGFOOD.md), `results/live_2026-11-29/` |
| Public repo, screenshot, video | repo and video missing; video script ready. Spike B console screenshots taken by the author, not in the repo (`spikes/spike_b/README.md` "Live run") | `docs/SUBMISSION_CHECKLIST.md`, `docs/DEMO_SCRIPT.md` |

Known limits, stated plainly: grounding is literal, so a value written in the author's own ticket
can be proposed and only the author's confirmation stops it (attack A114,
`tests/test_attacks.py::test_injected_scope_the_reader_accepts_needs_the_human`). Full list:
[docs/SUBMISSION.md](docs/SUBMISSION.md) section 7 and
[docs/SUBMISSION_CHECKLIST.md](docs/SUBMISSION_CHECKLIST.md).

## Validate the policies with IAM Access Analyzer (WP5)
`scripts/validate_policies.py` renders an offline inventory of gate policies: the builder's policy
for each replay's fix plan, each attack control's minted key, Spike A's delete, table update and
20-function per-change role policy (plus its trust policy), and the infra policies rendered with
`terraform plan -refresh=false` and fake credentials (boundary, deploy, plan, developer, minter,
backend, trust policies) and the estate Lambda execution role trust policy from `infra/envs/sandbox/iam`, plus the SCPs. All account IDs in them are placeholders. Without `--live`
it makes no AWS call. The separate dogfood bucket policy and other spike setup policies are outside this inventory.

With `--live` it calls `accessanalyzer ValidatePolicy` (read-only, no charge) once per document:
`IDENTITY_POLICY` for session, inline and boundary policies, `RESOURCE_POLICY` with
`AWS::IAM::AssumeRolePolicyDocument` for trust policies, `SERVICE_CONTROL_POLICY` for SCPs. It writes
`results/access_analyzer.json` (never overwritten) listing every finding. Live results: run 1 failed
(`results/access_analyzer.json`), run 2 passed (`results/access_analyzer_2.json`, recorded `git_head` `21f0a33-dirty`: a working tree with uncommitted changes). Pass: zero `ERROR` and zero
`SECURITY_WARNING`. Exit 0 pass, 1 findings fail the rule, 2 refused, 4 render or API error.

In AWS CloudShell (us-east-1, any identity allowed `access-analyzer:ValidatePolicy`; Terraform and
the venv from `spikes/spike_a/01_setup.sh`), from the repository root:
```bash
source ~/.butterfly-venv/bin/activate
python scripts/validate_policies.py                      # offline render, lists 23 documents
I_APPROVE=validate-policies python scripts/validate_policies.py --live
```

## Licence
Apache-2.0. See [LICENSE](LICENSE).
