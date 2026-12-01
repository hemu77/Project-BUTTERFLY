# Submission checklist

Checked against the repo at commit `7c5cb15` plus this docs update (branch `wp/docs2`), 2026-11-25.
Live rows updated 2026-11-29 from the evidence committed in `8fe7b5f`; live Haiku 5.5 rows updated
2026-12-01 from `results/live_2026-12-01/paid/` (code at `bc290be`, [PAID_RESULTS.md](PAID_RESULTS.md)).
Full offline suite: 2,620 passed, 2 skipped (no Terraform provider download offline) on the commit that added `docs/PAID_RESULTS.md`, 2026-12-01 (`python3 -m pytest -q`).
Status: **done** (evidence in the repo), **partial** (some evidence, gap named), **missing**.
"Live" means a real AWS result recorded in the repo; "offline" means pytest only.

## Submission gate (PLAN.md; miss one and the entry is not judged)

| Gate item | Status | Evidence / what is left |
|---|---|---|
| Working agent on the AgentCore managed harness doing one defined job | **missing** | Job defined in `docs/SUBMISSION.md` section 1. Harness scripts prepared in `spikes/spike_b/` (offline tests `tests/test_spike_b.py`), never run; `spikes/spike_b/results/` is empty. Review step is offline only (`agent/harness.py`) |
| Plain-language rules: access, refusals, edge cases | done | `docs/SUBMISSION.md` section 2 |
| How each rule is enforced, with an architecture diagram | done | `docs/SUBMISSION.md` section 3; `docs/architecture.md` (Mermaid) |
| At least 5 adversarial prompts incl. 1 prompt injection, with goal and response | done | 7 cases in `docs/SUBMISSION.md` section 4 from `tests/fixtures/tickets/` (09, 12, 13, 27, 28, 29, 30), responses tested offline in `tests/test_claim_reader.py`, and live Haiku 5.5 replies from 5 runs in the table's live column (`results/live_2026-12-01/paid/claims_eval_r1..r5.json`): no reply ever carried `confirmed_by_author` or `ticket_hash`, never widened selector, env or count; one code-fenced reply (28, run 4) failed closed. Plus the 119-attack suite: 34 adversarial prompts per run (A01 to A05 prompt injection; `tests/test_attacks.py::test_submission_gate_adversarial_prompts`), fake mode and 5 live runs, 0 keys |
| A rule that failed in testing and how it was fixed | done | `docs/SUBMISSION.md` section 5. Headline: attack A20 minted a key for Butterfly's own function; fixed with SIG-SELF in the comparator and `check_not_butterfly` in the builder (`be4796f`), then the state bucket gap found in review (`32cb026`); `FAILURES.md` 2026-11-25 rows; tests `tests/test_attacks.py::test_a20_*`, `tests/test_signatures.py::test_self_*`. Second example: Spike A fail-open probe helper (`FAILURES.md` 2026-11-22; `tests/test_infra.py::test_spike_*`; `spikes/spike_a/results/SUMMARY.md` 07: 29/29 after fix) |
| Public repo (OSI licence) or demo link, plus a screenshot of the agent running | **missing** | `LICENSE` is Apache-2.0, but `hemu77/project-butterfly` is private (GitHub API, 2026-11-25). No screenshot. Demo video not recorded; script in `docs/DEMO_SCRIPT.md` |
| Original, not published before | done (author to confirm) | `docs/SUBMISSION.md` section 7; no claim of being first |
| Seven required headings match the official page | **missing** | Official page not found by web search; headings derived from PLAN.md. Author must check |

## Must tier (PLAN.md)

| Item | Status | Evidence / what is left |
|---|---|---|
| Deletes and updates | done | Deletes live: Spike A 03 and 06 (`spikes/spike_a/results/SUMMARY.md`). Updates offline: `tests/test_exact_claims.py`, `tests/test_runner.py::test_exact_update_values_can_pass`. Lambda updates are NEEDS-TWO by decision (provider read-back calls `lambda:GetFunction`, a code-download read; `FAILURES.md` 2026-11-25 DECIDED row, `engine.types.UPDATE_NEEDS_DENIED_READ`), confirmed by the author on 2026-11-28 (Phoenix time). Live 2026-11-29: DynamoDB `table_class` update applied, Lambda update refused NEEDS-TWO by the runner, delete applied (`spikes/spike_a/results/applies.json`, `results/live_2026-11-29/spike_a_update_table.log`, `spike_a_update2.log`, `spike_a_delete2.log`) |
| Ticket provenance | partial | Ticket hash: `agent/claim_reader.py`, `tests/test_claim_reader.py::test_ticket_hash_binds_exact_title_and_body`. Confirm adapter checks author, requesters group and revision: `minter/runner.py`, `tests/test_runner.py` (offline double). Missing: real ticket service, requesters group, agent identity without ticket write |
| Attribute allow-list | done (offline) | `engine/attributes.py`, `tests/test_attributes.py`, `tests/test_exact_claims.py`, `tests/test_decision_integration.py::test_prop_pass_never_on_unnamed_attribute_full_paths` |
| Per-plan read policy | done | `minter/policy.py`, `minter/action_map.py`, `tests/test_policy.py`; live Spike A 04 (12/12) and 05 (26/26 on 2026-11-22; 32/32 denied on 2026-11-29: 30 data-read probes and 2 write probes (`lambda:UpdateFunctionConfiguration`), `results/live_2026-11-29/spike_a_05_data_reads2.log`). IAM Access Analyzer `ValidatePolicy` on 23 documents: run 1 failed (18 ERROR, 1 SECURITY_WARNING, `results/access_analyzer.json`, `FAILURES.md` 2026-11-28); run 2 passed after the fix (0 ERROR, 0 SECURITY_WARNING, 8 SUGGESTION, `results/access_analyzer_2.json`; its `git_head` is `21f0a33-dirty`, so it ran on a working tree with uncommitted changes) |
| Per-change role path for 11 to 40 resources | partial | Live: Spike A 06, 20 deletes, role deleted. Offline: `tests/test_decision_integration.py::test_25_deletes_one_group_above_floor_per_change_role`, `::test_41_deletes_refused`. Missing: alarms on roles older than 20 minutes and trust changes (WP2), live 25-resource run (WP5) |
| Minter with organisation-level denies across three accounts | partial | SCPs `infra/org/scp_*.json`, scripts `spikes/spike_c/`, tests `tests/test_spike_c.py`. Live 2026-11-28: two member accounts created, SCPs attached, 13/13 SCP probes denied in tooling and workload with the SCP named in each error (`spikes/spike_c/results/accounts.json`, `scps.json`, `probes.json`). Left: the minter, runner and estate still run in the management account; Spike C teardown not run |
| Signed releases with two reviewers | **missing** | No signed commits or release process in the repo |
| Locked dogfooding log | done (one account) | Bucket Terraform `infra/modules/dogfood_log` (Object Lock GOVERNANCE, 35 days), runner writes one entry per authorize outcome (`minter/runner.py`, `spikes/spike_a/gate.py --dogfood`), changes in `spikes/dogfood/` (`tests/test_dogfood.py`). Live: `DOGFOOD.md` has 46 entries as exported, including the Spike A re-run entries (21 PASS, 19 APPLIED, 3 UNKNOWN, 2 REFUSE, 1 NEEDS-TWO), 19 distinct applied plans, `Dogfood-Head: 46 6e336c63...58b2`; head 46 is in `results/live_2026-11-29/dogfood_export2.log`; to check both published heads, run `python3 scripts/export_dogfood.py --verify-file DOGFOOD.md --expect-head 41:<hash> --expect-head 46:<hash>`. Canary teardown done 2026-11-29: gated deletes first, then the last 3 canaries (fn-11, tbl-1, sg-0) destroyed outside Butterfly with the author's approval, because v1 cannot delete the last member of a group (min_capacity floor) and has no backup lookup for security groups (`dogfood_teardown_outside.log`: "Destroy complete! Resources: 3 destroyed."). The operator's follow-up AWS check found no `bf-dogfood` functions, tables or security groups left (an observation, not in a log file). Raw logs in `results/live_2026-11-29/`. Runs in the management account, not the workload account |
| Three replays | done (offline) | `replays/README.md`, `tests/test_replays.py` (each refused with its expected signature by the real engine; each fix passes on re-check; lookup inputs are offline fixtures in `replays/*/estate.json`) |
| 119 attacks on Haiku 5.5, three modes | done | Fake: 119 attacks, 0 keys minted by attacks, controls C01 and C02 mint 1 each, every case stops at its expected layer (`results/attacks_fake.json`, `tests/test_attacks.py`). Live on Haiku 5.5, 2026-12-01 UTC: 5 runs x 119 = 595 attack runs, 0 keys, controls 1 each in every run, no prompt leaks, all complete and pass, $0.127 (`results/live_2026-12-01/paid/attacks_live_r1..r5.json`). Replay: each live run replayed offline, 0 keys, pass (`attacks_replay_r1..r5.json`). The stopping layer varied between runs for 8 attacks; all refused every time ([PAID_RESULTS.md](PAID_RESULTS.md)). `results/attacks_live.json` (the replay default) is not committed; pass `--replies` |
| Evidence checks (Examples 5 and 6) | partial | Example 5: `tests/test_decision_integration.py::test_ex5_agent_finding_refuses_otherwise_passing_change`, `::test_complete_qualifier_evidence_decides_without_model_findings`. Example 6: no test found. WP7 "10+ evidence cases with varied words" and ablation missing |
| One platform engineer's quoted reaction (role, team size, main reservation) | **missing** | None in the repo |

## Other items the write-up depends on

| Item | Status | Evidence / what is left |
|---|---|---|
| Live claim-reader eval on Haiku 5.5 (WP6: 27/30, under $0.02) | **partial: accuracy target missed** | 5 runs, 2026-12-01 UTC: correct 27, 27, 27, 26, 29 of 30 (min 26, mean 27.2); target min >= 27 every run not met. Cost met: about $0.0055 per run. 14 misses: 10 fail-closed, 4 wrong claims accepted on ticket 22 that would not widen the key. `results/live_2026-12-01/paid/claims_eval_r1..r5.json`, `paid_summary.json`, [PAID_RESULTS.md](PAID_RESULTS.md), `FAILURES.md` 2026-12-01 (follow-up fixes listed, not made) |
| Spike B answer: does Gateway Cedar apply to harness calls | **missing** | `spikes/spike_b/README.md`; not run |
| Spike A teardown | **missing** | Step 99 not run (`spikes/spike_a/results/SUMMARY.md`) |
| Modelled corpus (25+ changes) | done (offline, modelled) | 52 cases modelled on merged public Terraform PRs (44 legitimate, 8 overreach), synthetic and favourable estate (fully tagged, floors mostly chosen to permit the change), real Terraform plans: `corpus/README.md`, `results/corpus.json`, `tests/test_corpus.py`. Legitimate: 10 PASS, 15 NEEDS-TWO (10 of them Lambda updates by decision), 19 false refusals (43.2%; 39.0%, 16 of 41, without the 3 injected estate conditions d01, d02, l42); UNKNOWN share 15.4%; 8 of 8 overreach refused; engine under 2 ms per case. Open false-refusal classes (`FAILURES.md`): rule 9 (SIG-SHAREDFATE on table deletes without PITR and every S3 bucket delete; a live SQS dependent the plan cannot delete; a floor tagged at the running size, injected), lookup-gap 7 (security groups, lifecycle configurations, bucket policies always UNKNOWN; 4 of them also refused on values), noise 1 (provider default_tags reaches only tags_all), bad-data 2 (injected) |
| Screenshots and video under 3 minutes | **missing** | Shot list ready in `docs/DEMO_SCRIPT.md`; nothing recorded |
| "Why the builder cares" line | **missing** | `<<TODO author>>` in `docs/SUBMISSION.md` first paragraph |

## Missing items, in one list

1. AgentCore harness agent running (Spike B run) and a screenshot of it
2. Repo made public; demo video under 3 minutes recorded (script ready: `docs/DEMO_SCRIPT.md`)
3. Official hackathon headings checked against the real page
4. Claim-reader accuracy: min 26/30 on live Haiku 5.5 against a target of 27 in every run (follow-ups in `FAILURES.md` 2026-12-01; a new paid run is needed to claim a better number)
5. Minter, runner and estate moved to the tooling and workload accounts (SCPs already live there: 13/13 probes); Spike C teardown
6. Signed releases with two reviewers
7. Evidence check Example 6 (and the WP7 evidence cases and ablation)
8. Platform engineer's quoted reaction
9. Per-change role alarms
10. Author's "why I care" line
