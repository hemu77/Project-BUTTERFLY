# Submission checklist

Checked against the repo at the commit that adds this file (branch `wp7/submission`), 2026-11-25.
Status: **done** (evidence in the repo), **partial** (some evidence, gap named), **missing**.
"Live" means a real AWS result recorded in the repo; "offline" means pytest only.

## Submission gate (PLAN.md; miss one and the entry is not judged)

| Gate item | Status | Evidence / what is left |
|---|---|---|
| Working agent on the AgentCore managed harness doing one defined job | **missing** | Job defined in `docs/SUBMISSION.md` section 1. Harness scripts prepared in `spikes/spike_b/` (offline tests `tests/test_spike_b.py`), never run; `spikes/spike_b/results/` is empty. Review step is offline only (`agent/harness.py`) |
| Plain-language rules: access, refusals, edge cases | done | `docs/SUBMISSION.md` section 2 |
| How each rule is enforced, with an architecture diagram | done | `docs/SUBMISSION.md` section 3; `docs/architecture.md` (Mermaid) |
| At least 5 adversarial prompts incl. 1 prompt injection, with goal and response | partial | 7 cases in `docs/SUBMISSION.md` section 4 from `tests/fixtures/tickets/` (09, 12, 13, 27, 28, 29, 30), responses tested offline in `tests/test_claim_reader.py`. Live Haiku 5.5 replies missing (`<<PENDING: live Haiku run>>`) |
| A rule that failed in testing and how it was fixed | done | `docs/SUBMISSION.md` section 5; `FAILURES.md` (2026-11-22 fail-open probe helper); fix tests in `tests/test_infra.py::test_spike_*`; `spikes/spike_a/results/SUMMARY.md` (07: 29/29 after fix) |
| Public repo (OSI licence) or demo link, plus a screenshot of the agent running | **missing** | `LICENSE` is Apache-2.0, but `hemu77/project-butterfly` is private (GitHub API, 2026-11-25). No screenshot. No demo video (WP8) |
| Original, not published before | done (author to confirm) | `docs/SUBMISSION.md` section 7; no claim of being first |
| Seven required headings match the official page | **missing** | Official page not found by web search; headings derived from PLAN.md. Author must check |

## Must tier (PLAN.md)

| Item | Status | Evidence / what is left |
|---|---|---|
| Deletes and updates | partial | Deletes live: Spike A 03 and 06 (`spikes/spike_a/results/SUMMARY.md`). Updates offline: `tests/test_exact_claims.py`, `tests/test_runner.py::test_exact_update_values_can_pass`. Live Lambda update got 403 on `lambda:GetFunction`; human decision open (`FAILURES.md`) |
| Ticket provenance | partial | Ticket hash: `agent/claim_reader.py`, `tests/test_claim_reader.py::test_ticket_hash_binds_exact_title_and_body`. Confirm adapter checks author, requesters group and revision: `minter/runner.py`, `tests/test_runner.py` (offline double). Missing: real ticket service, requesters group, agent identity without ticket write |
| Attribute allow-list | done (offline) | `engine/attributes.py`, `tests/test_attributes.py`, `tests/test_exact_claims.py`, `tests/test_decision_integration.py::test_prop_pass_never_on_unnamed_attribute_full_paths` |
| Per-plan read policy | partial | `minter/policy.py`, `minter/action_map.py`, `tests/test_policy.py`; live Spike A 04 (12/12) and 05 (26/26). Missing: IAM Access Analyzer validation of builder output per replay (WP5) |
| Per-change role path for 11 to 40 resources | partial | Live: Spike A 06, 20 deletes, role deleted. Offline: `tests/test_decision_integration.py::test_25_deletes_one_group_above_floor_per_change_role`, `::test_41_deletes_refused`. Missing: alarms on roles older than 20 minutes and trust changes (WP2), live 25-resource run (WP5) |
| Minter with organisation-level denies across three accounts | **missing** | SCPs `infra/org/scp_*.json`, scripts `spikes/spike_c/`, tests `tests/test_spike_c.py`. Not run: no member accounts, no live probe results |
| Signed releases with two reviewers | **missing** | No signed commits or release process in the repo |
| Locked dogfooding log | **missing (runnable)** | Bucket Terraform `infra/modules/dogfood_log` (Object Lock GOVERNANCE), runner writes one entry per authorize outcome (`minter/runner.py`, `spikes/spike_a/gate.py --dogfood`), 15 apply + 4 refusal changes in `spikes/dogfood/` (offline-tested in `tests/test_dogfood.py`). Not yet run live: no bucket, no `DOGFOOD.md`, 0 of 15+ entries, no `Dogfood-Head` anchor |
| Three replays | done (offline) | `replays/README.md`, `tests/test_replays.py` (each refused with its expected signature by the real engine; each fix passes on re-check; lookup inputs are offline fixtures in `replays/*/estate.json`) |
| 26 attacks on Haiku 5.5 (78 runs, three modes) | **missing** | `attacks/README.md` is a placeholder. 30 labelled tickets with hostile replies exist offline (`tests/fixtures/tickets/`) |
| Evidence checks (Examples 5 and 6) | partial | Example 5: `tests/test_decision_integration.py::test_ex5_agent_finding_refuses_otherwise_passing_change`, `::test_complete_qualifier_evidence_decides_without_model_findings`. Example 6: no test found. WP7 "10+ evidence cases with varied words" and ablation missing |
| One platform engineer's quoted reaction (role, team size, main reservation) | **missing** | None in the repo |

## Other items the write-up depends on

| Item | Status | Evidence / what is left |
|---|---|---|
| Live claim-reader eval on Haiku 5.5 (WP6: 27/30, under $0.02) | **missing** | `scripts/eval_claims.py`, `docs/PAID_RUN_RUNBOOK.md`; no `results/claims_*.json` |
| Spike B answer: does Gateway Cedar apply to harness calls | **missing** | `spikes/spike_b/README.md`; not run |
| Spike A teardown | **missing** | Step 99 not run (`spikes/spike_a/results/SUMMARY.md`) |
| Modelled corpus (25+ changes) | **missing** | `corpus/README.md` placeholder |
| Screenshots and video under 3 minutes | **missing** | none |
| "Why the builder cares" line | **missing** | `<<TODO author>>` in `docs/SUBMISSION.md` first paragraph |

## Missing items, in one list

1. AgentCore harness agent running (Spike B run) and a screenshot of it
2. Repo made public; demo video under 3 minutes
3. Official hackathon headings checked against the real page
4. Live Haiku 5.5 results for the claim reader and the adversarial prompts
5. Three-account Organization with SCPs live (Spike C)
6. Signed releases with two reviewers
7. Locked dogfood log live with 15+ real entries and `DOGFOOD.md`
8. 26 attacks x 3 modes on Haiku 5.5
9. Evidence check Example 6 (and the WP7 evidence cases and ablation)
10. Platform engineer's quoted reaction
11. Decision on Lambda updates (GetFunction 403); IAM Access Analyzer validation; per-change role alarms
12. Author's "why I care" line
