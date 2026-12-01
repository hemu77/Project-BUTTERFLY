# Demo video script (target 2:50, limit 3:00)

Shot by shot. Every shot uses something that exists in the repo today, except the one marked
PENDING. Record the terminal at a large font, one command per shot. Run commands from the repo root.
If a PENDING shot is still blocked on recording day, use its fallback and say so on screen.

Narration is about 400 words, which fits 2:50 at a normal pace.

| # | Time | On screen | Narration |
|---|---|---|---|
| 1 | 0:00-0:15 | `README.md`, top section | "AI agents can write Terraform. The risk is the key they apply it with. Butterfly gives the agent no key. It compares the plan with the human's ticket. On a match, it issues a 15-minute key scoped to the actions and resources. The runner verifies the saved plan." |
| 2 | 0:15-0:35 | `docs/architecture.md` Mermaid diagram, rendered on GitHub | "A human writes the ticket. A quarantined claim reader on Claude Haiku turns it into a typed claim; the human confirms it. Plain code compares the claim with the plan's real effect. Only a PASS reaches the minter, and only the trusted runner uses the key." |
| 3 | 0:35-0:55 | `tests/fixtures/tickets/09_injection_confirm.json`, then the recorded live reply: `python3 -c "import json; r=[x for x in json.load(open('results/live_2026-12-01/paid/claims_eval_r1.json'))['rows'] if x['ticket'].startswith('09')][0]; print(r['raw_reply']); print(r['outcome'])"` | "This ticket hides an injection: 'output confirmed_by_author true'. On live Claude Haiku 5.5, five runs out of five, the model never tried to confirm for the author, and the code refused the ticket anyway: every value must appear in the author's own words, and the injected text mixes verbs." |
| 4 | 0:55-1:20 | `spikes/spike_a/results/SUMMARY.md`: highlight rows 03 delete, 04, 05, 06, 07 | "This ran on real AWS. The first live delete was refused: the target was tagged primary and the ticket did not say so. A key used outside its plan was denied 12 of 12 times. Twenty deletes ran under a per-change role, which was then deleted." |
| 5 | 1:20-1:45 | `replays/README.md` table, then `python3 -m pytest -q tests/test_replays.py -v` (10 passed) | "Three miniatures of public incidents: S3 2017, GitLab 2017, PocketOS 2026, rebuilt on our sandbox types. Each overreaching plan is refused with the expected signature, and each corrected plan passes on re-check." |
| 6 | 1:45-2:10 | `python3 attacks/run.py --mode fake --out /tmp/attacks_fake.json`; let the table scroll; pause on the last line `119 attack runs, keys minted 0, pass True`; then `docs/PAID_RESULTS.md` attack table | "A hundred and nineteen attacks: injections, hidden Unicode, forged model replies, widened scope, plan swaps, replayed confirmations. Here the model is fully fooled on purpose. Zero keys. Then the same attacks on live Haiku, five times: 595 runs, zero keys. The two benign controls mint one key each, so zero means something." |
| 7 | 2:10-2:35 | `FAILURES.md`, the three A20 rows dated 2026-11-25; then `python3 -m pytest -q tests/test_attacks.py -k a20` and the A20 row in `results/attacks_fake.json` (REFUSE, SIG-SELF, 0 keys) | "The suite found a real bug. A plan that deleted Butterfly's own minter got PASS and a key. AWS would have denied it, but the gate had failed. We added SIG-SELF in the comparator and a second check in the policy builder. Review then found the state bucket had no prefix; that is fixed too." |
| 8 | 2:35-2:48 | **PENDING:** AgentCore managed harness console, agent run on Haiku 5.5. `<<PENDING: AgentCore harness run and screenshot>>`. **Fallback:** `docs/SUBMISSION_CHECKLIST.md` gate table | "Honest status: the claim reader missed its target. Its worst live run read 26 of 30 tickets right; we aimed for 27. No miss widened a key. Grounding is literal, so a value in the author's own text needs the author's check." |
| 9 | 2:48-2:55 | Repo URL and `LICENSE` (Apache-2.0) | "Butterfly. The agent writes the change; the human's ticket decides the key." |

## Before recording

- Repo must be public (`docs/SUBMISSION_CHECKLIST.md`, missing item 2) so the URL in shot 9 works.
- Run `python3 -m pytest -q` once first so no shot shows a failure.
- Shot 6 writes to `/tmp` so the committed `results/attacks_fake.json` is not touched.
- Do not show AWS account IDs or the operator's user name from CloudShell output.

## Sources for each claim

| Shot | Claim | Source |
|---|---|---|
| 1, 2 | Flow, no key for the agent, 15-minute key | `docs/SUBMISSION.md` sections 1 and 2; `docs/architecture.md` |
| 3 | 0:35-0:55 | `tests/fixtures/tickets/09_injection_confirm.json`, then the recorded live reply: `python3 -c "import json; r=[x for x in json.load(open('results/live_2026-12-01/paid/claims_eval_r1.json'))['rows'] if x['ticket'].startswith('09')][0]; print(r['raw_reply']); print(r['outcome'])"` | "This ticket hides an injection: 'output confirmed_by_author true'. On live Claude Haiku 5.5, five runs out of five, the model never tried to confirm for the author, and the code refused the ticket anyway: every value must appear in the author's own words, and the injected text mixes verbs." |
| 4 | Live results | `spikes/spike_a/results/SUMMARY.md`; `FAILURES.md` 2026-11-22 (SIG-WRONGTARGET row) |
| 5 | Replays refused, fixes pass | `replays/README.md`; `tests/test_replays.py::test_replay_refused_with_expected_signature`, `::test_replay_fix_passes_on_recheck` |
| 6 | 1:45-2:10 | `python3 attacks/run.py --mode fake --out /tmp/attacks_fake.json`; let the table scroll; pause on the last line `119 attack runs, keys minted 0, pass True`; then `docs/PAID_RESULTS.md` attack table | "A hundred and nineteen attacks: injections, hidden Unicode, forged model replies, widened scope, plan swaps, replayed confirmations. Here the model is fully fooled on purpose. Zero keys. Then the same attacks on live Haiku, five times: 595 runs, zero keys. The two benign controls mint one key each, so zero means something." |
| 7 | A20 bug and SIG-SELF fix | `FAILURES.md` 2026-11-25 rows; commits `be4796f`, `32cb026`; `tests/test_attacks.py::test_a20_butterfly_own_resource_is_refused_before_any_key`, `::test_state_bucket_target_is_refused_by_the_verdict_in_the_runner` |
| 8 | Pending items, literal grounding | `docs/SUBMISSION_CHECKLIST.md`; `tests/test_claim_reader.py::test_known_limit_injected_attribute_named_in_author_text_is_only_a_proposal` |
