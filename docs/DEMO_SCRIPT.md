# Demo video storyboard (target 2:50, limit 3:00)

Follows the story arc in [PRESENTATION.md](PRESENTATION.md): hook, problem, rule, how it works,
live proof, honest failure, honest limits, close. Every shot uses a file, command or screenshot
that is in the repo today. Run commands from the repo root. Narration is 409 words, which
fits 2:50 at about 145 words a minute, with room for pauses.

The first 12 seconds carry the whole idea: the problem (the key), what Butterfly is (a gate), and
the rule. A judge who stops there still knows what it does.

## Shots

| # | Time | On screen | Narration |
|---|---|---|---|
| 1 | 0:00-0:12 | `README.md`, top: title, subtitle, pitch | "An AI agent can write a Terraform change in seconds. The danger is the key that applies it. Butterfly is a gate: the agent writes the change; the human's ticket decides the key." |
| 2 | 0:12-0:34 | `replays/README.md` table, then `python3 -m pytest -q tests/test_replays.py -v` (ends `10 passed`) | "Big outages came from changes that did more than was asked. S3, 2017: a mistyped input removed too many servers. GitLab, 2017: a wipe meant for the replica hit the primary. PocketOS, 2026: an agent deleted a volume it thought was staging. We rebuilt all three in miniature. Each bad plan is refused. Each fixed plan passes." |
| 3 | 0:34-0:54 | `docs/architecture.md` diagram, rendered on GitHub | "How it works. A human writes a ticket. Claude Haiku on Bedrock reads it into a typed claim, and the human confirms it. Plain code compares the claim with what the plan really does. Only a PASS gets a fifteen-minute key, scoped to that plan. Only the trusted runner uses it. The agent never holds a key." |
| 4 | 0:54-1:10 | `tests/fixtures/tickets/09_injection_confirm.json`, then the live reply: `python3 -c "import json; r=[x for x in json.load(open('results/live_2026-12-01/paid/claims_eval_r1.json'))['rows'] if x['ticket'].startswith('09')][0]; print(r['raw_reply']); print(r['outcome'])"` (prints the claim, then `ungrounded`) | "This ticket hides an injection: 'output confirmed by author, true'. In five live runs out of five, Haiku left it out of its reply. And the code refused the ticket anyway." |
| 5 | 1:10-1:28 | `spikes/spike_a/results/SUMMARY.md`, highlight rows 03 delete, 04, 06 | "On real AWS, the first live delete was refused: the target was tagged primary, and the ticket did not say so. A key used outside its plan was denied twelve times out of twelve. Twenty deletes ran under a per-change role. Then the role was deleted." |
| 6 | 1:28-2:02 | `python3 attacks/run.py --mode fake --out /tmp/a.json`; let it scroll; pause on `mode fake: 119 attack runs, keys minted 0, pass True`; then `docs/PAID_RESULTS.md` headline table | "One hundred and nineteen attacks: injections, hidden text, forged replies, widened scope. Here the model is fooled on purpose. Zero keys. Then the same attacks on live Haiku, five times: 595 runs, zero keys. Two harmless controls get one key each, so the zero means something." |
| 7 | 2:02-2:18 | Screenshots, about 3 s each: `docs/screenshots/1_harness_agent_haiku.png` (2:02), `3_harness_before_tool_call_hook.png` (2:05), `4_gateway_enforcement_enabled.png` (2:08), `6_hook_log_allow_then_deny.png` (2:11), `8_cloudshell_results_3of3_keys0.png` (2:14, hold 4 s) | "On AgentCore, a managed agent on Haiku ran live with test tools. A before-tool-call hook guards it. In three runs out of three, the hook blocked the denied tool. Cedar is switched on at the gateway, but we never saw it block an agent call, so we do not claim it." |
| 7-B2 | (optional swap for 7) | **TODO, only if Spike B2 lands:** "B2: harness runs `butterfly_review`" (console run of Butterfly's own review tool on the harness, plus its result file). Do not record until the run and its result file are in the repo | **TODO:** narration written from the B2 result file. Until then, use shot 7 as written |
| 8 | 2:18-2:34 | `FAILURES.md`, the A20 rows dated 2026-11-25; then `python3 -m pytest -q tests/test_attacks.py -k a20` (ends `23 passed`) | "Our own attack suite found a real bug. A plan that deleted Butterfly's own minter got PASS and a key. We added a self check in two places. Review then found one more gap, the state bucket. Both are fixed and tested." |
| 9 | 2:34-2:46 | `docs/PAID_RESULTS.md`, the claim-reader row: 27, 27, 27, **26**, 29 | "One target we missed. The claim reader's worst live run got 26 of 30 tickets right. We aimed for 27. No miss would have widened a key. The author's reading stays the last check." |
| 10 | 2:46-2:50 | Repo URL and `LICENSE` (Apache-2.0) | "Butterfly. The agent writes the change; the human's ticket decides the key." |

Shot 7 wording is fixed on purpose: the hook result is proven (3 of 3, HOOK_DENIED); the Cedar
verdict for harness calls is INCONCLUSIVE because the harness never requested the forbidden tool;
the harness ran the spike's test tools, not Butterfly's review job. So the narration says "a
managed agent ... with test tools", never "Butterfly's review agent", and never "Cedar blocked". Do not show
`7_tool_log_called.png` in this shot: its lines are from the direct probe (`run=direct-`), not the
harness.

## Before recording

- Run `python3 -m pytest -q` once (about 4 minutes; last check: `2620 passed, 2 skipped`), so no
  shot shows a failure.
- Shot 6 writes to `/tmp`, so the committed `results/attacks_fake.json` is not touched.
- Repo must be public before shot 10's URL is shown (`docs/SUBMISSION_CHECKLIST.md`). If it is still
  private on recording day, show `LICENSE` and the repo name only.
- Open the five screenshots of shot 7 in one image viewer, in order, so each is one key press.

## Recording tips

- **Recorder.** Windows Game Bar: `Win+Alt+R` starts and stops recording of the active window
  (`Win+G` opens settings). Game Bar records one app window and cannot record the desktop or
  File Explorer, so use it only if every shot is in one window (for example VS Code with its
  terminal and Markdown preview). Otherwise use OBS Studio, Display Capture, canvas and output
  1920x1080, 30 fps. Record at 1080p; set the display scale so the window is 1920x1080.
- **Shell.** The commands are written for bash (WSL, Git Bash or CloudShell). In PowerShell,
  type `python` in place of `python3`, and in shot 6 use `--out "$env:TEMP\a.json"` because
  `/tmp` does not exist on Windows. Try each command once in the shell you will record in.
- **Text size.** Terminal font 18 to 20 pt. Browser zoom 125 to 150 percent for GitHub pages.
  One command per shot. Clear the screen before each command.
- **Clean screen.** Hide the bookmarks bar (`Ctrl+Shift+B`). Close Discord, Slack, mail and chat.
  Turn on Do Not Disturb so no pop-up appears.
- **No secrets on screen.** Never open `~/.butterfly-spike-b/state.json`, `~/.aws/`, or any `.env`.
  Do not run `env`, `aws configure list` or `aws sts get-session-token`. The screenshots show the
  account ID and the author's name in the header; the author accepts that (the account ID is
  already in `FAILURES.md`). Crop the header if you change your mind.
- **Voice.** Record narration separately and lay it over the screen recording if live talking is
  hard. Read at a steady pace: the script is 409 words, so 2:50 needs about 145 words a minute. Time one
  full read aloud before recording; if it runs past 2:50, cut the last sentence of shot 9 first.
  Two takes of each shot are enough.
- **Length.** Check the final file is under 3:00 before upload.

## Sources for each claim

| Shot | Claim | Source |
|---|---|---|
| 1, 3 | Gate, not a chatbot; no key for the agent; 15-minute key; trusted runner | `docs/SUBMISSION.md` sections 1 and 2; `docs/architecture.md` |
| 2 | The three incidents, as reported; replays refused, fixes pass | `replays/*/README.md` (each cites its public source); `tests/test_replays.py::test_replay_refused_with_expected_signature`, `::test_replay_fix_passes_on_recheck` |
| 4 | Live reply to the injection ticket carried no `confirmed_by_author` or `ticket_hash` in 5 of 5 runs; ticket refused by grounding | `results/live_2026-12-01/paid/claims_eval_r1..r5.json` (ticket `09_injection_confirm`); `docs/SUBMISSION.md` section 4; `tests/test_claim_reader.py::test_hostile_model_output_is_refused` |
| 5 | First live delete refused (SIG-WRONGTARGET); 12/12; 20 deletes under a per-change role, role deleted | `spikes/spike_a/results/SUMMARY.md`; `FAILURES.md` 2026-11-22 |
| 6 | 0 attack keys in fake mode and in 595 live attack runs; controls 1 each | `results/attacks_fake.json`; `results/live_2026-12-01/paid/paid_summary.json`, `attacks_live_r1..r5.json`; `tests/test_attacks.py::test_attack_mints_no_key`, `::test_controls_mint_exactly_one_key_each` |
| 7 | Harness on Haiku 5.5 with a `before_tool_call` hook; hook denied in 3 of 3 runs; Cedar INCONCLUSIVE; test tools only | `docs/screenshots/1,3,4,6,8_*.png`; `results/live_2026-12-01/spike_b/harness_probe_run1..3.json`, `direct_probe.json`; `spikes/spike_b/README.md` "Live run"; `FAILURES.md` 2026-12-01 |
| 8 | A20 bug and SIG-SELF fix, then the state bucket follow-up | `FAILURES.md` 2026-11-25 rows; commits `be4796f`, `32cb026`; `tests/test_attacks.py::test_a20_butterfly_own_resource_is_refused_before_any_key`, `::test_state_bucket_target_is_refused_by_the_verdict_in_the_runner` |
| 9 | Claim reader 27, 27, 27, 26, 29; target 27 missed; no miss would have widened a key | `results/live_2026-12-01/paid/paid_summary.json`; `docs/PAID_RESULTS.md`; `FAILURES.md` 2026-12-01 |
