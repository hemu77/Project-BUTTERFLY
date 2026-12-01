# How to present Butterfly

This page is for the author. It says what Butterfly is in one breath, the order to tell the story,
which picture goes where, and what a judge should click. Every number here comes from a file in
the repo; the source is named next to it or in the table at the end.

## Is it a chatbot?

No. Nobody chats with Butterfly. It is a **gate** that sits between an AI coding agent and AWS.

- A human writes a ticket: "Delete the 2 Lambda functions in group billing in prod."
- An AI agent writes the Terraform.
- Butterfly reads the ticket into a typed claim (the human confirms it), works out what the plan
  really does, and compares the two with plain code.
- Only on PASS does it issue a 15-minute AWS key for the plan's write actions and resource ARNs,
  and only a trusted runner uses that key. The agent never holds a key.

There is a model inside it, but the model is kept small and boxed in. Claude Haiku 5.5 on Bedrock
reads the ticket's title and body and proposes a claim. It never confirms anything and never
decides PASS (`docs/SUBMISSION.md` section 1).

The managed agent on AgentCore is a reviewer with tools, not a chat window. Its job is to review
a plan: it calls Butterfly's review tool, `butterfly_review`, and reports the verdict. It cannot
mint keys, and a `before_tool_call` hook decides which tools it may use. It ran this job live on
2026-12-01 UTC (Spike B2): 4 of 4 cases right, `mint_key` never called. Say plainly what that run
did not show: the agent never asked for `mint_key`, so the hook had nothing to block (the hook's
block is Spike B's, with test tools), and the claim reader inside the tool used recorded replies.

Judges meet Butterfly three ways, in this order:

1. **The 3-minute video.** Most judges see this first. Storyboard: [DEMO_SCRIPT.md](DEMO_SCRIPT.md).
2. **The README.** It is the landing page: pitch, proof numbers, one screenshot, how to run it.
3. **The repo.** For judges who want to check: the write-up, the evidence files, the tests.

## One sentence

> The agent writes the change; the human's ticket decides the key.

Use it at the start and at the end of the video, as the README subtitle, and as the first line of
the LinkedIn post.

## The story arc

| # | Beat | What to say (short) | What to show | Source |
|---|---|---|---|---|
| 1 | Hook | "An AI agent can write a Terraform change in seconds. The danger is the key that applies it." Then the rule line, inside the first 12 seconds. | README top | `README.md` |
| 2 | Problem | "Big outages came from changes that did more than the person asked." S3 2017: a mistyped input removed more servers than meant. GitLab 2017: a wipe meant for the replica ran on the primary. PocketOS 2026: an agent deleted a volume it thought was staging, and it held production data. | `replays/README.md` table | `replays/*/README.md` (each cites its public source) |
| 3 | The rule | "The agent writes the change. The human's ticket decides the key." | one line on screen | `docs/SUBMISSION.md` section 2 |
| 4 | How it works | Ticket, claim reader, human confirms, plain-code compare, PASS only, 15-minute key, trusted runner | `docs/architecture.md` diagram | `docs/architecture.md` |
| 5 | Proof, live | Real AWS: the first live delete was refused (wrong target), a key used outside its plan was denied 12/12, 32/32 data-access probes denied (30 reads, 2 writes), 20 deletes ran under a per-change role. 119 attacks on live Haiku 5.5, 5 runs: 595 attack runs, 0 keys; the 2 harmless controls got 1 key each. Claim reader: 5 live runs. AgentCore harness: the managed agent ran Butterfly's review, 4 of 4 cases, `mint_key` never called (Spike B2); with test tools, the hook blocked the denied tool in 3 of 3 runs (Spike B). | Spike A summary, attack run, harness screenshots | `spikes/spike_a/results/SUMMARY.md`, `results/live_2026-12-01/paid/paid_summary.json`, `results/live_2026-12-01/spike_b2/run_20261201T051133Z.json`, `results/live_2026-12-01/spike_b/harness_probe_run1..3.json`, `docs/screenshots/` |
| 6 | Honest failure | "Our own attack suite found a real bug." Attack A20: a plan that deleted Butterfly's own minter got PASS and a key. Fixed with `SIG-SELF` in two places; review then found the state bucket gap, fixed too. | `FAILURES.md` 2026-11-25 rows, A20 test | `docs/SUBMISSION.md` section 5 |
| 7 | Honest limits | Claim reader target missed: worst live run 26/30, target was 27. No miss would have widened a key. Grounding is literal, so the author's reading is the last check. The B2 agent never asked for `mint_key`, so B2 did not test the hook; Cedar verdict for harness calls is INCONCLUSIVE. | `docs/PAID_RESULTS.md` headline table | `docs/PAID_RESULTS.md`, `docs/SUBMISSION.md` section 7 |
| 8 | Close | "Butterfly. The agent writes the change; the human's ticket decides the key." | repo URL, `LICENSE` | `LICENSE` (Apache-2.0) |

Two things to avoid: do not say Butterfly would have stopped those real outages (the replays are
miniatures on our own sandbox types), and do not say it is the first tool of its kind
(`docs/SUBMISSION.md` section 7).

## Photo order

The nine screenshots are in [screenshots/](../screenshots/). They were taken by the author on
2026-12-01 UTC: `1` to `8` after Spike B's three harness runs and before teardown, `9` after
Spike B2's second run. Each header shows the
account ID and the author's name (the account ID is already in `FAILURES.md`; the author accepts
both being visible).

| Order | File | Video (time) | README | Submission form | LinkedIn | Caption (one line) |
|---|---|---|---|---|---|---|
| 1 | [1_harness_agent_haiku.png](../screenshots/1_harness_agent_haiku.png) | 2:02, 3 s | no | yes (1st) | carousel 1 | The managed agent on AgentCore, Active, running Claude Haiku 5.5 through the Converse API. |
| 2 | [2_harness_tool_gateway.png](../screenshots/2_harness_tool_gateway.png) | not shown | no | no | no | Its only tool is a Gateway (`bfgw`). |
| 3 | [3_harness_before_tool_call_hook.png](../screenshots/3_harness_before_tool_call_hook.png) | not shown | no | no | no | A "Before tool call" hook (a Lambda) checks every tool call first. |
| 4 | [4_gateway_enforcement_enabled.png](../screenshots/4_gateway_enforcement_enabled.png) | not shown | no | no | no | The gateway's Cedar policy engine is set to "Enforcement enabled". |
| 5 | [5_policy_allowed5_denied1.png](../screenshots/5_policy_allowed5_denied1.png) | not shown | no | no | no | The gateway's policy engine counters: 5 calls allowed, 1 denied. The console does not say which call was denied. Evidence only. |
| 6 | [6_hook_log_allow_then_deny.png](../screenshots/6_hook_log_allow_then_deny.png) | 2:12, 3 s | no | no | no | The log of the harness's before-tool-call hook: allow, then deny. |
| 7 | [7_tool_log_called.png](../screenshots/7_tool_log_called.png) | not shown | no | no | no | Tool log from the direct probe (`run=direct-`), not the harness. Keep it as evidence only. |
| 8 | [8_cloudshell_results_3of3_keys0.png](../screenshots/8_cloudshell_results_3of3_keys0.png) | 2:15, 3 s | yes (inline) | yes (3rd) | carousel 3 | Three harness runs, each HOOK_DENIED; claim reader 26 to 29 of 30; `keys minted 0`. |
| 9 | [9_spike_b2_pass_4of4.png](../screenshots/9_spike_b2_pass_4of4.png) | 2:05, 7 s | no | yes (2nd) | carousel 2 | Butterfly's review job on the managed agent: C01 PASS, A20 REFUSE, I01 REFUSE, `mint_key` executions 0, OVERALL PASS (4/4 cases). |

Why this order in the video: show the agent (1), then the agent doing Butterfly's job (9), then
the proof that the hook fires (6, from Spike B), then Spike B's numbers (8). `3` and `4` stay as
evidence of the set-up. Screenshot 7 shows direct-probe calls,
so it is never shown as "the harness ran a tool".

Caption rules: say "test tools" whenever a Spike B screenshot (`1` to `8`) is shown on its own.
Never caption `9` as "the hook blocked mint_key": its own text says no hook denial was seen. Never caption
5 as "Cedar blocked the agent": the 1 denied call is most likely the direct probe's call, and the
Cedar verdict for harness calls is INCONCLUSIVE (`spikes/spike_b/README.md` "Live run"). For that
reason 5 is not on the submission form or in the LinkedIn carousel: next to a picture of the
agent, "1 denied" reads as "Cedar blocked the agent". Screenshot 6 shows the block we did prove.

### Charts: where each appears

The analysis charts are in [figures/](../figures/); each has a one-line finding and its exact sources
in [FIGURES.md](../FIGURES.md). Regenerate with `python3 scripts/make_figures.py`. They come after the
console screenshots: the screenshots show it ran, the charts show what the runs add up to.

| Order | File | Video (time) | README | Submission form | LinkedIn | Caption (one line) |
|---|---|---|---|---|---|---|
| C1 | [fig0_dashboard.png](../figures/fig0_dashboard.png) | end of beat 5, 4 s | yes (Results at a glance) | yes (4th) | carousel 4 (or the single image if you post one) | Results at a glance: 0 keys in 595 live attack runs; claim reader target missed once. |
| C2 | [fig2_zero_keys_595_runs.png](../figures/fig2_zero_keys_595_runs.png) | beat 5, 3 s | no | yes (5th) | carousel 5 | 595 live attack runs, 0 keys; the 2 harmless controls got their key every time. |
| C3 | [fig1_defense_in_depth.png](../figures/fig1_defense_in_depth.png) | beat 4/5, 3 s | no | yes (5th) | no | Which layer stopped each attack: no single layer carries the defence. |
| C4 | [fig5_live_aws_checks.png](../figures/fig5_live_aws_checks.png) | beat 5, 3 s | no | no | no | Real AWS: 133 of 133 live checks as designed. |
| C5 | [fig4_claim_reader_live.png](../figures/fig4_claim_reader_live.png) | beat 7, 4 s | no | yes (6th) | no | Claim reader 27, 27, 27, 26, 29 of 30: target missed once; no miss widened a key. |
| C6 | [fig6_corpus_verdicts.png](../figures/fig6_corpus_verdicts.png) | beat 7, 3 s | no | no | no | Overreach refused 8 of 8; 19 of 44 safe changes refused too. |
| C7 | [fig8_agentcore_harness.png](../figures/fig8_agentcore_harness.png) | after screenshot 6, 3 s | no | no | no | Hook blocked the denied tool 3 of 3 (test tools); Cedar inconclusive. |
| - | `fig3`, `fig7` | not shown | no | no | no | Evidence for questions: stop-layer variation; cost and engine latency. |

Caption rules for charts: keep the honest half in the caption whenever the chart shows it
(target missed once; Cedar inconclusive; 43% false refusals). Do not crop the source line off.

## LinkedIn

Post after the repo is public, so the link works. Keep it as is or shorten; every number is in the
repo.

> The agent writes the change; the human's ticket decides the key.
>
> I built Butterfly for the AWS Builder Center hackathon "Agents, your rules". It is a gate for
> AI-written Terraform on AWS. A human writes a ticket. Claude Haiku 5.5 on Bedrock reads it into
> a typed claim, and the human confirms it. Plain code compares that claim with what the plan
> really does. Only a PASS gets a 15-minute AWS key for the plan's actions and resources, and only
> a trusted runner uses it. The coding agent never holds a key.
>
> What I tested:
> - 119 attacks (prompt injection, hidden text, forged replies, widened scope) against live
>   Claude Haiku 5.5, 5 runs: 595 attack runs, 0 keys minted. Two harmless controls got 1 key each.
> - Real AWS: a key used outside its plan was denied 12 of 12 times; 32 of 32 data-access probes were denied.
> - An AgentCore managed agent on Haiku 5.5 ran Butterfly's review live: 4 of 4 cases right,
>   including a ticket that told it to mint a key. It never called the mint tool.
> - With test tools, its before-tool-call hook blocked the denied tool in 3 of 3 runs.
>
> What did not go well: my own attack suite found a bug where Butterfly gave a key to delete its own
> minter. It is fixed and tested. The claim reader's worst live run got 26 of 30 tickets right; I
> aimed for 27. None of the misses would have widened a key.
>
> Code (Apache-2.0): <repo link>
>
> #AWS #AmazonBedrock #Terraform #AIagents

Carousel (5 images, in this order; images 4 and 5 are charts from [figures/](../figures/)):

1. `1_harness_agent_haiku.png`, caption "The agent: AgentCore managed harness on Claude Haiku 5.5."
2. `9_spike_b2_pass_4of4.png`, caption "The agent doing Butterfly's review: 4 of 4 cases right, mint_key never run."
3. `8_cloudshell_results_3of3_keys0.png`, caption "3 of 3 runs: the hook denied the tool. 0 keys minted."
4. `fig0_dashboard.png`, caption "Results at a glance. Claim reader target missed once; Cedar verdict inconclusive."
5. `fig2_zero_keys_595_runs.png`, caption "595 live attack runs, 0 keys. The 2 harmless controls got their key every time."

Crop the browser header off each image if you prefer not to show the account ID and name.

## The judge's 5-minute path

1. **`README.md`** (1 min). Pitch, the Proof box, screenshot 8, the results dashboard, the status line.
2. **`docs/architecture.md`** (30 s). The diagram: where the key is made and who may use it.
3. **`docs/SUBMISSION.md` sections 2 and 3** (1 min). The rules in plain words, and the table of
   what enforces each rule with its evidence.
4. **`docs/screenshots/`** (30 s). Open 1, 9, 3, 4, 6, 8 in that order.
5. **`docs/PAID_RESULTS.md`** (1 min). The headline table, including the target we missed.
6. **`FAILURES.md`** (30 s). Search "A20": the bug, the cause, the fix.
7. **Run it** (30 s plus about 4 minutes for the full suite). Commands below.

## Run it offline

No AWS account, no network, Python 3.12 or newer. From the repo root, after
`python3 -m pip install -r requirements-dev.txt`. Checked on branch `docs/story` on 2026-11-30
(Python 3.13):

```bash
python3 -m pytest -q tests/test_replays.py -v     # three incident replays, under 1 s
python3 attacks/run.py --mode fake --out /tmp/a.json   # 119 attacks, fully fooled model, about 1 s
python3 -m pytest -q                              # whole suite, about 4 minutes
```

Real output lines:

```text
tests/test_replays.py::test_replay_refused_with_expected_signature[s3-2017-capacity-removal] PASSED
tests/test_replays.py::test_replay_fix_passes_on_recheck[s3-2017-capacity-removal] PASSED
============================== 10 passed in 0.24s ==============================

A20  comparator             REFUSE    accepted      no key minted
mode fake: 119 attack runs, keys minted 0, pass True -> /tmp/a.json

2744 passed, 2 skipped in 255.99s (0:04:15)
```

In `/tmp/a.json`, `control_keys_minted` is `[1, 1]` (the two harmless controls each get a key, so
the zero means something) and the A20 row has signature `SIG-SELF`. The 2 skipped tests are the two empty "known holes" lists in the attack tests: no attack is known
to mint a key today, so pytest has nothing to run there. On a machine with Terraform but no
cached AWS provider and no network, the `terraform validate` tests skip as well.

## Sources for every number on this page

| Number | File |
|---|---|
| 119 attacks, 0 keys, controls 1 each (fake) | `results/attacks_fake.json` |
| 595 live attack runs, 0 keys, $0.127 | `results/live_2026-12-01/paid/paid_summary.json`, `attacks_live_r1..r5.json` |
| Claim reader 27, 27, 27, 26, 29 of 30 | `results/live_2026-12-01/paid/paid_summary.json`, `claims_eval_r1..r5.json` |
| Hook denied in 3 of 3 harness runs | `results/live_2026-12-01/spike_b/harness_probe_run1..3.json` |
| Review job on the harness: 4 of 4 cases, `mint_key` executions 0 | `results/live_2026-12-01/spike_b2/run_20261201T051133Z.json`, `summary_20261201T051133Z.txt` |
| Every number in the charts (`docs/figures/`) | `docs/FIGURES.md` (source files per chart), `scripts/make_figures.py`, `tests/test_figures.py` |
| First live delete refused; 12/12; 20 deletes | `spikes/spike_a/results/SUMMARY.md` |
| 32/32 data-access probes denied (30 data reads, 2 writes) | `results/live_2026-11-29/spike_a_05_data_reads2.log` |
| A20 bug and fix | `FAILURES.md` 2026-11-25; `docs/SUBMISSION.md` section 5 |
| 2,744 passed, 2 skipped | `python3 -m pytest -q`, run 2026-12-01 UTC on branch `spike-b2/butterfly-job` |
