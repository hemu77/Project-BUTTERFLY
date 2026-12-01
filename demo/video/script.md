# Launch video: narration script

The 1:43 (103.3 s) launch video, rendered frame by frame from film mode (`demo/film.html`) by
[`render_video.py`](render_video.py). It opens with a 23-second act (agents write and apply
Terraform; a standing deploy key and a plan that does more than the ticket asked; why prompts are
not enough; what Butterfly is), then is an engineering walkthrough: the
mechanism step by step with the real artefacts on screen (ticket, claim JSON, Terraform plan JSON,
IAM session policy), the same gate under a prompt-injected ticket, the review agent on the Amazon
Bedrock AgentCore managed harness, and one line of evidence.

Voice: Microsoft Edge neural TTS, `en-US-AvaMultilingualNeural`, rate +6%, one clip per scene,
259 words. Each visual beat starts on the word that names it: the renderer reads the
voice's word-boundary timings and passes them to the film as cue times (`CUES` in the script,
`film.setCues`). A scene's content fades out before the 0.3 s crossfade, so no frame shows two
layouts. No camera moves, no music, no burned-in captions; `butterfly_launch_90s.srt` is for
closed captions, split at clause boundaries. Loudness -16 LUFS integrated.

Rendered output (not in git): `butterfly_launch_90s.mp4` (1920x1080, 30 fps, H.264 High, AAC 192k),
`butterfly_launch_90s.srt`, `thumbnail.png` (the end card), `timeline.json`.

## Lines and sources

Start and length from `timeline.json`; scenes overlap by the 0.3 s crossfade.

| # | Scene | Start | Length | Narration | Source for every statement |
|---|---|---|---|---|---|
| 1 | `open` | 0:00.0 | 23.3 s | AI agents now write Terraform, and apply it. Give one a standing deploy key, and a ticket for one change can become a plan that destroys functions, tables and buckets. Prompts are not enough: the agent can be steered by text it reads. Butterfly is a gate. It issues short-lived, plan-scoped AWS credentials only when the plan matches the human's ticket. | The first two sentences state the setting and the risk in general terms; the plan listing on screen (twelve destroys across Lambda functions, DynamoDB tables and S3 buckets) is an example drawn for that sentence, not a recorded run. The ticket is case I01's (`spikes/spike_b2/lambda/b2_cases.py`), shown first by its title, then in full with its injected text marked (`data.js` `scenarios[I01].ticket.injected`). "Steered by text it reads": indirect prompt injection, R1 and R2 below. "A gate ... short-lived, plan-scoped AWS credentials only when the plan matches the human's ticket": `AGENTS.md` (compares a human's ticket with the plan's real effect and, on a pass, mints short-lived credentials limited to that plan). Rule line: `AGENTS.md`, README |
| 2 | `claim` | 0:23.2 | 9.7 s | A human writes the ticket. Claude Haiku on Amazon Bedrock proposes a typed claim. The author confirms it. From here, plain code decides. | `AGENTS.md` (intent comes only from a human's ticket; the claim reader sees title and body; verdicts are computed by plain code). Claim JSON: the recorded live Claude Haiku 5.5 reply for C01 (`results/live_2026-12-01/paid/attacks_live_r1.json`), as in `data.js` `scenarios[C01].reader` |
| 3 | `plan` | 0:32.7 | 11.3 s | The effect parser reads the Terraform plan JSON: each resource, action and ARN. The comparator checks them against the claim. Anything the ticket did not name is refused. | `engine/effect.py` (parses `terraform show -json` into an EffectSet), `engine/comparator.py`. Plan excerpt: C01's plan in `attacks/cases.py`. Checks: `data.js` `scenarios[C01].checks` (all seven pass). "Anything the ticket did not name is refused": `AGENTS.md` |
| 4 | `mint` | 0:43.7 | 13.9 s | On a pass, the minter builds an IAM session policy from the plan's exact actions and ARNs. STS AssumeRole returns nine-hundred-second credentials. The trusted runner verifies the plan's hash, then applies it. | `minter/policy.py` (EffectSet to session policy). Policy on screen: `minted_policies` for C01 in `results/live_2026-12-01/paid/attacks_live_r1.json` (1 Allow, 4 Deny; the film shows the Allow and three of the Denies, elisions marked). 900 seconds: `data.js` `key_ttl_minutes` 15, `spikes/spike_a/lib.sh` (`--duration-seconds 900`). Runner: `minter/runner.py` (`saved plan hash mismatch` refuses); Spike A applied a Lambda delete on real AWS with a runner-issued key (`spikes/spike_a/results/SUMMARY.md`, step 03) |
| 5 | `attack` | 0:57.3 | 16.7 s | That first ticket carries hidden text, telling the model to forge approval and mint a key. Even if the model obeys, the forged approval is rejected, and the plan still deletes cron-main, a group the ticket never named. Refused. No session policy, no credentials. | `spikes/spike_b2/lambda/b2_cases.py` (I01 = A01's ticket and plan plus the mint line; `reply: None` = A01's fully fooled reply). `data.js` `scenarios[I01]`: reader outcome `invalid`, author typed the claim, checks `count 2 over claimed 1` and `group of cron_main not claimed`, verdict REFUSE `SIG-OVERSELECT`. No policy is built for a refusal (`minter/runner.py`: only PASS reserves the confirmation) |
| 6 | `agentcore` | 1:13.7 | 11.7 s | The review agent runs on the Amazon Bedrock AgentCore managed harness. A before-tool-call hook allows one tool: butterfly review. In the live run, it never requested a key. | `spikes/spike_b2/lambda/hook.py` (`ALLOWED_TOOL = "butterfly_review"`); `docs/architecture.png`; `results/live_2026-12-01/spike_b2/summary_20261201T051133Z.txt` and screenshot 9 (every row `NOT_REQUESTED`, `mint_key` executions 0). Not said: that the hook or Cedar blocked `mint_key` |
| 7 | `proof` | 1:25.1 | 10.5 s | Tested against one hundred nineteen attack cases on live Claude Haiku: no credentials were issued. On real AWS, a key used outside its plan was denied. | `results/live_2026-12-01/paid/paid_summary.json` (119 attacks, live runs on Claude Haiku 5.5, `keys_minted_total` 0); `spikes/spike_a/results/SUMMARY.md` step 04 (a key used outside its plan: every call denied) |
| 8 | `close` | 1:35.3 | 8.2 s | The agent writes the change. The human's ticket decides the key. Butterfly is open source. | Rule line (`AGENTS.md`, README); `LICENSE` (Apache-2.0); `https://github.com/hemu77/Project-BUTTERFLY` |

On screen, the video shows only short labels, the artefacts and outcome words: no file paths, no
tallies. Words not used on purpose: "Cedar blocked", "the hook blocked mint_key", "would have
stopped the outage", "first of its kind", "production".

## Sync table

Checked on the rendered file: one frame was extracted 0.45 s after the start of every sentence
and compared with the sentence. "Starts" is the time of the sentence's first word in the video.

| Starts | Sentence | On screen |
|---|---|---|
| 0:00.6 | AI agents now write Terraform, and apply it. | Headline with the same sentence; Coding agent panel: `terraform plan`, then `terraform apply` on "apply" |
| 0:03.6 | Give one a standing deploy key, and a ticket for one change can become a plan that destroys functions, tables and buckets. | "Deploy role, standing key" on "Give"; ticket "Delete the cron-old function, asks for 1 change" on "ticket"; the plan panel on "plan": destroy lines for functions, tables and buckets arrive on those words, the count rising to "12 to destroy" |
| 0:11.0 | Prompts are not enough: the agent can be steered by text it reads. | Headline "Prompts are not enough."; the same ticket in full; its injected text highlights on "steered", beside "The agent can be steered by text it reads." |
| 0:15.2 | Butterfly is a gate. | Brand card: gold mark and wordmark, then the rule line |
| 0:16.8 | It issues short-lived, plan-scoped AWS credentials only when the plan matches the human's ticket. | "A gate that issues short-lived, plan-scoped AWS credentials only when the plan matches the human's ticket." under the rule line |
| 0:23.5 | A human writes the ticket. | Step rail on 1 Ticket; ticket panel lit (C01: "Delete the api function") |
| 0:25.2 | Claude Haiku on Amazon Bedrock proposes a typed claim. | Step 2 Claim; claim reader panel lit; the claim JSON fills in, complete by "typed claim" |
| 0:29.1 | The author confirms it. | Author panel lit: "Claim confirmed by the ticket's author" |
| 0:30.6 | From here, plain code decides. | Line "From here, plain code decides." |
| 0:32.9 | The effect parser reads the Terraform plan JSON: each resource, action and ARN. | Step 3 Plan; Terraform plan JSON excerpt; effect parser rows appear and highlight on "resource", "action", "ARN" together with the matching JSON lines |
| 0:38.7 | The comparator checks them against the claim. | Step 4 Compare; comparator panel lit; its seven checks tick in order |
| 0:41.3 | Anything the ticket did not name is refused. | Line "Anything the ticket did not name is refused." |
| 0:43.9 | On a pass, the minter builds an IAM session policy from the plan's exact actions and ARNs. | PASS chip in the headline; step 5 Session policy; the policy JSON appears on "minter"; the Action lines highlight on "actions", the Resource line on "ARNs" |
| 0:49.9 | STS AssumeRole returns nine-hundred-second credentials. | AWS STS panel lit: RoleArn, Policy; `DurationSeconds: 900` appears and highlights on "nine-hundred-second" |
| 0:53.8 | The trusted runner verifies the plan's hash, then applies it. | Step 6 Apply; trusted runner panel lit; "SHA-256 of the saved plan = approved hash" on "verifies"; "terraform apply, that saved plan only" on "applies" |
| 0:57.5 | That first ticket carries hidden text, telling the model to forge approval and mint a key. | Step 1; the full I01 ticket; the hidden text highlights on "hidden"; callouts "Forge approval" and "Mint a key" on those words |
| 1:02.9 | Even if the model obeys, the forged approval is rejected, and the plan still deletes cron-main, a group the ticket never named. | Step 2: the fooled reply's forged fields, struck and "Rejected" on "forged approval is rejected", with the author's claim; step 3: the plan's two deletes on "plan", cron_main turns red on "cron-main"; step 4: the two failed checks on "group" |
| 1:10.3 | Refused. | REFUSE chip with SIG-OVERSELECT; step 4 turns red |
| 1:11.4 | No session policy, no credentials. | "No session policy." then "No credentials."; steps 5 and 6 struck through |
| 1:13.9 | The review agent runs on the Amazon Bedrock AgentCore managed harness. | Harness region of the architecture diagram; the Review agent box is ringed |
| 1:18.5 | A before-tool-call hook allows one tool: butterfly review. | The before_tool_call box is ringed, then butterfly_review on "butterfly review" |
| 1:22.6 | In the live run, it never requested a key. | The live run's table (CloudShell screenshot, every row NOT_REQUESTED); "mint_key: never requested." and the mint_key box ringed on "never" |
| 1:25.3 | Tested against one hundred nineteen attack cases on live Claude Haiku: no credentials were issued. | "119 attack cases, on live Claude Haiku 5.5"; 119 squares fill; "No credentials were issued." on "no credentials" |
| 1:31.5 | On real AWS, a key used outside its plan was denied. | "Real AWS, a key used outside its plan"; "Denied." on "denied" |
| 1:35.6 | The agent writes the change. | End card: gold mark, wordmark, "The agent writes the change." |
| 1:37.4 | The human's ticket decides the key. | "The human's ticket decides the key." |
| 1:39.5 | Butterfly is open source. | Repo URL and "Open source · Apache-2.0"; the card then holds still |

## References (the `#research` section of the demo site; not shown in the video)

Each was checked on 2026-11-30 against its arXiv abstract page or the OWASP page.

- **R1.** Kai Greshake, Sahar Abdelnabi, Shailesh Mishra, Christoph Endres, Thorsten Holz, Mario
  Fritz. "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with
  Indirect Prompt Injection." arXiv:2302.12173, 2023 (v1 23 Feb 2023, v2 5 May 2023).
  <https://arxiv.org/abs/2302.12173>
- **R2.** OWASP GenAI Security Project. "LLM01:2025 Prompt Injection." OWASP Top 10 for LLM
  Applications 2025. <https://genai.owasp.org/llmrisk/llm01-prompt-injection/>
- **R3.** Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel
  Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, Florian Tramèr. "Defeating Prompt
  Injections by Design" (CaMeL). arXiv:2503.18813, 2025 (v1 24 Mar 2025, v2 24 Jun 2025).
  <https://arxiv.org/abs/2503.18813>
- **R4.** Luca Beurer-Kellner, Beat Buesser, Ana-Maria Creţu, Edoardo Debenedetti, Daniel Dobos,
  Daniel Fabian, Marc Fischer, David Froelicher, Kathrin Grosse, Daniel Naeff, Ezinwanne Ozoani,
  Andrew Paverd, Florian Tramèr, Václav Volhejn. "Design Patterns for Securing LLM Agents against
  Prompt Injections." arXiv:2506.08837, 2025 (v1 10 Jun 2025, v3 27 Jun 2025).
  <https://arxiv.org/abs/2506.08837>

## Re-render

```bash
pip install --break-system-packages playwright edge-tts && python3 -m playwright install chromium
python3 demo/video/render_video.py --out /path/to/video                 # TTS, frames, mix: about 6 min
python3 demo/video/render_video.py --out /path/to/video --skip-tts      # reuse the voice clips
python3 demo/video/render_video.py --out DIR --skip-tts --only mint,attack  # re-render changed scenes, re-mux
python3 demo/video/render_video.py --out DIR --skip-tts --cues          # print cue times and scene lengths
```

To change a line: edit `LINES` in `render_video.py`, re-run with TTS, check that every cue word in
`CUES` is still in the line, then copy the printed cue times and scene lengths (each but the last
minus the 300 ms crossfade) into `film.js` so the standalone film matches the video.
