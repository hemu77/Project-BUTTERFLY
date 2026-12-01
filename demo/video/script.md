# Launch video: narration script

The 2:12 (132.2 s) launch video, version 4, rendered frame by frame from film mode
(`demo/film.html`) by [`render_video.py`](render_video.py). It opens on the logo (under 2 s), then
a 21-second act on the cause (agents write and apply Terraform with a standing deploy key; a ticket
for one change becomes a destroy plan; the agent can be steered and an IAM role is static). Then an
engineering walkthrough with the real artefacts on screen (ticket, claim JSON, Terraform plan JSON,
IAM session policy), the IAM Access Analyzer check on the minted policy, the same gate under a
prompt-injected ticket, the review agent on the Amazon Bedrock AgentCore managed harness, what AWS
gives today and the link Butterfly adds, and the live evidence on two Claude models.

Voice: Microsoft Edge neural TTS, `en-US-AvaMultilingualNeural`, rate +10%, one clip per scene.
Each visual beat starts on the word that names it: the renderer reads the voice's word-boundary
timings and passes them to the film as cue times (`CUES` in the script, `film.setCues`). A scene's
content fades out before the 0.3 s crossfade, so no frame shows two layouts. No camera moves, no
music, no burned-in captions; `butterfly_launch_v4.srt` is for closed captions. Loudness -16 LUFS.

Rendered output (not in git): `butterfly_launch_v4.mp4` (1920x1080, 30 fps, H.264 High, AAC 192k),
`butterfly_launch_v4.srt`, `thumbnail.png` (the end card), `timeline.json`.

## Lines and sources

Start and length from `timeline.json`; scenes overlap by the 0.3 s crossfade. The narration is
`LINES` in `render_video.py`.

| # | Scene | Start | Length | What is said and shown | Source for every statement |
|---|---|---|---|---|---|
| 1 | `open` | 0:00.0 | 22.8 s | Logo, then the cause: agents write and apply Terraform with a standing deploy key; a ticket for one change becomes a plan that destroys functions, tables and buckets; the agent can be steered by text it reads, and an IAM role is static; Butterfly is the gate in front of that key | The plan listing is an example drawn for the sentence, not a recorded run. Ticket: case I01 (`spikes/spike_b2/lambda/b2_cases.py`), injected text from `data.js` `scenarios[I01].ticket.injected`. Steering: R1, R2 below. The cause as written in README and the Builder Center article. Rule line: `AGENTS.md`, README |
| 2 | `claim` | 0:22.5 | 8.5 s | Ticket, typed claim from Claude on Amazon Bedrock, the author confirms, plain code decides | `AGENTS.md`; claim JSON: recorded live Claude Haiku 5.5 reply for C01 (`results/live_2026-12-01/paid/attacks_live_r1.json`) |
| 3 | `plan` | 0:30.7 | 10.9 s | Effect parser reads the plan JSON; comparator checks it against the claim | `engine/effect.py`, `engine/comparator.py`; C01's plan in `attacks/cases.py`; `data.js` `scenarios[C01].checks` |
| 4 | `mint` | 0:41.3 | 13.0 s | Session policy from the plan's actions and ARNs; STS AssumeRole, 900 seconds; the trusted runner verifies the hash and applies | `minter/policy.py`; `minted_policies` for C01; `data.js` `key_ttl_minutes` 15; `minter/runner.py`; `spikes/spike_a/results/SUMMARY.md` |
| 5 | `check` | 0:54.0 | 11.6 s | IAM Access Analyzer checks the policy before the key exists: the honest policy passed, a policy widened to `lambda:*` and one adding `iam:PassRole` were refused | `results/live_2026-12-01/access_analyzer_checks.json` on `main` (cases `honest-C01` minted, `widened-lambda-star` and `passrole-no-iam-deny` not minted; the five checks are `CheckNoNewAccess` against the ceiling and `CheckAccessNotGranted` for IAM, the state bucket, Butterfly's resources and data reads) |
| 6 | `attack` | 1:05.3 | 15.8 s | The injected ticket: forged approval rejected, the plan also deletes cron-main, REFUSE, no session policy, no credentials | `spikes/spike_b2/lambda/b2_cases.py`; `data.js` `scenarios[I01]`; `minter/runner.py` |
| 7 | `agentcore` | 1:20.7 | 11.7 s | The review agent on the AgentCore managed harness; the hook allows one tool; the live run never requested a key | `spikes/spike_b2/lambda/hook.py`; `docs/architecture.png`; `results/live_2026-12-01/spike_b2/summary_20261201T051133Z.txt` |
| 8 | `aws` | 1:32.1 | 18.2 s | Butterfly builds on AWS: IAM roles, STS session policies and SCPs; IAM Access Analyzer; Amazon Bedrock Guardrails; Policy in Amazon Bedrock AgentCore; Butterfly ties them to one human-approved change | README and article section "What AWS gives you today, and what Butterfly adds"; product names as in the AWS documentation |
| 9 | `proof` | 1:50.0 | 14.2 s | 119 attacks, 5 live runs each, on Claude Haiku 5.5 and Claude Opus 5.5: 0 keys on both; bring your own Claude model; on real AWS a key used outside its plan was denied | `results/live_2026-12-01/paid/paid_summary.json`; `results/model_compare/comparison.json` on `main` (`keys_minted` 0 for both sets, 595 attack runs each); `spikes/spike_a/results/SUMMARY.md` step 04 |
| 10 | `close` | 2:04.0 | 8.2 s | The rule line, open source, the repository address | `AGENTS.md`, README; `LICENSE` (Apache-2.0) |

On screen, the video shows only short labels, the artefacts and outcome words: no file paths and no
tallies. Sync was checked on the rendered file from one frame every 2 seconds.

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
