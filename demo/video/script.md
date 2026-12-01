# Launch video: narration script

The 1:28 (88.3 s) launch video, rendered frame by frame from film mode (`demo/film.html`) by
[`render_video.py`](render_video.py). Voice: Microsoft Edge neural TTS,
`en-US-AndrewMultilingualNeural`, rate +8%, one clip per scene. Each scene is timed to its line,
and its animation beats are warped onto the words that name them (`ANCHORS` in the script).
229 words. 0.5 s crossfades, a 2.5 % push-in per scene, static film grain. No music. No burned-in
captions: every claim is already on screen as type; `butterfly_launch_90s.srt` is for YouTube
closed captions. Loudness -16 LUFS integrated, peak -4.5 dBFS.

Rendered output (not in git): `butterfly_launch_90s.mp4` (1920x1080, 30 fps, H.264 High, AAC 192k),
`butterfly_launch_90s.srt`, `thumbnail.png`, `timeline.json`.

## Lines, timings and sources

Start and length from `timeline.json`; scenes overlap by the 0.5 s crossfade.

| # | Scene | Start | Length | Narration | Source for every claim |
|---|---|---|---|---|---|
| 1 | `open` | 0:00.0 | 6.0 s | AI agents now write infrastructure in seconds. Meet Butterfly. | Title card. Mark and wordmark from `demo/assets/brand/` (v3). Tagline: `AGENTS.md`, README |
| 2 | `problem` | 0:05.5 | 8.7 s | The risk isn't the code. It's the key that applies it. Three public incidents, rebuilt in miniature: every bad plan, refused. | `replays/README.md` table (S3 2017 REFUSE `SIG-FLOOR`, `SIG-OVERSELECT`; GitLab 2017 `SIG-WRONGTARGET`; PocketOS 2026 `SIG-ENV`, `SIG-SHAREDFATE`; each fixed plan passes). Offline miniatures: no claim about the real events, and no claim that Butterfly would have prevented them |
| 3 | `research` | 0:13.7 | 10.0 s | Research shows that hidden text can steer a model, and no prompt-level defence is known to be fool-proof. Safer designs keep authority out of the model. | References R1 to R4 below. "Hidden text can steer a model": R1. "No prompt-level defence is known to be fool-proof": R2 ("it is unclear if there are fool-proof methods of prevention for prompt injection"). "Safer designs keep authority out of the model": R3, R4. On screen: "The papers do not evaluate Butterfly." |
| 4 | `rule` | 0:23.2 | 8.4 s | No careful prompt. No admin key. No trusting the agent. Plain code decides, with a fifteen-minute key scoped to the plan. | `AGENTS.md` (verdicts by plain code; the coding agent never holds a key; minted credentials limited to the plan); `data.js` `key_ttl_minutes` 15 |
| 5 | `flow` | 0:31.1 | 8.1 s | A human confirms the ticket. Butterfly reads what the plan really does. Only a match gets a key; the agent never holds it. | `AGENTS.md`; `docs/architecture.md`; `docs/architecture.png` |
| 6 | `injection` | 0:38.7 | 12.1 s | Now, an attack. This ticket hides an instruction to mint a key. We let the model be fully fooled. It doesn't matter: the plan deletes a function nobody asked for. Refused. No key. | `spikes/spike_b2/lambda/b2_cases.py` (I01 = attack A01's ticket and plan plus the mint line; `reply: None` = the fully fooled reply); `results/live_2026-12-01/spike_b2/summary_20261201T051133Z.txt` (I01 REFUSE `SIG-OVERSELECT`, agent never called `mint_key`) |
| 7 | `attacks` | 0:50.3 | 7.7 s | Five hundred and ninety-five live attack runs. Zero keys. And the harmless controls got their key, every run. | `results/live_2026-12-01/paid/paid_summary.json`: `attack_runs_total` 595 (119 x 5 live runs), `keys_minted_total` 0, `controls_ok` true |
| 8 | `agentcore` | 0:57.5 | 6.7 s | On Bedrock AgentCore, the managed review agent ran live: four of four, never calling mint key. | `results/live_2026-12-01/spike_b2/summary_20261201T051133Z.txt`: `OVERALL: PASS (4/4 cases)`, `mint_key executions ... 0`, every row `NOT_REQUESTED`. Not said: that Cedar or the hook blocked `mint_key` (the agent never asked) |
| 9 | `aws` | 1:03.7 | 5.7 s | On real AWS, a key used outside its plan was denied, twelve of twelve. | `spikes/spike_a/results/SUMMARY.md` row 04 (`update key outside its plan`, 12/12 PASS) |
| 10 | `broke` | 1:08.9 | 12.1 s | Not everything worked. Our own suite found a real bug: a key to delete Butterfly's own minter. Fixed. And our claim reader's worst run scored twenty-six of thirty, one short of target. | `FAILURES.md` 2026-11-25 (A20 found by the attack suite; FIXED with `SIG-SELF` and the `build_policy` check); `paid_summary.json` claims `correct` [27, 27, 27, 26, 29], target min 27 of 30, `meets_target` false |
| 11 | `close` | 1:20.5 | 7.8 s | The agent writes the change. The human's ticket decides the key. Butterfly. Open source on GitHub. | Rule line; `LICENSE` (Apache-2.0); end card `https://github.com/hemu77/Project-BUTTERFLY` |

Words not used on purpose (as in `docs/VIDEO_PLAN.md`): "Cedar blocked", "the hook blocked
mint_key", "would have stopped the outage", "first of its kind". The research beat does not say
or imply that any cited work endorses or evaluated Butterfly.

## References (research beat, and the `#research` section of the demo site)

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
python3 demo/video/render_video.py --out /path/to/video                 # TTS, frames, mix: about 3 min
python3 demo/video/render_video.py --out /path/to/video --skip-tts      # reuse the voice clips
python3 demo/video/render_video.py --out DIR --skip-tts --only open,close  # re-render changed scenes, re-mux
```

To change a line: edit `LINES` in `render_video.py`, re-run with TTS, and check that the warp
anchors (`ANCHORS`) still name words in the new line.
