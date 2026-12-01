# Butterfly demo site

A static, single-page walkthrough of Butterfly for the hackathon video and the "demo link" on
AWS Builder Center. No build step, no framework, no network at runtime: plain HTML, CSS and
JavaScript, with the fonts vendored in `assets/fonts/`. It works from GitHub Pages and from
`file://`.

Published at <https://hemu77.github.io/Project-BUTTERFLY/> once Pages is turned on (see below).

## Run it

```bash
python3 demo/build_data.py                    # refresh demo/data.js and demo/assets/ from the repo
python3 -m http.server 8000 --directory demo   # then open http://localhost:8000/
```

Opening `demo/index.html` directly in a browser also works.

## Record the video

- **Presenter mode:** open `index.html?present=1`. It hides the navigation, enlarges the type,
  snaps each section to the screen, and the walkthrough plays by itself (all four scenarios in a
  loop) whenever it is on screen. Set the browser window to 1920x1080 (or full screen at 100%
  zoom); every section is sized to one 16:9 screen.
- **Keys in the walkthrough:** `Space` play or pause, `Right arrow` next step, `Left arrow` back,
  `1` to `4` pick a scenario. `Page Down` moves one section at a time in presenter mode.
- **Deep links for a single shot:** `?scenario=I01&step=7` opens a scenario at a step (steps 0 to
  7; scenarios `C01`, `A20`, `I01`, `S3`). Add `&static=1` to skip every animation.
- Images open in a viewer: click or scroll to zoom, drag to pan, `Esc` to close.
- The page honours `prefers-reduced-motion`.

## Film mode (the launch video, rendered headless)

`film.html` (also `index.html?film=1`) is a scripted 1920x1080 sequence of eight scenes, 1:43 in
total, built from the same `data.js`: an engineering walkthrough of the gate, step by step, with
the real artefacts on screen (ticket, claim JSON, Terraform plan JSON, IAM session policy). Every
frame is a pure function of (scene, time): no random values and no CSS transitions, so a still and
a video frame at the same time are identical. The stage scales to fit any window, but render it at
1920x1080. The launch video is rendered from it by `demo/video/render_video.py` (see
`demo/video/script.md`). Each visual beat starts on a cue time; the renderer sets the cues from the
voiceover's word timings with `film.setCues`, and the defaults in `film.js` are those of the
current voiceover.

| Scene id | Default ms | What it shows |
|---|---|---|
| `open` | 22967 | Opening act: the agent runs `terraform plan` and `apply` with a standing deploy key; a ticket asking for one change beside an example plan that destroys functions, tables and buckets; ticket I01's hidden text; then the brand card (gold mark, name, the rule, what Butterfly is) |
| `claim` | 9433 | Ticket, the claim reader's typed claim (the recorded Claude Haiku 5.5 reply for C01), the author's confirmation |
| `plan` | 11033 | Terraform plan JSON excerpt, the effect parser's rows, the comparator's seven checks |
| `mint` | 13600 | PASS: the IAM session policy recorded for C01, STS AssumeRole with `DurationSeconds` 900, the trusted runner's plan-hash check |
| `attack` | 16400 | I01: the injected ticket, the forged reply rejected, the plan's two deletes, the two failed checks, REFUSE `SIG-OVERSELECT` |
| `agentcore` | 11400 | The harness region of `architecture.png` with the agent, hook and tool ringed in turn; the live run's table from the CloudShell screenshot |
| `proof` | 10200 | 119 attack cases on live Claude Haiku 5.5: no credentials; a key used outside its plan on real AWS: denied |
| `close` | 8233 | End card: gold mark, wordmark, the rule line, repo URL; opacity only, then a still hold |

JavaScript API (after `await window.film.ready`, which waits for fonts and images):

- `window.film.scenes`: `[{id, duration}]` in order; `window.film.totalDuration` (103266).
- `await window.film.play(id, ms)`: plays one scene over `ms` (default: its own duration) and
  resolves when done. Longer than the default: the motion runs at natural speed, then the final
  composition holds under a slow camera push. Shorter: the motion is compressed. Each scene fades
  in and out over 450 ms, so consecutive scenes dip through the ink background.
- `await window.film.playAll({id: ms, ...})`: every scene in order.
- `window.film.seek(id, t, ms)`: draw one exact frame (for frame-stepped rendering).
- `window.film.setCues({scene: {cue: ms}})`: move a scene's beats (the renderer passes word timings); `window.film.cues` holds the current values.
- `window.film.stop()`.

URL options: `?scene=<id>&t=<ms>` (and optional `&dur=<ms>`) renders a still and sets
`<html data-ready="1">` when drawn; `?autoplay=1` plays all scenes; `?deterministic=1` replaces the
wall clock with a frame clock that advances `1000/fps` ms per animation frame (`&fps=60` by
default). Use the frame clock only when frames are stepped or captured at a known rate; for
Playwright real-time video capture keep the default wall clock (headless capture runs below
60 fps, so a 60 fps frame clock plays slower than real time). For a frame-exact render, loop
`film.seek(id, t)` and screenshot each frame.

```python
# Playwright: record the film at 1920x1080, timing each scene to the voiceover
ctx = browser.new_context(viewport={"width": 1920, "height": 1080},
                          record_video_dir="out", record_video_size={"width": 1920, "height": 1080})
page = ctx.new_page(); page.goto(BASE + "/film.html"); page.wait_for_selector("html[data-ready='1']")
for scene_id, ms in voiceover_timings:   # e.g. [("open", 22967), ("claim", 9433), ...]
    page.evaluate("([id, ms]) => window.film.play(id, ms)", [scene_id, ms])
ctx.close()
```

Section ids, in story order (the video follows them): `#hero`, `#problem`, `#rule`, `#research`,
`#walkthrough`, `#attacks`, `#agentcore`, `#proof`, `#failures`, `#limits`, `#close`.

## Where every number comes from

`build_data.py` reads the committed files and writes `data.js` (`window.BF = {...}`), sorted and
without timestamps, so a re-run gives the same bytes. Numbers are not typed in by hand,
with three exceptions quoted from the docs in the failures section: `29/29` and `26 checks FAIL`
(`spikes/spike_a/results/SUMMARY.md`, `FAILURES.md` 2026-11-22) and the `typing-extensions==4.16.0` pin
(`spikes/spike_b2/README.md`). `tests/test_demo_data.py` checks the numbers against the result files, that
`data.js` is current, that the copied images are byte-identical, and that the page loads nothing
from the network.

| On the page | Source |
|---|---|
| 595 attack runs, 0 keys, controls 1 + 1 key every run; the 595-cell grid and its stopping layers | `results/live_2026-12-01/paid/attacks_live_r1..r5.json`, `paid_summary.json` |
| 12/12 calls outside the plan denied; 20 deletes under a per-change role | `spikes/spike_a/results/SUMMARY.md` (steps 04, 06) |
| 32/32 data-access probes | `results/live_2026-11-29/spike_a_05_data_reads2.log` |
| 13/13 SCP probes | `spikes/spike_c/results/probes.json` |
| Access Analyzer: 23 documents, run 1 18 errors, run 2 0 errors | `results/access_analyzer.json`, `results/access_analyzer_2.json` |
| AgentCore review job 4/4, `mint_key` executions 0; run 1 1/4 | `results/live_2026-12-01/spike_b2/run_20261201T051133Z.json`, `run_20261201T050234Z.json` |
| Hook denied 3 of 3; Cedar not requested | `results/live_2026-12-01/spike_b/harness_probe_run1..3.json` |
| Claim reader 27, 27, 27, 26, 29 of 30, target 27 | `results/live_2026-12-01/paid/paid_summary.json` |
| Replay cards (ticket, what the plan does, signatures, fix) | `replays/README.md` table and each replay's `ticket.json`, `plan.json`, `fix.plan.json`, `expected.json` |
| FAILURES.md entry count | `FAILURES.md` (dated table rows) |
| Images | `docs/architecture.png`, `docs/screenshots/9_*.png` and `6_*.png`, `docs/figures/fig0_*.png` and `fig1_*.png` |

**Walkthrough scenarios.** C01, A20 and I01 are the three review cases the AgentCore agent ran
live in Spike B2 (run 2). `build_data.py` re-runs each one through the same offline path as
`spikes/spike_b2/lambda/review.py` (claim reader grounding on the recorded reply, author
confirmation, `engine.pipeline`, `engine.lookups`, `engine.comparator`) and asserts the verdict and
signatures equal the live run's tool result. C01's key scope (7 actions on 1 ARN) is the policy the
runner minted for control C01 in live run 1. The S3 scenario is the offline replay
`replays/s3-2017-capacity-removal`; its fixed plan's key scope comes from `minter.policy.build_policy`.

**Labels.** *Live* means run on real AWS or live Bedrock. *Recorded* means a reply or result saved
from a live run and replayed. *Offline* means local code and tests only. Each section says which.

## GitHub Pages

`.github/workflows/pages.yml` checks `data.js` with `tests/test_demo_data.py`, then publishes
`demo/` with `actions/upload-pages-artifact` and `actions/deploy-pages` on every push to `main`
that touches `demo/` (or by hand from the Actions tab). **One-time step for the repo owner:**
Settings, Pages, Build and deployment, Source: **GitHub Actions**. The repository must be public
(or on a plan that allows Pages for private repos) for the link to work.

## Design notes

The design follows the `gemini-frontend-design` skill from
[google-gemini/demolab](https://github.com/google-gemini/demolab) (Apache-2.0):

- **Opening screen:** a hero is earned here (a product launch), so it is a centred monumental
  headline (the rule line) over a wide stage, not a 50/50 split. One primary action. The three
  live numbers are set as callouts around the illustration, not as a KPI strip under the hero.
- **Colour:** derived from the subject rather than a default: deep marine ink and cool gallery
  paper surfaces, one accent (brass, the colour of the key), and green and red only for real
  PASS and REFUSE state. Dark and light sections alternate to pace the story.
- **Type:** two families, Geist and Geist Mono (mono only for tickets, claims, plans and file
  paths, which are code). Three body sizes below the hero; numbers use tabular figures; no text
  under 13 px above the fold; sentence-case labels; no eyebrow labels over headings.
- **Imagery:** no stock art and no image-generation tool, so the butterfly (one wing a ticket, one
  wing a key, joined by a single gate line) is hand-drawn inline SVG. Everything else is real
  evidence: the repo's architecture diagram, two console screenshots and two charts.
- **Motion:** brisk, `transform` and `opacity` only, ease-out; the illustration draws itself once;
  no idle loops; all of it off under `prefers-reduced-motion`. Content is legible at rest.
- **Copy:** direct, no filler, no em dashes; the honest half of every result is on the page.

Type: Geist and Geist Mono, SIL Open Font License 1.1 (`assets/fonts/OFL-Geist.txt`).
