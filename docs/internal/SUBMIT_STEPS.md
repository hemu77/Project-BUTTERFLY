# Publishing Butterfly on AWS Builder Center: author's steps

Deadline: **December 2, 2026, 11:59 PM PT** (2026-12-03 07:59 UTC). Late entries are disqualified.
**Click Publish by December 2, 6:00 PM PT**, so there are almost 6 hours to spare.
All text comes from [BUILDER_CENTER_ARTICLE.md](../BUILDER_CENTER_ARTICLE.md).

Only you can do steps that publish something. Nothing below is automated.

## 0. Already done

- [x] The repository is **public** (2026-11-30, about 22:20 PT): https://github.com/hemu77/Project-BUTTERFLY
- [x] Licence: Apache-2.0 (`LICENSE` in the repo root).

## 1. Before you open the editor (Dec 1 to Dec 2 morning)

- [ ] Merge `docs/article` into `main` and push. The other two branches (`spike-b2/butterfly-job`
      and `docs/figures`) are already on `main`, and `docs/article` already contains `main`, so
      this merge has no conflicts. It brings this file, the article, `docs/architecture.png` and
      `docs/architecture.svg`.
- [ ] Merge `docs/arch-v2` into `main`: it replaces `docs/architecture.png` and `.svg` with the
      AWS reference-architecture version (3200 x 1414, `scripts/make_architecture_v2.py`) and adds
      the 1200 x 675 cover `docs/architecture_dark.png`.
- [ ] Check that `docs/screenshots/9_spike_b2_pass_4of4.png` is on `main` (it came in with the
      Spike B2 merge; it is the CloudShell capture with `OVERALL: PASS (4/4 cases)`).
- [ ] After the merge, run `python3 -m pytest -q` once (about 5 minutes). `docs/article` with
      `main` merged in gave `2755 passed, 2 skipped`, and the article says 2,755 ("How I built
      it", step 5). If you see another number, change the article to it.
- [ ] Old branches on GitHub: three remote branches still hold an old commit that names an AWS
      support case: `codex/offline-review-869ff4a`, `fix/ddb-dependents-live`,
      `spike-a/trusted-runner`. `main` does not contain it. Delete those three on GitHub if you do
      not need them (Branches page, bin icon). Nothing in the article links to them.
- [ ] Secret scan of `main` **and its history** (for example `gitleaks detect` or `trufflehog git`):
      no keys, `.env`, Terraform state, `state.json` or CloudShell credential files. The screenshots
      show your account ID and name; you accepted that.
- [ ] In a private (logged-out) browser window, open the repo, `README.md`, `FAILURES.md`,
      `docs/PAID_RESULTS.md`, `spikes/spike_b2/README.md` and `docs/FIGURES.md`. All must load, and
      GitHub must show "Apache-2.0" on the repo page.
- [ ] Optional: the cover image (spec in the article). No cover is fine.
- [ ] Optional: a 90 to 120 second video, **public** on YouTube, no music you lack rights to, no
      third-party logos. Storyboard: `docs/internal/DEMO_SCRIPT.md` (shorten it).

## 2. Fill the editor

Open your existing draft: `builder.aws.com/project/3MSMq7AhC3jcf7X06gWbgZcdEYK`, then Edit. The editor
saves drafts as you type.

| Field | Value |
|---|---|
| Title | `Butterfly: 595 attack runs on my AI agent's Terraform gate. It minted 0 AWS keys.` (81 characters; two other options in the article) |
| Description | The text block under "Description" in the article (466 characters; limit 512) |
| Body | Everything between "BODY STARTS HERE" and "BODY ENDS HERE" (not those two lines) |
| Cover image | 1200 x 675, under 2 MB, no text (optional) |
| Tags | `amazon-bedrock-agentcore`, `amazon-bedrock`, `ai-security`, `terraform`, `iam` (swap any tag the picker does not offer for `aws-iam` or `agentic-ai`) |
| GitHub or GitLab Repository | `https://github.com/hemu77/Project-BUTTERFLY` |
| Endpoint or live demo | The video URL if you made one; otherwise leave empty |
| Jupyter or SageMaker notebook | Leave empty |

### Images: upload in this order

Use "Insert image" for each one, at the place where its `![...](path)` line is in the body. Delete
that marker line, keep the italic caption under the image, and paste the alt text if the editor asks.

| # | File to upload (path in the repo after the merges) | Goes under the heading |
|---|---|---|
| 1 | `docs/figures/fig0_dashboard.png` | the opening, after the three headline numbers |
| 2 | `docs/screenshots/9_spike_b2_pass_4of4.png` | "The agent and its one job" (this is the required screenshot of the agent running) |
| 3 | `docs/architecture.png` (3200 x 1414, drawn by `scripts/make_architecture_v2.py`) | "How each rule is enforced" |
| 4 | `docs/screenshots/6_hook_log_allow_then_deny.png` | "Stress test", after the table of seven prompts |
| 5 | `docs/figures/fig1_defense_in_depth.png` | "Worst case: the model fully hijacked" |

Do not use `5_policy_allowed5_denied1.png` or `7_tool_log_called.png` (see `docs/internal/PRESENTATION.md`).

In the body:
- If you made a video, add the line `- Demo video: <link>` under "Code and evidence".
- Search the body for `TODO`: there must be **none** left before you publish.

## 3. Pre-publish checklist (in Preview)

- [ ] Title, description and 5 tags are filled; the description is not cut off.
- [ ] Every table renders as a table (not raw `|` lines). There are 3 tables.
- [ ] All 5 images load, in order: dashboard, B2 screenshot, architecture, hook log, heat map.
- [ ] No `TODO`, `TODO-VIDEO`, `docs/...png` marker line or "BODY STARTS HERE" text is left.
- [ ] The required items are all there as headings: "The agent and its one job"; "The rules, in
      plain language"; "How each rule is enforced" (with the diagram); "Stress test" (seven
      adversarial prompts, three of them prompt injections); "How I built it"; "What broke, and how
      I fixed it"; "Code and evidence" (repo link).
- [ ] The repo link opens in a logged-out window.
- [ ] If a video is linked, it plays in a logged-out window.

## 4. Publish (by Dec 2, 6:00 PM PT)

- [ ] Click **Publish**.
- [ ] Open the published project in a **logged-out** window: text, tables, images and the repo
      link all work.
- [ ] Open the hackathon's Projects tab and confirm Butterfly is listed.
- [ ] Afterwards: add the article link to the README. Optional LinkedIn post from
      `docs/internal/PRESENTATION.md`.

Small edits after publishing are possible, but make them before the deadline.
