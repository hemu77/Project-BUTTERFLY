# Publishing Butterfly on AWS Builder Center: author's steps

Deadline: **December 2, 2026, 11:59 PM PT** (2026-12-03 07:59 UTC). Late entries are disqualified.
**Aim to click Publish by December 2, 6:00 PM PT**, so there are almost 6 hours to spare.
All text comes from [BUILDER_CENTER_ARTICLE.md](BUILDER_CENTER_ARTICLE.md).

Only you can do steps that publish something or change visibility. Nothing below is automated.

## 1. Before you open the editor (Dec 1 to Dec 2 morning)

- [ ] B2 files are on `main`: `results/live_2026-12-01/spike_b2/`, `spikes/spike_b2/`, the B2 rows in
      `FAILURES.md`, and `docs/screenshots/9_spike_b2_pass_4of4.png`.
- [ ] Charts are on `main` in `docs/figures/`. Pick one for image 4 and fix its path and alt text in
      the article.
- [ ] This branch (`docs/article`) is merged, so `docs/architecture.png` and the article are on `main`.
- [ ] Secret scan of the repo **and its history** (for example `gitleaks detect` or `trufflehog git`):
      no keys, `.env`, Terraform state, `state.json` or CloudShell credential files. Check the
      screenshots for anything secret (account ID and name are visible; you accepted that).
- [ ] Make `hemu77/project-butterfly` **public** (GitHub, Settings, General, Danger Zone, Change
      visibility). Confirm GitHub shows the Apache-2.0 licence. This is a hard rule of the hackathon.
- [ ] In a private (logged-out) browser window, open the repo, `README.md`, `FAILURES.md`,
      `docs/PAID_RESULTS.md` and `spikes/spike_b2/README.md`. All must load.
- [ ] Optional: write one line on why you built it and add it after the opening paragraph of the body
      (for example: "I want to hand an agent real infrastructure work without handing it a key.").
- [ ] Optional: make the cover image (spec in the article).
- [ ] Optional: a 90 to 120 second video, **public** on YouTube, no music you lack rights to, no
      third-party logos. Storyboard: `docs/DEMO_SCRIPT.md` (shorten it).

## 2. Fill the editor

Open your existing draft: `builder.aws.com/project/3MSMq7AhC3jcf7X06gWbgZcdEYK`, then Edit. The editor
saves drafts as you type.

| Field | Value |
|---|---|
| Title | `Butterfly: I attacked my AI agent's Terraform gate 595 times. It minted 0 AWS keys.` (recommended; two other options in the article) |
| Description | The text block under "Description" in the article (439 characters; limit 512) |
| Body | Everything between "BODY STARTS HERE" and "BODY ENDS HERE" (not those two lines) |
| Images in the body | Upload the 5 images with "Insert image", in the order of the article's "Images in the body" table; put each where its `![...](path)` line is, and keep the italic caption under it |
| Cover image | 1200 x 675, under 2 MB, no text (optional) |
| Tags | `amazon-bedrock-agentcore`, `amazon-bedrock`, `ai-security`, `terraform`, `iam` (swap any tag the picker does not offer) |
| GitHub or GitLab Repository | `https://github.com/hemu77/project-butterfly` |
| Endpoint or live demo | The video URL if you made one; otherwise leave empty |
| Jupyter or SageMaker notebook | Leave empty |

In the body:
- Replace `TODO-VIDEO` with the video link, or delete that line.
- Search the body for `TODO`: there must be **none** left before you publish.
- Optional: turn the repo paths in the Links section into full GitHub links
  (`https://github.com/hemu77/project-butterfly/blob/main/<path>`).

## 3. Pre-publish checklist (in Preview)

- [ ] Title, description and 5 tags are filled; description fits.
- [ ] Every table renders as a table (not raw `|` lines).
- [ ] All 5 images load, in order: B2 summary, architecture, hook log, chart, CloudShell results.
      Screenshots 5 and 7 are not used.
- [ ] No `TODO`, `TODO-IMAGE`, `TODO-VIDEO`, `<dashboard>` or "BODY STARTS HERE" text is left.
- [ ] The repo link opens while logged out, and the repo is public with Apache-2.0.
- [ ] If a video is linked, it plays in a logged-out window.
- [ ] The article states the job, rules, enforcement, diagram, at least 5 adversarial prompts with
      an injection, the build process, and a rule that failed and its fix (all are headings in the body).
- [ ] At least one screenshot of the agent running (image 1, B2) is in the body.

## 4. Publish (by Dec 2, 6:00 PM PT)

- [ ] Click **Publish**.
- [ ] Open the hackathon's Projects tab and confirm Butterfly is listed. Open it logged out.
- [ ] Afterwards: update the README status line (repo public, article link). Optional LinkedIn post
      from `docs/PRESENTATION.md`.

Small edits after publishing are possible, but make them before the deadline.
