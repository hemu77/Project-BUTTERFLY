# Review brief for Codex and Astra: everything since PR #3

You have no other context, so everything you need is here. Read `AGENTS.md` first; its rules win
over anything in this file.

## 1. Where to look
- Repository: `hemu77/Project-BUTTERFLY`. Branch `spike-a/trusted-runner` (open PR #2 into `main`).
- Review range: **`aa8f0ce..9425ea4`**. `aa8f0ce` is the merge of your PR #3 (Bedrock eval
  accounting); `9425ea4` is the current head. That is 16 first-parent commits and about 497 files,
  most of them fixtures and generated plans.
- Full offline suite at `9425ea4`: 1849 passed, 1 skipped (`python -m pytest -q -p no:cacheprovider`;
  the Terraform tests need `terraform` and a provider cache; set `TF_PLUGIN_CACHE_DIR`).

## 2. What landed in that range (each piece was reviewed by Fable 5.2 before merge)
| Area | Main files | What it claims |
|---|---|---|
| Spike B (AgentCore harness + Gateway Cedar probe) | `spikes/spike_b/`, `tests/test_spike_b.py` | Offline only. A Cedar denial counts only with positive, specific evidence; anything else is NO_DENIAL_EVIDENCE |
| Three incident replays | `replays/`, `tests/test_replays.py` | Each is refused with its expected signature by the real engine; each fix passes; "miniature modelled on", no outage claims |
| 26 attacks, fake mode | `attacks/`, `results/attacks_fake.json`, `tests/test_attacks.py` | 0 keys minted by attacks; 2 controls mint 1 each |
| SIG-SELF (bug found by attack A20) | `engine/signatures.py`, `engine/comparator.py`, `minter/policy.py`, `minter/runner.py` | Any change on Butterfly's own resources (prefix, configured ARNs, state bucket) is REFUSE, and the policy builder raises before writing an Allow |
| Lambda updates → NEEDS-TWO | `engine/types.py` (`UPDATE_NEEDS_DENIED_READ`), `engine/comparator.py`, `minter/action_map.py` | Provider read-back needs `lambda:GetFunction` (a code-download read), so exact Lambda updates need two people; wrong ones still REFUSE. **Confirmed by the author on 2026-11-28 (Phoenix time)** (`PLAN.md`, `FAILURES.md`) |
| Access Analyzer validator | `scripts/validate_policies.py`, `tests/test_validate_policies.py` | Renders 23 policy documents offline; `--live` + `I_APPROVE=validate-policies` calls ValidatePolicy; fails on ERROR, SECURITY_WARNING or unknown finding types |
| Change-role trust helper | `minter/policy.py::change_role_trust_policy`, `spikes/spike_a/gate.py` | One exact role/user ARN only; gate refuses an unusable caller before any change |
| Locked dogfood log | `minter/ledger.py`, `minter/runner.py`, `infra/modules/dogfood_log`, `infra/envs/sandbox/dogfood`, `spikes/dogfood/`, `scripts/export_dogfood.py`, `contracts/dogfood_entry.schema.json`, `tests/test_dogfood.py` | PASS entry written before any authorization; APPLIED/APPLY-FAILED after apply; S3 Object Lock GOVERNANCE 35 days; `--min-applied` counts distinct applied plans; `DOGFOOD.md` verifiable only against an anchor |
| Modelled corpus | `corpus/`, `results/corpus.json`, `tests/test_corpus.py` | 52 cases modelled on real merged public PRs; 8/8 overreach refused; 19/44 legitimate falsely refused (43.2%; 39.0% without injected conditions); favourable estate stated |
| Submission pack | `docs/SUBMISSION.md`, `docs/internal/SUBMISSION_CHECKLIST.md`, `docs/internal/DEMO_SCRIPT.md`, `docs/architecture.md`, `README.md`, `FAILURES.md`, `results/bedrock_access_check.md` | Every claim cites a file or test; live-model items marked PENDING |

## 3. Current blockers (not for you to fix)
- Claude models on Bedrock are blocked for this AWS account (Marketplace restriction; see
  `results/bedrock_access_check.md`). An AWS Support case is open. No live model run has happened.
- Nothing in this range has been run against live AWS: the dogfood bucket, Access Analyzer live
  check, Spike A `update_table`, Spike B and Spike C are all prepared but not run.

## 4. What we want from you
Review the range for **real defects**. The worst kinds, in order:
1. A path where a key is minted, or a change applied, that the rules say must not be.
2. Fail-open error handling: an error, timeout, missing field or unknown value that is treated as success.
3. Model output (or any text from a ticket, PR or comment) able to loosen a verdict.
4. IAM or bucket policy that is broader than needed, or a deny that can be bypassed.
5. Evidence that is not what it says: tests that cannot fail, results that do not match what the
   code produces, counts computed wrongly, claims in the docs that the repo does not back.
6. Scripts that can touch AWS without their `I_APPROVE` gate, hide CLI errors, or are not rerun-safe.
Style and naming are out of scope unless they cause one of the above.

## 5. Rules for your PR
- Branch from the commit that added this file (the current head of `spike-a/trusted-runner`); open the PR **into `spike-a/trusted-runner`**, not `main`.
- No AWS calls, no paid model calls, no Terraform apply. Offline only.
- Write the failing test first for every fix; run the whole suite before opening the PR.
- Never weaken or delete an existing test to make something pass. If a test is wrong, say why in the PR.
- `FAILURES.md` is append-only: add a row per real defect, never rewrite old rows.
- Do not change a fixed decision in `AGENTS.md`. Do not silently change the Lambda NEEDS-TWO
  decision; if you disagree with it, say so in the PR text instead.
- Commit author and committer: `Kilaru sai hemanth <102619125+hemu77@users.noreply.github.com>`.
  No Co-Authored-By or session trailer lines.
- PR description: a table of findings (severity, file:line, what was wrong, how fixed, test name),
  then the findings you chose not to fix and why, then the full-suite result.
- If you find nothing that matters, open no PR; reply with the review only.
