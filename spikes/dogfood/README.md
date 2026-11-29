# Dogfood run: real changes through the gate, logged in the locked store

PLAN.md WP7 acceptance: "dogfood hash chain verifies, 15+ real changes". AGENTS.md: the minter
writes each entry (ticket hash, plan hash, verdict, time, previous entry's hash) to an S3 bucket
with Object Lock, and DOGFOOD.md is exported from that store, never written by hand.

No model is involved. Each change is an author-written directory in `changes/` (and, for the
gated teardown, in `teardown/`):

| File | What it is |
|---|---|
| `ticket.md` | the ticket (title line, body). `ticket_hash` = sha256 of these bytes, computed by code |
| `claim.json` | the confirmed claim without `ticket_hash` (`contracts/claim.schema.json`) |
| `desired.tfvars.json` | the whole canary state after the change (`tf/variables.tf`) |
| `expect` | `setup`, `apply` (gate must PASS and apply) or `refuse` (gate must refuse) |

Read and edit the tickets before you run: you are the author. `./run_changes.sh check` validates
every file offline (numbering, ticket body, claim schema, each change really changes something,
15 or more applies, at least one refusal; teardown changes must all apply).

## What runs

`00-setup` creates the canaries with a normal `terraform apply`, **outside Butterfly** (v1 cannot
create): twelve Lambda functions `bf-dogfood-fn-00..11`, three DynamoDB tables `bf-dogfood-tbl-0..2`
with point-in-time recovery, one security group `bf-dogfood-sg-0`. All tagged env=test,
role=worker, min_capacity=1, a per-type `group`, and `butterfly-dogfood=canary`. They use Spike A's
execution role `bf-spike-a-exec` and zip, so Spike A's `01_setup.sh` must have run.

Then every change goes through `spikes/spike_a/gate.py --dogfood` (the trusted runner,
`minter.runner.Runner`). Each one is planned with your credentials. The gate makes its own
private copy of the saved plan, recomputes the verdict, appends one log entry and, on PASS only,
mints a plan-derived key, applies, and appends the apply result:

| Changes | Expect | Entries logged |
|---|---|---|
| 01 delete fn-11 with a claim for env prod | refuse | REFUSE (SIG-ENV) |
| 02 the plan deletes two functions, the claim allows one | refuse | REFUSE (SIG-OVERSELECT) |
| 03 table role tag worker to reader (protected tag) | refuse | NEEDS-TWO |
| 04 delete the security group (no backup lookup for that type) | refuse | UNKNOWN |
| 05-14 delete fn-00 to fn-09, one per change | apply | PASS, then APPLIED |
| 15-18 table note tag v1 to v2 and back, two tables | apply | PASS, then APPLIED |
| 19 delete tbl-2 (PITR backup) | apply | PASS, then APPLIED |
| teardown-gated: delete fn-10, delete tbl-0 | apply | PASS, then APPLIED |

The main run gives 34 entries: 15 applied changes (PASS + APPLIED each) and one entry for each
deliberate refusal. A refusal step runs the gate with `--expect-refusal`: if its verdict were
PASS, nothing is applied and no key is minted (gate exit 8), and the run stops. After each applied
change, `terraform plan -detailed-exitcode` must show that the estate equals that change's
`desired.tfvars.json`. `tests/test_dogfood.py` runs every change through the real Runner
offline, with the same claims and synthetic plans, and checks these outcomes and the chain.

## The log

- Bucket `butterfly-dogfood-<account>` (`infra/modules/dogfood_log`): Object Lock GOVERNANCE,
  35 days default retention (= `minter/ledger.py` `RETENTION`; each entry is also written with
  its own 35-day retain-until date), versioning on, public access blocked, SSE-S3,
  `project=butterfly`. Bucket policy: only the minter identity puts objects. Everyone is denied
  DeleteObject, DeleteObjectVersion, BypassGovernanceRetention, PutLifecycleConfiguration (no
  lifecycle rule can expire entries), PutBucketObjectLockConfiguration and PutBucketVersioning.
  The name starts with `butterfly-`, so the existing `arn:aws:s3:::butterfly-*` pattern in
  `butterfly_arns` covers it: the deploy role and every minted key deny it, and the verdict
  refuses any plan touching it (SIG-SELF). The name is `engine.signatures.dogfood_bucket_name`
  (tested equal to the Terraform).
- Writer: gate.py builds `DogfoodLog(S3ObjectLockStore(...))` from the caller's own boto3 session
  (in the spike, the CloudShell role that stands in for the minter; it is also the only principal
  the deploy role trusts). A minted key is never used for the log. `lib.sh` `gate` logs by default;
  `DOGFOOD=off` is a loud opt-out, used only by Spike A's probe steps 04 and 05.
- Entries: one per `Runner.authorize` that has a trusted confirmation. A non-PASS verdict logs its
  outcome; any other failure after the confirmation logs UNKNOWN; a PASS entry is written
  **before** the single-use authorization exists, so no key can be minted without a PASS entry
  already in the log. After a key is used, `Runner.apply` logs APPLIED or APPLY-FAILED for the same
  ticket and plan hash. If any write fails, gate exits 7: before a PASS, nothing is authorized; after
  an apply, the change happened but is not counted.
- Counting: a change counts as applied only when an APPLIED entry follows a PASS entry for the same
  ticket and plan hash. Counts are of distinct plan hashes, so a rerun or an unexpected PASS that was
  never applied does not inflate them. `export --min-applied 15` enforces WP7.
- DOGFOOD.md carries every full hash (ticket, plan, previous, entry).
  `python scripts/export_dogfood.py --verify-file DOGFOOD.md --expect-head COUNT:HASH` recomputes every
  entry hash and the chain and checks the anchor. An edit that does not recompute the hashes fails.
  Without an anchor (`--expect-head` for every published Dogfood-Head, or `--head-file`), the check
  only proves the file is self-consistent: someone who rewrites the whole history and recomputes the
  hashes also passes. So `--verify-file` refuses to run without an anchor unless you pass
  `--no-anchor`, which prints a warning. A test runs it on the committed DOGFOOD.md against every
  `Dogfood-Head:` trailer in the git history.
- Anchors: after every gate call and every export, the verified head is stored in
  `~/.butterfly-spike-a/dogfood/head`. Every later run and export must still contain it, so a log
  truncated below it is refused. With no stored head, `run`/`export` refuse unless you pass
  `--first-run`, and you should do that only for a brand-new log. Also pass every published
  `Dogfood-Head` with `EXPECT_HEAD="COUNT:HASH ..."`.

## Commands (CloudShell, us-east-1, the Spike A identity, never root)

Upload the repo; do not paste long lines (the browser terminal freezes).

```bash
cd spikes/spike_a && ./01_setup.sh && cd ../..   # if not already done this session

# 1. The log bucket (once, outside Butterfly). MINTER = the role ARN gate.py runs as:
#    aws sts get-caller-identity; for an assumed-role ARN use arn:aws:iam::<acct>:role/<role-name>.
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
export TF_PLUGIN_CACHE_DIR=/tmp/butterfly-tf-plugin-cache
terraform -chdir=infra/envs/sandbox/dogfood init
terraform -chdir=infra/envs/sandbox/dogfood apply \
  -var workload_account_id="$ACCOUNT" -var 'minter_writer_arns=["MINTER"]'

# 2. Changes
cd spikes/dogfood
./run_changes.sh check
I_APPROVE=run-dogfood-changes ./run_changes.sh setup
I_APPROVE=run-dogfood-changes ./run_changes.sh run --first-run   # brand-new log only; later: without it

# 3. Teardown: first through the gate where the floor allows, then the rest outside Butterfly
I_APPROVE=run-dogfood-changes ./run_changes.sh teardown-gated
I_APPROVE=destroy-dogfood-canaries-outside-butterfly ./run_changes.sh teardown

# Later exports (stored head checked automatically; add every published head)
EXPECT_HEAD="34:<hash>" ./run_changes.sh export
```

`run` resumes: finished changes are listed in `~/.butterfly-spike-a/dogfood/progress`, written
right after the gate's exit 0, before anything else. A pending drift check runs again on resume
before any later change. Starting a fresh estate after teardown also starts fresh progress.
If an earlier run applied a change but
stopped before recording it, a rerun finds an empty plan, records `applied-earlier` and does not
gate again, so no new entry is written. The usual cause is gate exit 7 after the apply (the
APPLIED write failed). In that case the change marked `applied-earlier` permanently has no APPLIED entry and never counts
toward `--min-applied`; nothing written later can add one. It counts only if its APPLIED entry was
already written before the run stopped (a stop between gate exit 0 and the progress line).
If you need it counted, make a new change through the gate. Any other rerun of a change gates again and appends entries, because the log keeps
every attempt. `DOGFOOD_RESET=1 ... setup` re-applies 00-setup and resets the progress with it
(the old file is kept as `progress.reset-<time>`; the log and its head are never reset). Commit
`DOGFOOD.md` and `results/gate.json`, and put the printed `Dogfood-Head:` line in the commit
message.

## Limits

- **GOVERNANCE, not COMPLIANCE.** GOVERNANCE was chosen so a sandbox account can be cleaned up:
  a COMPLIANCE-locked object cannot be deleted by anyone, the root user included, until its
  retention ends. The cost: an administrator with `s3:BypassGovernanceRetention` can still remove
  locked entries. The bucket policy denies that bypass to everyone, but it does not deny
  `s3:PutBucketPolicy` or `s3:DeleteBucketPolicy`. That is the documented break-glass: an
  administrator can delete the policy (CloudTrail records it) and then bypass retention. The hash
  chain and version check detect broken links, delete markers and extra versions. An independently
  stored or published `Dogfood-Head` detects changes through the anchored head. Removing an entire
  suffix newer than that head can leave verification passing.
- Retention is 35 days, to cover judging. After that, the bucket policy still protects entries.
- Lambda **updates** are not used: the provider's post-update read calls `lambda:GetFunction`,
  which every key denies (FAILURES.md 2026-11-22), so Lambda updates are NEEDS-TWO (decided 2026-11-25, FAILURES.md). The table tag updates and the table
  deletes ran live on 2026-11-29 (`DOGFOOD.md`, `results/live_2026-11-29/`). The first table tag
  update came back UNKNOWN on a lookup bug, fixed and re-run (FAILURES.md 2026-11-29). A live
  failure stops the run and goes in FAILURES.md.
- The canary create (`setup`) and the final `teardown` run outside Butterfly: v1 cannot create,
  and the last function, table and security group sit at their group floor (`min_capacity=1`), or
  have no backup lookup (security group). `teardown` needs its own approval phrase and prints why.
  Done on 2026-11-29: the gated deletes, then `teardown` destroyed the last 3 canaries (fn-11, tbl-1,
  sg-0) with the author's approval (`results/live_2026-11-29/dogfood_teardown_outside.log`). The
  operator's follow-up AWS check found no `bf-dogfood` functions, tables or security groups left
  (an observation, not in a log file).
- If the runner refuses at apply time after a PASS (for example, evidence expired), no key is
  issued and no apply entry is written: the PASS stands alone and is not counted.
- Spike A's probe steps (04, 05) run with `DOGFOOD=off`: a probe tests a key and is not a change,
  and a probe never sees the saved plan, so it cannot apply. 06's 20-function delete is a logged
  change on the normal gate path.
