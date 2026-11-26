# Dogfood run: real changes through the gate, logged in the locked store

PLAN.md WP7 acceptance: "dogfood hash chain verifies, 15+ real changes". AGENTS.md: the minter
writes each entry (ticket hash, plan hash, verdict, time, previous entry's hash) to an S3 bucket
with Object Lock, and DOGFOOD.md is exported from that store, never written by hand.

No model is involved. Each change is an author-written directory in `changes/`:

| File | What it is |
|---|---|
| `ticket.md` | the ticket (title line, body). `ticket_hash` = sha256 of these bytes, computed by code |
| `claim.json` | the confirmed claim without `ticket_hash` (`contracts/claim.schema.json`) |
| `desired.tfvars.json` | the whole canary state after the change (`tf/variables.tf`) |
| `expect` | `setup`, `apply` (gate must PASS and apply) or `refuse` (gate must refuse) |

Read and edit the tickets before you run: you are the author. `./run_changes.sh check` validates
every file offline (numbering, ticket body, claim schema, each change really changes something,
15 or more applies, at least one refusal).

## What runs

`00-setup` creates the canaries with a normal `terraform apply`, **outside Butterfly** (v1 cannot
create): twelve Lambda functions `bf-dogfood-fn-00..11`, three DynamoDB tables `bf-dogfood-tbl-0..2`
with point-in-time recovery, one security group `bf-dogfood-sg-0`. All tagged env=test,
role=worker, min_capacity=1, a per-type `group`, and `butterfly-dogfood=canary`. They use Spike A's
execution role `bf-spike-a-exec` and zip, so Spike A's `01_setup.sh` must have run.

Then every change goes through `spikes/spike_a/gate.py --dogfood` (the trusted runner,
`minter.runner.Runner`). Each one is planned with your credentials. The gate makes its own
private copy of the saved plan, recomputes the verdict, appends one log entry and, on PASS only,
mints a plan-derived key and applies:

| Changes | Expect | Outcome logged |
|---|---|---|
| 01 delete fn-11 with a claim for env prod | refuse | REFUSE (SIG-ENV) |
| 02 the plan deletes two functions, the claim allows one | refuse | REFUSE (SIG-OVERSELECT) |
| 03 table role tag worker to reader (protected tag) | refuse | NEEDS-TWO |
| 04 delete the security group (no backup lookup for that type) | refuse | UNKNOWN |
| 05-14 delete fn-00 to fn-09, one per change | apply | PASS |
| 15-18 table note tag v1 to v2 and back, two tables | apply | PASS |
| 19 delete tbl-2 (PITR backup) | apply | PASS |

That is 19 entries: 15 PASS (applied) and one of each refusal outcome. A refusal step runs the
gate with `--expect-refusal`: if its verdict were PASS, nothing is applied and no key is minted
(gate exit 8) and the run stops. After each applied change, `terraform plan -detailed-exitcode`
must show the estate equals that change's `desired.tfvars.json`.
`tests/test_dogfood.py` runs all 19 changes through the real Runner offline, with the same
claims and synthetic plans, and checks these outcomes and the chain.

## The log

- Bucket `butterfly-dogfood-<account>` (`infra/modules/dogfood_log`): Object Lock GOVERNANCE,
  default retention 1 day (= `minter/ledger.py` `RETENTION`), versioning on, public access
  blocked, SSE-S3, `project=butterfly`. The bucket policy lets only the minter identity put
  objects and denies DeleteObject, DeleteObjectVersion and BypassGovernanceRetention to everyone.
  Its name starts with `butterfly-`, so the existing `arn:aws:s3:::butterfly-*` pattern in
  `butterfly_arns` covers it: the deploy role and every minted key deny it, and the verdict refuses
  any plan touching it (SIG-SELF). The name is `engine.signatures.dogfood_bucket_name` (tested equal
  to the Terraform).
- Writer: gate.py builds `DogfoodLog(S3ObjectLockStore(...))` from the caller's own boto3 session
  (in the spike, the CloudShell role that stands in for the minter; it is also the only principal
  the deploy role trusts). A minted key is never used for the log.
- Order: one entry per `Runner.authorize` that has a trusted confirmation. Non-PASS verdicts log
  their outcome; any other failure after the confirmation logs UNKNOWN; a PASS entry is written
  **before** the single-use authorization exists, so no key can be minted without a PASS entry
  already in the log. Exactly one write is attempted. If it fails, the change is refused, no
  authorization is created and gate exits 7. Without a trusted confirmation there is no
  ticket hash to record, so the call is refused without an entry.

## Commands (CloudShell, us-east-1, the Spike A identity, never root)

Upload the repo; do not paste long lines (the browser terminal freezes).

```bash
cd spikes/spike_a && ./01_setup.sh && cd ../..   # if not already done in this CloudShell session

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
I_APPROVE=run-dogfood-changes ./run_changes.sh run      # ends by writing ../../DOGFOOD.md

# 3. Later exports: pass every Dogfood-Head you have published
EXPECT_HEAD="19:<hash>" ./run_changes.sh export

# 4. Remove the remaining canaries (outside Butterfly; the log bucket stays)
I_APPROVE=destroy-dogfood-canaries ./run_changes.sh teardown
```

`run` resumes: finished changes are listed in `~/.butterfly-spike-a/dogfood/progress`. If a change
stops the run, fix the cause, append it to `FAILURES.md` and rerun. A rerun of a change gates
again and appends one more entry (the log never forgets an attempt). Commit `DOGFOOD.md` and
`results/gate.json`, and put the printed `Dogfood-Head:` line in the commit message.

## Limits

- Lambda **updates** are not used: the provider's post-update read calls `lambda:GetFunction`,
  which every key denies (FAILURES.md 2026-11-22, open). The table tag updates and the table
  delete have not run live yet. Their read-backs need only the configuration reads the key grants,
  but a live failure stops the run and goes in FAILURES.md.
- The canary create (`setup`) and `teardown` run outside Butterfly: v1 cannot create, and the
  last function, table and security group sit at their group floor (`min_capacity=1`).
- The entry records the authorize outcome. If the runner refuses at apply time after a PASS (for
  example, evidence expired), the log still says PASS for that plan and `results/gate.json`
  records the refusal.
- Governance mode: a principal with `s3:BypassGovernanceRetention` that first removes the bucket
  policy could delete an entry. The hash chain, the version check and every published
  `Dogfood-Head` anchor detect it (`minter/ledger.py`). To delete the bucket at the end, remove
  the bucket policy and wait out the retention.
