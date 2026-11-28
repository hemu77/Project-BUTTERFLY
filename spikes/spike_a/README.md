# Spike A: a real apply under a plan-derived key

Every plan-derived key in this spike comes from the trusted runner (`minter.runner.Runner`),
wired to live AWS by `gate.py`: the runner re-shows its private copy of the saved plan,
recomputes the verdict, builds the policy, records a single-use authorization, then issues the
key (session policy on `butterfly-deploy`, or a per-change role made by `butterfly-minter-iam`
and deleted afterwards) and applies. `04` and `05` run their probes under a runner-issued key
for the table update plan (`update_table`). `07` and `08` test the IAM controls with hand-written probe policies; they
never get a plan-derived key. Spike stand-ins: the operator confirms the claim (the co-sign
endpoint is WP5), no agent findings (WP6), daily budget 0 (no ledger yet). Run in AWS
CloudShell in us-east-1 as an IAM Identity Center user, never root. Resources are tagged
`butterfly-spike=a`. STS issues keys for at least 900 s, so a key can outlive its runner
authorization by the seconds the runner already used; `gate.json` records them.

## Offline policy preview

```bash
./02_build_policy.sh PLAN_JSON OUT_PREVIEW_JSON session|role LABEL ACCOUNT_ID
```

A local preview only: no AWS call, no key. No live step uses it. Use Python 3.12 and an
appropriate fixture for the label and account ID. The update fixture expects `timeout` to
change to `5` (a Lambda update now previews as a refusal: NEEDS-TWO in v1); the update_table
fixture expects `table_class` to change to `STANDARD_INFREQUENT_ACCESS`. The script writes policy sizes to `results/policy_sizes.json`.

## Planned live verification

Run in CloudShell, us-east-1, as an IAM Identity Center user (never root). Upload the files;
do not type long lines into the CloudShell browser terminal (it froze).

Environment:
- `01_setup.sh` builds `~/.butterfly-venv` (Python 3.12+, boto3, jsonschema, python-hcl2).
  CloudShell's own python3 is a virtualenv, so `pip --user` does not work. `lib.sh` puts the venv
  first on `PATH`.
- The Terraform provider cache is `/tmp/butterfly-tf-plugin-cache` (CloudShell home is 1 GB).
  `/tmp` is wiped on restart: **after a CloudShell restart, rerun `./01_setup.sh` first.**
- Rerunning `01_setup.sh` keeps the estate as the earlier steps left it: if the spike Terraform
  state already lists resources, the estate apply is skipped (re-applying `initial` would recreate
  the deleted function, reset fn-0's timeout and make the saved plans stale). `SPIKE_RESET=1
  ./01_setup.sh` re-applies `initial`; then rerun from step 2. The IAM apply is rerun (no
  change if nothing drifted). Each canary step skips if the thing exists and is tagged
  `butterfly-spike=a`, stops if it exists untagged, and stops on any CLI error other than a
  clear "not found".
- Spike state is local (`spikes/spike_a/tf`); there is no separate state credential set.

Keys: every plan-derived key comes from `gate` (`lib.sh`) -> `gate.py` -> `minter.runner.Runner`.
No script assumes the deploy role itself (08's trust probe is the one exception: no session
policy, one AssumeRole). `gate.py` exit codes:

| Exit | Meaning |
|---|---|
| 0 | applied (or probe ran) under the runner's key |
| 3 | other runner refusal or adapter error (e.g. missing module, AWS error). Never an expected refusal |
| 4 | apply or probe failed under the key |
| 5 | verdict was not PASS (e.g. SIG-WRONGTARGET) |
| 6 | policy builder refused the action (`Unsupported`) |
| 7 | dogfood log write failed: fail closed (before a PASS: no authorization, no key; after an apply: the change is not counted as applied) |
| 8 | `--expect-refusal` (deliberate refusals) and the verdict was PASS: not applied, no key minted |
| 9 | the Lambda update probe received a refusal other than its required NEEDS-TWO verdict |

`gate` writes to the locked dogfood log by default (`--dogfood`; the bucket from `infra/envs/sandbox/dogfood` must exist, or gate exits 7). `DOGFOOD=off` opts out and is printed as a warning on every gate call; `04` and `05` set it because a probe tests a key rather than makes a change (`gate.py` refuses `--probe` with `--dogfood`, and a probe never sees the saved plan, so it is not handed the snapshot (the key still permits in-plan actions; probe scripts must not mutate)). `06` is a real 20-function delete: it runs on the normal, logged gate path, with `--before-apply` waiting under the same key for the per-change role's policy to propagate. To rerun `03` before the log bucket exists, run it with `DOGFOOD=off`. See `spikes/dogfood/README.md`. Exit 2 means the caller is root. Each gate run appends a record (status, reason, cause, policy

If a `--before-apply` script fails, `results/gate.json` records `applied: false` while the log records `APPLY-FAILED` for that plan. Both are correct: nothing was applied by the runner, and the failed attempt is logged.
length, credential path, seconds) to the file the script passes: `results/applies.json` (03),
`results/gate.json` (04, 05), `results/per_change_role.json` (06).

| # | Script | What it does | Pass evidence |
|---|---|---|---|
| 1 | `./01_setup.sh` | venv, Terraform 1.9.8 if absent, `build/fn.zip`, tagged exec role `bf-spike-a-exec` (CLI; no IAM type may appear in a plan), spike estate (4 functions tagged `role=worker`, 20 bulk, table, bucket, security group), IAM lockdown (`infra/envs/sandbox/iam`, workspace `spike-a`), canary data | `results/setup.json` |
| 2 | `./03_apply_all.sh` (runs `03_apply.sh` for delete, update, update_table, create, replace) | each: plan with your credentials, check the plan summary, write the claim, `gate`. delete and update_table (spike table `table_class` toggle): the runner applies the saved plan under its key. update (Lambda fn-0 timeout), create and replace: the runner must refuse (v1 must tier is delete and update; Lambda updates are NEEDS-TWO, FAILURES.md 2026-11-25) | `results/applies.json`: delete and update_table `success` (gate exit 0); update `refused_as_expected` (gate exit 5 only); create and replace `refused_as_expected` (gate exit 5 or 6; exit 3 is a failure) |
| 3 | `./04_accessdenied.sh` | `gate` with a probe under the update_table key: an in-plan read of the table allowed; everything else denied (fn-0 and other functions, table tagging, bucket, IAM user/role/key, Butterfly deploy role, boundary) | `results/accessdenied.json` all PASS; `results/gate.json` |
| 4 | `./05_data_reads.sh` | runner key (via `gate`), plan role and developer role cannot read an object, object version, secret, parameter, table row (GetItem, Scan, PartiQL `execute-statement` SELECT, `transact-get-items`), log event, or `lambda:GetFunction`; plan and developer also cannot mutate | `results/data_reads.json` all PASS; `results/gate.json` |
| 5 | `./06_per_change_role.sh` | 20-function delete via `gate` on the role path (per-change role made by minter-iam with the boundary), logged in the dogfood log; a `--before-apply` wait script under the key times role creation to first assume and first authorised call, then the runner applies | `results/per_change_role.json` |
| 6 | `./07_tag_deny.sh` | hand-written probe policy (no plan key): tagging or untagging `group`, `env`, `role`, `min_capacity` is denied on Lambda, DynamoDB, S3 and security group; a non-protected tag is the control | `results/tag_deny.json` |
| 7 | `./08_boundary_negative.sh` | hand-written probe policy: minter cannot create a role without the boundary or outside `butterfly-chg-`; a per-change role (identity policy `Allow *`) cannot create user, role or access key, drop or swap its boundary, assume the deploy role, delete the tagged decoy table `butterfly-decoy-spike-a`, or be assumed by anyone but the runner | `results/boundary_negative.json` |
| 8 | `./99_teardown.sh` | deletes only resources tagged `butterfly-spike=a` (each checked before delete): stray change roles, canary data, the exec role, the `butterfly-decoy-*` table; destroys the spike tf root and the IAM root's `spike-a` workspace (refuses if the live `butterfly-deploy` is untagged); reports, never deletes, anything untagged | `results/teardown.json`: `tagged_resources_left: 0` |

Each check script exits non-zero if any check fails. Do not weaken a check: copy the failure
into `FAILURES.md` with date, cause and fix.

Live so far (2026-11-22): the first delete was refused with SIG-WRONGTARGET (fixture tagged
`role=primary`; now `role=worker`), then applied under a session-policy key. The update failed
as predicted: the provider's post-update waiter calls `lambda:GetFunction` (403).

Decided 2026-11-25 (FAILURES.md): Lambda updates are NEEDS-TWO in v1. The provider's update
waiter and its final read both call GetFunction, which returns a code download URL and stays
denied. The live must-tier update is now a DynamoDB update (`update_table`, which toggles the
spike table's `table_class`).

### Rerun after the Lambda update decision (human, CloudShell)

Upload the updated repo first (do not type long lines). After a CloudShell restart, run
`./01_setup.sh` first (it keeps the estate). Then:

```bash
cd ~/bf/spikes/spike_a
./03_apply.sh update        # must print "Lambda update refused ... (NEEDS-TWO)"; gate exit 5
./03_apply.sh update_table  # must apply under a runner key; gate exit 0
./04_accessdenied.sh        # probes now run under the update_table key
./05_data_reads.sh
```

Do not rerun `03_apply.sh delete` (fn-3 is already gone, so its plan has no delete and the step
stops). `update` and `update_table` read fn-0's timeout and the table class live (`live_state`
in `lib.sh`): the Lambda plan asks for 7 (or 5 if it is already 7), and `table_class` toggles
between `STANDARD` and `STANDARD_INFREQUENT_ACCESS`. DynamoDB allows two class changes per table
in 30 days, so do not rerun `update_table` more than once more in that window. Expected records
in `results/applies.json`: `update` `refused_as_expected` with `gate_exit` 5 (verdict reasons
include R6 "needs lambda:GetFunction read-back"), `update_table` `success`. Anything else
(including a 403 in the table apply) goes into FAILURES.md; do not widen a policy.

## What this does not test
- Organizations SCPs (`infra/org/scp_*.json`): one account, no Organization. That is Spike C.
- Planning with the plan role. Plans use your credentials. `lambda:GetFunction` stays denied
  (decision, FAILURES.md 2026-11-22: it returns a code download URL); refresh gets
  GetFunctionConfiguration, GetPolicy, ListTags, ListVersionsByFunction instead. The provider's
  Lambda read calls GetFunction, so a Lambda **update** apply (it waits on and reads the function
  back) failed under the key (confirmed live) and is now NEEDS-TWO, and any plan under
  `butterfly-plan` that refreshes a function is predicted to fail. Do not allow GetFunction to
  make it pass.
- KMS `Decrypt` (needs a customer key, which costs $1/month). Covered via the SSM
  SecureString read, which also needs the AWS-managed key.
- `s3:PutBucketTagging` is denied outright to non-deploy roles (it replaces the whole tag set),
  so Terraform tag edits on buckets cannot run under a per-change role.
- Creates and replacements are not applied: v1's must tier is delete and update only (decision
  2026-11-22). The builder refuses them (`Unsupported`); step 2 records that refusal. PLAN.md's
  "one create, one replacement" moves to the should tier.
- Protected tags (`group`, `env`, `role`, `min_capacity`) cannot be changed by any minted key or
  per-change role: the deploy role and the boundary deny it explicitly; `s3:PutBucketTagging` is
  denied outright (it replaces the whole tag set), so S3 bucket tag updates are not supported.
