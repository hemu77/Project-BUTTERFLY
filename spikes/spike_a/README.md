# Spike A: a real apply under a plan-derived key

Proves (or kills) the riskiest claim in PLAN.md. Runs in **AWS CloudShell**, us-east-1, as an
IAM user or Identity Center role with admin-like rights in a **sandbox account**. Every script
refuses to run as the account root user and says why. Every resource carries
`butterfly-spike=a`. Results are written to `results/*.json` (account id is never recorded
in full). Short-lived keys and plans live in `~/.butterfly-spike-a`, never in the repo.

Nothing here has been run against AWS: the scripts were syntax-checked (`bash -n`) and read for the
tag and root rules; the policy CLI they call is unit-tested (`tests/test_policy.py`).

## Before you start
1. `git clone` the repo into CloudShell. `python3 --version` should be 3.12+ (the policy
   builder needs it; if CloudShell has older, install 3.12 first).
2. Policies come from `python3 -m minter.policy --plan PLAN.json --claim CLAIM.json --mode session|role
   --out FILE --account-id ... --state-bucket ... --state-key ... --butterfly-arn ...` (called only from
   `build_policy` in `lib.sh`; each step's claim is written by `write_claim`). It parses the plan with
   `engine.effect.parse_plan` and exits non-zero, writing nothing, on UNKNOWN, a claim mismatch or
   PolicyTooLarge. Spike state is local, so the S3 state-backend grants are not exercised here.
3. Costs: everything is PAY_PER_REQUEST or free when idle; one secret is ~$0.40/month
   prorated. Run teardown the same day.

## Step order (exact)
| # | Script | What it does | Pass evidence |
|---|---|---|---|
| 1 | `./01_setup.sh` | installs Terraform 1.9.8 if absent, builds `build/fn.zip`, creates the tagged execution role `bf-spike-a-exec` with the CLI (no IAM type may appear in a plan), applies the spike estate (4 functions, 20 bulk functions, table, bucket, security group) and the IAM lockdown (`infra/envs/sandbox/iam`, in its own workspace `spike-a`), plants canary data | `results/setup.json` |
| 2 | `./03_apply_all.sh` (runs `03_apply.sh` for delete, update, create, replace; each calls `02_build_policy.sh`) | delete and update: plan, build the session policy, `aws sts assume-role --policy file://`, `terraform apply` of the saved plan under that key. create and replace: plan, and prove the builder REFUSES them (v1 must tier is delete and update only) | `results/applies.json`: delete and update `success`, create and replace `refused_as_expected`; `policy_sizes.json`; `packed_policy_size_percent` per apply |
| 3 | `./04_accessdenied.sh` | the update key: one in-plan control allowed; everything else denied (other function, table, bucket, IAM user/role/key, Butterfly deploy role, boundary) | `results/accessdenied.json` all PASS |
| 4 | `./05_data_reads.sh` | deploy key, plan role and developer role cannot read an object, object version, secret, parameter, table row, log event, or `lambda:GetFunction`; plan and developer also cannot mutate | `results/data_reads.json` all PASS |
| 5 | `./06_per_change_role.sh` | 20-function delete under a per-change role created by the minter-iam role with the boundary; polls once a second for the seconds from role creation to first assume and first authorised call | `results/per_change_role.json` |
| 6 | `./07_tag_deny.sh` | tagging or untagging `group`, `env`, `role`, `min_capacity` is denied on Lambda, DynamoDB, S3 and security group; non-protected tag is the control | `results/tag_deny.json` |
| 7 | `./08_boundary_negative.sh` | minter cannot create a role without the boundary or outside `butterfly-chg-`; a per-change role (identity policy `Allow *`) cannot create user, role or access key, drop or swap its boundary, assume the deploy role, delete the tagged decoy table `butterfly-decoy-spike-a` in Butterfly's namespace, or be assumed by anyone but the runner | `results/boundary_negative.json` |
| 8 | `./99_teardown.sh` | deletes only resources tagged `butterfly-spike=a` (each checked before delete): stray change roles, canary data, the exec role, the `butterfly-decoy-*` table; destroys the spike tf root and the IAM root's `spike-a` workspace (refuses if the live `butterfly-deploy` is untagged); reports, never deletes, anything untagged (e.g. a probe that was wrongly allowed) | `results/teardown.json`: `tagged_resources_left: 0` |

Each check script exits non-zero if any check fails. Do not weaken a check: copy the failure
into `FAILURES.md` with date, cause and fix.

## What this does not test
- Organizations SCPs (`infra/org/scp_*.json`): one account, no Organization. That is Spike C.
- Planning with the plan role. Plans use your credentials. `lambda:GetFunction` stays denied
  (decision, FAILURES.md 2026-11-22: it returns a code download URL); refresh gets
  GetFunctionConfiguration, GetPolicy, ListTags, ListVersionsByFunction instead. The provider's
  Lambda read calls GetFunction, so the **update** apply (it reads the function back) is
  PREDICTED to fail under the key, and so is any plan under `butterfly-plan` that refreshes a
  function. Record the outcome either way; do not allow GetFunction to make it pass.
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
