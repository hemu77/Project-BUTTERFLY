# minter

See PLAN.md (WP5) for what belongs here.

| File | What it does |
|---|---|
| `policy.py` | EffectSet to minted-key policy. CLI: `python3 -m minter.policy` (see below). |
| `action_map.py` | exact mutating and read actions per supported Terraform type |
| `ledger.py` | hash-chained dogfood log (S3 Object Lock) and single-use mint ledger |

## Policy CLI
```
python3 -m minter.policy --plan PLAN.json --claim CLAIM.json --mode session|role --out POLICY.json \
  --account-id 123456789012 --state-bucket BUCKET --state-key KEY --butterfly-arn ARN [--butterfly-arn ARN ...]
```
`PLAN.json` is `terraform show -json <planfile>`; the EffectSet comes from `engine.effect.parse_plan`.
Prints one JSON line (`chars`, `limit_chars`, `percent_of_limit`, `credential_path`). Writes the policy
only on success. Exit codes: 2 bad input, 3 UNKNOWN (plan, unsupported type, untrusted ARN), 4
PolicyTooLarge, 5 claim mismatch or wrong `--mode`, 6 engine not importable. The claim check is a
consistency guard, not the verdict; the minter recomputes the verdict.

## Decisions
- `lambda:GetFunction` is denied in every minted key, the plan role and the developer role (code
  download URL). Lambda refresh is predicted to break; Spike A confirms (FAILURES.md 2026-11-22).
- v1 must tier is DELETE and UPDATE only. CREATE and REPLACE raise `Unsupported` for every type,
  with no switch. `aws_s3_bucket` UPDATE is Unsupported too (s3:PutBucketTagging replaces the whole
  tag set, protected keys included).
- No Allow may carry `*` in a Resource except the reads with no resource-level support
  (`WILDCARD_RESOURCE_READS`, Resource exactly `["*"]`). `check_no_wildcard_grants` enforces this on
  every policy the builder returns.
- Protected tags are never changed with a minted key: the deploy role and the boundary deny the four
  keys on every tagging action (the comparator sends such changes to NEEDS-TWO).
- The minimum data-read deny list lives in `policy.py`; the Terraform list in
  `infra/modules/iam_workload` must cover it (enforced by `tests/test_infra.py`).

## Should tier (not built): creates
Design for later, kept here so nobody re-adds the removed wildcard path. A create is granted only on
the exact ARN it will have: the physical name is fixed in the plan (no name_prefix, no generated
names), so the ARN is known before apply and the grant has no `*`. Types whose ID is assigned by AWS
(security groups) stay unsupported. Created resources carry `butterfly-change=<ticket hash>` (known
before the plan; a plan cannot contain its own hash) as an extra condition, never as the only gate.
Lambda creates also need iam:PassRole of one exact execution role, behind
`should_tier_allow_lambda_create_passrole`. Replacement = exact-ARN delete + exact-ARN create.

## Dogfood head anchor (truncation)
A hash chain cannot show that its newest entries were removed. So the head is anchored outside the
bucket:
1. `python3 scripts/export_dogfood.py --bucket B [--expect-head COUNT:HASH ...]` writes DOGFOOD.md and
   prints `Dogfood-Head: <count> <hash>` (`DogfoodLog.head()`).
2. Every release commit message carries that line, unchanged, as a trailer.
3. The write-up quotes the latest `Dogfood-Head` line.
4. Each export passes every previously published anchor with `--expect-head`; it refuses if one is no
   longer in the chain (`DogfoodLog.has_anchor`). `MintLedger.head()` gives the same kind of digest for
   mint records.

Object versions: `S3ObjectLockStore` refuses a bucket whose versioning is not Enabled. `verify()` lists
object versions and flags any key with a delete marker or more than one version as tampered (a plain
DELETE of the newest entry is therefore caught without an anchor). `MintLedger.claim` refuses a nonce
whose key has any version or delete marker, before and after the write. A GOVERNANCE-bypass permanent
deletion of a version leaves no trace in the listing; the head anchor covers that.

Entries newer than the last published anchor can still be removed without detection.
