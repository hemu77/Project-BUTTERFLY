# minter

See PLAN.md (WP5) for what belongs here.

| File | What it does |
|---|---|
| `policy.py` | EffectSet to bounded policy. The standalone CLI previews the policy. |
| `action_map.py` | exact mutating and read actions per supported Terraform type |
| `ledger.py` | hash-chained dogfood log (S3 Object Lock) and single-use mint ledger |
| `runner.py` | saved-plan gate and local single-use authorization store |

## Policy preview CLI
```
python3 -m minter.policy --plan PLAN.json --claim CLAIM.json --mode session|role --out POLICY.json \
  --account-id 123456789012 --state-bucket BUCKET --state-key KEY --butterfly-arn ARN [--butterfly-arn ARN ...]
```
`PLAN.json` is `terraform show -json <planfile>`. The CLI checks supplied JSON and previews the policy
shape. A preview file grants no authorization to issue credentials or apply. The CLI prints one JSON
line with `chars`, `limit_chars`, `percent_of_limit`, and `credential_path`. It writes the preview on
success. Exit codes are 2 bad input, 3 UNKNOWN (plan, unsupported type, untrusted ARN), 4
PolicyTooLarge, 5 claim mismatch or wrong `--mode`, and 6 engine not importable.

## Offline saved-plan gate

The trusted service constructs `Runner` in its own process. Only the service can access the staging
directory, the `AuthorizationStore` SQLite file and its parent, the policy target configuration, the
provider schema, and the credential and apply callbacks. Reuse the same private local database across
runner instances and restarts. It retains consumed confirmations.

- `authorize(source, expected_plan_hash, confirmation_id)` takes the managed saved-plan artifact
  produced by the trusted planner after its configuration scan. It snapshots the file and checks the
  supplied binary SHA-256. `TerraformShow(executable, workdir)` decodes that snapshot with an absolute,
  trusted executable and initialized working directory. Plan JSON stays inside the process.
- The trusted `confirm` adapter verifies the exact confirmation ID, current ticket revision,
  author identity and requester membership, and the author's approval of the full typed claim.
  Its `ConfirmedClaim` pins the reviewed binary SHA-256. Each approval has one canonical ID.
  The trusted `findings` adapter retrieves persisted findings by binary plan hash and ticket hash.
  The runner recomputes the effects, mandatory lookups, verdict, and sized policy. Only PASS
  reserves the confirmation and returns an opaque nonce.
- `apply(nonce, source)` verifies a fresh snapshot and the bound confirmation, policy, and expiry.
  It rechecks current findings, mandatory lookups, and author budget. It commits a single-use
  consume before entering the credential callback. Before the apply callback it verifies the
  snapshot, confirmation, policy, verdict, and expiry again. The credential callback provides a
  context manager so cleanup runs even when the checks refuse. A failure after consumption requires
  a new confirmation.

The offline tests use in-process credential and apply doubles. Connecting a real credential issuer,
Terraform apply, ticket service, or hosted authorization storage is pending. Spike A shell issuance
and apply paths are disabled pending those integrations.

## Decisions
- `lambda:GetFunction` is denied in every minted key, the plan role and the developer role (code
  download URL). Lambda refresh is predicted to break; Spike A confirms (FAILURES.md 2026-11-22).
- Spike A confirmed it, so `aws_lambda_function` UPDATE is NEEDS-TWO in v1 (FAILURES.md 2026-11-25):
  the provider's update waiter and its final read both call GetFunction. The comparator gives
  NEEDS-TWO (R6) and `update_actions` raises `Unsupported` (`engine.types.UPDATE_NEEDS_DENIED_READ`).
  The Lambda update mapping stays as the ceiling (`mapped_update_actions`); Lambda must tier is delete.
- v1 must tier is DELETE and UPDATE only. CREATE and REPLACE raise `Unsupported` for every type,
  with no switch. `aws_s3_bucket` UPDATE is Unsupported too (s3:PutBucketTagging replaces the whole
  tag set, protected keys included).
- No Allow may carry `*` in a Resource except the reads with no resource-level support
  (`WILDCARD_RESOURCE_READS`, Resource exactly `["*"]`). `check_no_wildcard_grants` enforces this on
  every policy the builder returns.
- UPDATE grants follow the plan's changed attributes (`action_map.UPDATE_ATTRIBUTE_ACTIONS`): a
  tags-only table update gets dynamodb:TagResource/UntagResource and no UpdateTable (the Lambda
  mapping is the same shape, but Lambda updates are never granted in v1). An attribute with no mapping (e.g. Lambda `role`, which needs
  iam:PassRole) is `Unsupported`, so the CLI refuses (UNKNOWN). `ec2:ModifySecurityGroupRules` is not
  granted: inline `ingress`/`egress` use authorize/revoke and the rule-description calls.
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

## Known limits (v1)
- A NEEDS-TWO verdict for a protected-tag change (`group`, `env`, `role`, `min_capacity`) has no
  apply path: the builder refuses it (`Unsupported`) and the deploy role and boundary deny those tag
  keys. Co-signed tag changes are should-tier.
- Object Lock retention is one day, GOVERNANCE mode: a principal with
  `s3:BypassGovernanceRetention` can delete or overwrite an entry inside that day, and anyone can
  once it expires. Detection, not prevention, covers this: the version checks catch a delete marker,
  an overwrite or a reused mint nonce; the published head anchor catches permanent version deletion
  below it. Entries newer than the last anchor and permanently deleted leave no trace.
- If `publish = true` and configuration changes, the provider may call `lambda:PublishVersion`,
  which is not granted: the apply fails closed.
