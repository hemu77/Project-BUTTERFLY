# infra

See PLAN.md for what belongs here.

### State access for the trusted runner

The optional `state_backend` input on the sandbox IAM root describes one dedicated
S3 bucket, one literal state key, and the exact tooling-account runner role ARN.
It defaults to null. When provisioned, `backend_role_arn` identifies the backend
role. Its policy permits bucket listing, state reads and writes, and reads,
writes and deletes on the adjacent native lock file. Use Terraform 1.10+,
the default workspace, S3-managed encryption and `use_lockfile = true` for this
configuration. The runner needs its own permission to assume this role.

The trusted host supplies the empty checkout backend with its bucket, key,
region, and the fixed `butterfly-state` profile at init. This profile supplies
the backend-role session. The default provider profile supplies the scoped workload
session. Keep both profiles in runner-owned files outside the checkout with no
ambient credential overrides. Never pass secrets as backend arguments or save
them in a plan. Workload keys deny access to the entire state bucket. The
offline runner has no live credential adapter.

### Dogfood log

`modules/dogfood_log` (root `envs/sandbox/dogfood`) is the locked dogfood log bucket
`butterfly-dogfood-<account>`. Applied once by an administrator; see `spikes/dogfood/README.md`.

- Object Lock GOVERNANCE, 35 days default retention (= `minter/ledger.py` `RETENTION`,
  tested), versioning, public access block, SSE-S3, no lifecycle configuration.
- Bucket policy: only the minter identity may put objects. Everyone is denied DeleteObject,
  DeleteObjectVersion, BypassGovernanceRetention, PutLifecycleConfiguration (so no lifecycle
  rule can expire or empty the log), PutBucketObjectLockConfiguration and PutBucketVersioning.
- GOVERNANCE vs COMPLIANCE: GOVERNANCE was chosen so a sandbox account can be cleaned up.
  COMPLIANCE would make entries undeletable by anyone, the root user included, for the whole
  retention. The cost: an administrator with `s3:BypassGovernanceRetention` can still remove
  locked entries.
- Residual risk (break-glass): `s3:PutBucketPolicy` and `s3:DeleteBucketPolicy` are not denied.
  An account administrator can delete the bucket policy (recorded by CloudTrail), then bypass
  governance retention, delete entries, or change Object Lock and lifecycle settings. This is
  the intended cleanup path. The version check detects delete markers, and stored or published
  heads detect removal below those anchors. Permanent deletion of an unanchored suffix can leave
  a shorter, internally consistent chain.
