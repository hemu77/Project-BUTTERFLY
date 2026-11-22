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
