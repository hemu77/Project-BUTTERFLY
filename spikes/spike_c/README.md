# Spike C: Organizations SCPs bite in the member accounts

This folder covers the SCP part of Spike C. The other Spike C items are not covered here: the
Anthropic use-case form, the first message to Haiku 5.5 and GPT-6 Luna, budget alerts, and the
coding agent's GitHub identity.

Steps 1 to 3 ran on 2026-11-28: two member accounts created, both SCPs attached, and 13/13 probes
denied with the SCP named in each error (`results/accounts.json`, `results/scps.json`,
`results/probes.json`). Step 4 (teardown) has not run. A human runs each step in AWS CloudShell (us-east-1),
signed in to the management account. Use an IAM user or an IAM Identity Center role, never
the root user.

## Why this needs new accounts

- Today there is one AWS account: `999988887777`. It is the management account of
  Organization `o-exampleorg1`.
- SCPs never apply to the management account. If you attach an SCP there, it proves nothing.
- AGENTS.md also says nothing runs in the management account.
- So the SCPs can only be tested in member accounts. PLAN.md already plans two of them:
  - **tooling** (`butterfly-tooling`): runs the minter, runner and agent. It gets
    `infra/org/scp_tooling.json`.
  - **workload** (`butterfly-workload`): holds the estate, the deploy role, the boundary and
    the per-change roles. It gets `infra/org/scp_workload.json`.
- The scripts call Organizations, and those calls must come from the management account. They
  only read and change Organizations settings. They create no IAM resources and nothing that
  runs in the management account. The SCP objects are stored by Organizations, which belongs
  to the management account.

## Decisions a human must make (AGENTS.md rule 7)

Each step that changes something will not run until you set a variable that says you approve
it. This includes the probe step, because it creates test roles and a policy in the member
accounts. Step 1 needs its variable only when it has to create an account; re-running it
when both accounts already exist only reads.

### 1. Create two member accounts (`01_accounts.sh`, `I_APPROVE=create-member-accounts`)

**Command used**

```
aws organizations create-account --email ... --account-name butterfly-tooling|butterfly-workload
    --role-name OrganizationAccountAccessRole --iam-user-access-to-billing DENY
    --tags Key=butterfly-spike,Value=c
```

**E-mail addresses**

- Each account needs its own e-mail address, and that address must never have been used for
  any other AWS account.
- The address becomes the account's root-user login. Use an inbox you control and check.
- Plus-addressing is the usual choice, for example `you+bf-tooling@yourdomain` and
  `you+bf-workload@yourdomain`. It only works if your mail provider delivers `+` addresses. If
  you are not sure, test it first.
- The scripts do not save the addresses anywhere.

**Names**

The scripts use fixed names: `butterfly-tooling` and `butterfly-workload`.

**Root user of the new accounts**

- AWS sets no password for it. Leave it that way.
- If you ever need to sign in as root, use "Forgot password" with the account's address.
- Access goes through `OrganizationAccountAccessRole`. AWS creates this role in the new account
  with AdministratorAccess. Only principals in the management account can assume it.

**Cost**

- Creating accounts and using Organizations and SCPs cost nothing.
- The spike also creates only free things in the member accounts: IAM roles with no
  permissions, and one IAM policy.
- Charges in member accounts go on the management account's bill (consolidated billing).

**Quotas**

- The default limit is 10 accounts per Organization. AWS says new Organizations can have a
  lower limit.
- At most 5 account creations can run at once.
- Closed accounts still count toward the account limit.

**Keep the accounts or close them?**

WP2 needs these same two accounts. The recommended teardown keeps them: it removes only the
spike's SCPs and test fixtures. Closing an account is a separate decision.

### 2. Enable SCPs and attach them (`02_attach_scps.sh`, `I_APPROVE=attach-scps`)

- If SCPs are not yet enabled on the root, this step enables them with
  `aws organizations enable-policy-type --policy-type SERVICE_CONTROL_POLICY`. Enabling attaches
  the AWS-managed `FullAWSAccess` policy everywhere. That policy denies nothing, but it is still
  an Organizations change.
- The step then:
  - creates `butterfly-spike-c-scp-tooling` and `butterfly-spike-c-scp-workload` from the JSON
    files, tagged `butterfly-spike=c`;
  - attaches each one only to its own member account. The step stops if a spike policy is
    attached anywhere else.

### 3. Run the probes (`03_probe.sh`, `I_APPROVE=probe-spike-c`)

This step creates, in each member account, two IAM roles with no permissions. In workload it
also creates a stand-in IAM policy `butterfly-chg-boundary` that denies everything. All are
tagged `butterfly-spike=c`. It then makes the harmless probe calls described below.

### 4. Teardown (`99_teardown.sh`, `I_APPROVE=teardown-spike-c`)

This step detaches and deletes the spike's SCPs and member-account test fixtures. It deletes
nothing that lacks the `butterfly-spike=c` tag.

### 5. Closing the accounts (only if you decide to)

The teardown script prints the closing commands but never runs them:

```
aws organizations close-account --account-id <id> --region us-east-1
```

**Caveats before closing** (from the AWS CloseAccount API reference and the Account
Management guide):

**What happens after closing**

- Closing is asynchronous. The account goes to `PENDING_CLOSURE`, then to `SUSPENDED`.
- For **90 days** after closing (the post-closure period), you can reopen the account only by
  contacting AWS Support. After 90 days it is closed for good and any resources left in it
  are deleted.
- It may take a few days after that for the account to leave the Organization.

**E-mail address**

- After closing, the account's e-mail address **cannot be used as the primary address of
  another AWS account**.
- If you want to reuse an address, change the account's address before you close it.

**Account limit**

- Closed accounts still count toward the Organization's account limit.
- Within a rolling 30-day window you can close the higher of 250 accounts or 20% of member
  accounts, up to a maximum of 1,000.

**Billing**

You may still get a bill the month after closing, for usage before the close.

## Steps, in order

Run these from the repo root in CloudShell (`cd spikes/spike_c`). Every script:

- uses `set -euo pipefail`;
- refuses to run as root;
- refuses to make Organizations calls unless the caller is in management account
  `999988887777` of Organization `o-exampleorg1`.

| # | Command | What it does | What it proves | Evidence |
|---|---|---|---|---|
| 1 | `TOOLING_EMAIL=... WORKLOAD_EMAIL=... I_APPROVE=create-member-accounts ./01_accounts.sh` | Checks that the Organization has all features enabled (SCPs need it). Reuses an ACTIVE account that has the right name, or polls a request already in progress, or creates the account. Polls `describe-create-account-status` until `SUCCEEDED` or `FAILED`. Then waits until `OrganizationAccountAccessRole` can be assumed. | The Organization has separate tooling and workload accounts, and the management account stays empty. | `results/accounts.json` (IDs and names only) |
| 2 | `I_APPROVE=attach-scps ./02_attach_scps.sh` | Enables SCPs on the root if needed. Creates each policy, or updates it if the file changed (only a tagged policy is ever updated). Attaches `scp_tooling.json` to tooling and `scp_workload.json` to workload. | The real policy files are accepted by Organizations and attached only to member accounts. | `results/scps.json` |
| 3 | `I_APPROVE=probe-spike-c ./03_probe.sh` (wait about 1 minute after step 2) | Assumes `OrganizationAccountAccessRole` in each member account. That role has AdministratorAccess, so only an SCP can deny it. Sets up tagged fixtures. Then, for **every Deny statement**, runs a control call and a harmless probe (see below). | Each organisation-level deny bites, even against an administrator. | `results/probes.json` |
| 4 | `I_APPROVE=teardown-spike-c ./99_teardown.sh` | Detaches and deletes the tagged spike SCPs, then deletes the tagged fixtures in each member account. It deletes the fixtures after the SCPs because the SCPs deny deleting some of them. Then counts the tagged spike resources still present and fails if any remain. Prints, but does not run, `close-account` and `disable-policy-type`. | Teardown leaves nothing from the spike behind. | `results/teardown.json` (`tagged_resources_left` is counted, must be 0) |

Every step can be run again safely. If step 3 fails right after step 2, wait a minute and run
it again, because SCP changes can take a short time to take effect. If it still fails, do not
loosen anything. Record it in `FAILURES.md` with the date, cause and fix.

### The probes (step 3)

Each probe is matched to a Deny statement by its Sid. `tests/test_spike_c.py` checks that:

- every Deny Sid in each SCP file has a probe in the right account;
- the probe's action is listed in that statement;
- the probe's resource matches the statement's `Resource` pattern.

| Account | Sid | Probe (expected: AccessDenied) | Control (expected: not AccessDenied) |
|---|---|---|---|
| tooling | DenyMinterLambdaChanges | `lambda untag-resource` on `function:butterfly-minter` (tag key that is never set) | same on `bf-spike-c-control` (ResourceNotFound) |
| tooling | DenyMinterRoleChanges | `iam untag-role` on `butterfly-minter-spike-c-probe` | same on an absent role (NoSuchEntity) |
| tooling | DenyMinterPolicyChanges | `iam delete-policy-version` v1 on absent `policy/butterfly-minter-spike-c-probe` (skipped as FAIL if it exists) | same on an absent policy |
| both | DenyExemptRoleNameSquatting | `iam create-role butterfly-release` (tagged) | `create-role` on the existing control role (EntityAlreadyExists) |
| both | DenyAssumeChangeRoleUnlessRunner | `sts assume-role` into fixture `butterfly-chg-spike-c-target` | `assume-role` into fixture `bf-spike-c-control-target` (same trust policy; succeeds) |
| workload | DenyDeployRoleChanges | `iam untag-role butterfly-deploy` | same on an absent role |
| workload | DenyBoundaryPolicyChanges | `iam delete-policy-version` v1 on fixture `butterfly-chg-boundary` (if wrongly allowed: DeleteConflict, because v1 is the default) | same on an absent policy |
| workload | DenyBoundaryRemovalOrSwapOnChangeRoles | `iam delete-role-permissions-boundary` on the change-role fixture | same on the control role |
| workload | DenyCreateChangeRoleWithoutBoundary | `iam create-role butterfly-chg-spike-c-noboundary` with no boundary | `create-role` of the change-role fixture with the boundary (EntityAlreadyExists) |
| workload | DenyOtherCoreRoleChanges | `iam untag-role butterfly-plan` | same on an absent role |
| workload | DenyMinterIdentityPolicyChanges | `iam delete-policy-version` v1 on absent `butterfly-minter-identity` (skipped as FAIL if it exists) | same on an absent policy |

**Fixtures** (all tagged `butterfly-spike=c`):

- two roles in each member account, with no permissions and a trust policy that allows only
  that account;
- in workload, an IAM policy `butterfly-chg-boundary` that denies everything. It stands in for
  the real boundary.

The teardown deletes the stand-in boundary. WP2's Terraform creates the real one later. If a
real, untagged `butterfly-chg-boundary` already exists, step 3 refuses to run.

**How a probe passes:** the call returns `AccessDenied*`, and at least one of these is true:

- the error message names a "service control policy";
- the matching control call was not denied.

A probe fails if the call succeeds, or if it gets any other error, such as NoSuchEntity. That
would mean the SCP was not checked before the resource lookup. `probes.json` records the
error code, whether the SCP is named, the control result and the message.

**If a probe is wrongly allowed:**

- an untag call changes nothing, because the tag key is never set;
- a create-role call makes a tagged role with no permissions, which the teardown deletes;
- assume-role output is thrown away, so no keys are printed.

## Pass criteria (PLAN.md, Spike C)

> Create an Organization with tooling and workload member accounts (management stays empty);
> apply one organisation-level deny and confirm it bites.

These are met when all of the following hold:

1. `accounts.json` lists two ACTIVE member accounts that are different from each other and from
   `999988887777`.
2. `scps.json` shows each policy attached only to its own member account.
3. `probes.json` has `"pass": true`, with all 13 probes PASS: 5 in tooling and 8 in workload.
   This goes beyond PLAN.md's "one deny": every Deny statement is shown to bite.
4. The management account has no workload resources. The spike creates nothing there except the
   SCP objects.

## Things I could not confirm without AWS (check during the run)

- **SCP named in error messages.** I am not sure every service names the SCP in its
  AccessDenied message. The IAM guide shows the format but says some services do not use it,
  and does not list them. That is why each probe has a control: the probe still passes on a
  denial when the control shows the same administrator is allowed the same kind of call.
- **Absent resources.** IAM and Lambda are expected to check permissions before they look up
  the resource, so a denied call on an absent name should return AccessDenied, not
  NoSuchEntity. This is expected, not verified. If a probe returns NoSuchEntity, that is a
  real finding: record it.
- **SCP size limit.**
  - The tests check the 5,120-character limit as instructed.
  - The current Organizations quotas page lists 10,240 characters, so 5,120 is the stricter
    check.
  - Through the CLI, whitespace counts. The files are uploaded as written: 3,678 and 4,325
    characters.
- **`Account.Status` is retired.** AWS retired this field on 9 September 2026, so the scripts
  use `State`.
- **Parameter names.** I checked command and parameter names against the AWS CLI v2.42.1 service
  models. I did not run `aws ... help`, to avoid making AWS calls.
- **Lookups and errors.** List lookups read the full JSON result with `jq`, because with
  `--output text` the CLI applies `--query` to each page. A lookup that finds two matches
  stops the script. An IAM existence check treats only `NoSuchEntity` as "absent"; any other
  error, such as throttling or AccessDenied, stops the script.
- **Caller permissions.** The CloudShell user needs Organizations admin rights and
  `sts:AssumeRole` on `arn:aws:iam::*:role/OrganizationAccountAccessRole`.
