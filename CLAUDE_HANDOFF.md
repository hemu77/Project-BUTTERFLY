# Claude handoff for the offline gate fixes

Please review this PR, make any minor fixes it needs, rerun the offline checks below, and merge when the checks pass and the approval boundary holds. If a change needs a live service, leave it for the separately authorized integration work.

| Finding | Change in this PR | Evidence to review |
| --- | --- | --- |
| An update could change an approved attribute to an unapproved value. DynamoDB deletion protection missed the two-person rule. | The comparator and policy preview compare typed JSON at each changed path. Missing, unknown, sensitive and mismatched values fail closed. Turning deletion protection on or off yields NEEDS-TWO. The runner accepts only PASS. | `engine/claims.py`, `tests/test_exact_claims.py`, `tests/test_runner.py` |
| A policy preview and saved plan could be supplied independently. | The runner resolves a trusted human confirmation for a specific binary SHA-256, stages and decodes those bytes, and evaluates the current verdict. A durable single-use nonce binds the approval and policy. The runner checks again after the credential callback and passes only the staged snapshot to the apply callback. Legacy spike mint/apply entry points exit before a cloud call. | `minter/runner.py`, `tests/test_runner.py`, `tests/test_saved_plan_native.py` |
| Workload credentials could access Terraform state. | Minted policies deny the dedicated state bucket. An opt-in Terraform role trusts the runner and can read and write one state key and its native lock. Only the lock can be deleted. | `infra/modules/iam_workload/backend.tf`, `tests/test_infra.py`, `tests/test_policy.py` |
| A descriptive claim could pass without evidence for its targets. | A confirmed Lambda idleness condition requires seven complete daily buckets bound to the plan and each function ARN. The local review adapter sees counts, codes and per-request IDs. It can add a finding. | `engine/lookups.py`, `tests/test_decision_integration.py`, `tests/test_harness.py` |

## Offline verification

Run `python -m pytest -q -rs` on Linux with Python 3.12, Terraform 1.10.5 and the locked AWS provider in the filesystem mirror at `/tmp/pd`. The PR workflow prepares the mirror. Run `terraform fmt -check -recursive infra` and `git diff --check` as well.

The native runner test creates a real saved plan from synthetic local state with refresh disabled. It decodes the binary with Terraform, issues a fake credential, and hashes the file received by the simulated apply callback. The runner tests also exercise digest mismatch, changed confirmation, expiry and concurrent nonce use.

## Merge boundary

Keep live AWS and Bedrock calls disabled. The runner receives trusted callbacks. Production requester verification, credential issuance, cloud-backed qualifier evidence, managed Bedrock execution, co-sign completion and deployment are still separate integration work. The current CloudWatch adapter cannot authorize an idleness claim. The local SQLite store assumes private, persistent runner storage. There is no live WP5/WP6 acceptance or dogfood record from this PR.
