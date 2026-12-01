#!/usr/bin/env bash
# Step 99: delete everything 01 created. Deletes only resources tagged butterfly-spike=b2 (policies:
# only the B2 policies inside the tagged B2 engine); reports, never deletes, anything untagged.
# Then counts what is left. HUMAN DECISION: deletes IAM roles (AGENTS.md rule 7).
# Usage: I_APPROVE=teardown-spike-b2 ./99_teardown.sh      Result: results/teardown_<UTC>.json (never overwritten)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
require_approval teardown-spike-b2
spike_py teardown --account-id "$ACCOUNT"
