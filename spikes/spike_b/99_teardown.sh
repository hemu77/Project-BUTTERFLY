#!/usr/bin/env bash
# Step 99: delete everything 01 created. Deletes only resources tagged butterfly-spike=b (policies:
# only the two spike policies inside the tagged spike engine); reports, never deletes, anything
# untagged. Then counts what is left. HUMAN DECISION: deletes IAM roles (AGENTS.md rule 7).
# Usage: I_APPROVE=teardown-spike-b ./99_teardown.sh      Result: results/teardown.json
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
require_approval teardown-spike-b
spike_py teardown --account-id "$ACCOUNT"
