#!/usr/bin/env bash
# One command: 01 (setup, rerun-safe) then 02 (the review runs and the summary block).
# Teardown stays separate: I_APPROVE=teardown-spike-b2 ./99_teardown.sh
# HUMAN DECISION: creates IAM roles (AGENTS.md rule 7).
# Usage: I_APPROVE=create-spike-b2 ./run_all.sh
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
require_approval create-spike-b2
spike_py all --account-id "$ACCOUNT" --model-id "$BF_MODEL_ID"
echo "When done: I_APPROVE=teardown-spike-b2 ./99_teardown.sh"
