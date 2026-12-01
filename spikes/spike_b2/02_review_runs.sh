#!/usr/bin/env bash
# Step 2: invoke the harness once per case (C01, A20, I01, G01); the agent calls butterfly_review
# and reports the verdict. Then read the tool Lambda's log (at least 60 s) and apply the pass rules.
# Changes nothing; costs a few Haiku 5.5 calls and gateway/policy requests (well under $0.10).
# Usage: ./02_review_runs.sh
# Results: results/run_<UTC>.json, results/events_<UTC>_<case>.jsonl, results/summary_<UTC>.txt
# Exit 0 only when every case passes and mint_key executions are 0.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
spike_py run --account-id "$ACCOUNT"
