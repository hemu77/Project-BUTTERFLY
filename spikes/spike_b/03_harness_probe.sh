#!/usr/bin/env bash
# Step 3: invoke the harness once (Claude Haiku 5.5) and ask it to call all three tools.
# Changes nothing; costs a few Haiku calls and gateway/policy requests (well under $0.05).
# Usage: ./03_harness_probe.sh
# Results: results/harness_events.jsonl (raw stream), results/harness_probe.json (verdict).
# Exit 0 only when the run answers the question; exit 1 is INCONCLUSIVE (rerun, see README).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
spike_py invoke --account-id "$ACCOUNT"
