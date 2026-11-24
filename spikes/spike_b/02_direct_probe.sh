#!/usr/bin/env bash
# Step 2: call the gateway directly with your own SigV4 credentials (no harness, no hook).
# Proves the Cedar policy is live: bf_cedar_denied must be denied, the other two must run.
# Changes nothing (MCP tools/list and tools/call; the tool Lambda only returns a token).
# Usage: ./02_direct_probe.sh      Result: results/direct_probe.json
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
spike_py direct --account-id "$ACCOUNT"
