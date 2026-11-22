#!/usr/bin/env bash
# delete and update apply under minted keys; create and replace must be refused by the builder.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_trusted_runner
guard_not_root
# Runs all four even if one fails (the update is predicted to fail on lambda:GetFunction), so every
# result is recorded; exits non-zero if any failed.
bad=""
for k in delete update create replace; do "$SPIKE_DIR/03_apply.sh" "$k" || bad="$bad $k"; done
[ -z "$bad" ] || die "applies failed:$bad (see results/applies.json; append to FAILURES.md)"
echo "delete and update applied under plan-derived keys; create and replace refused."
