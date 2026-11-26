#!/usr/bin/env bash
# delete and the table update apply under minted keys; the Lambda update (NEEDS-TWO), create and
# replace must be refused by the runner.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
# Runs all five even if one fails, so every result is recorded; exits non-zero if any failed.
bad=""
for k in delete update update_table create replace; do "$SPIKE_DIR/03_apply.sh" "$k" || bad="$bad $k"; done
[ -z "$bad" ] || die "steps failed:$bad (see results/applies.json; append to FAILURES.md)"
echo "delete and table update applied under plan-derived keys; Lambda update, create and replace refused."
