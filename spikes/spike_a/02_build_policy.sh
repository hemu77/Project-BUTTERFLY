#!/usr/bin/env bash
# Build a policy from a saved plan JSON with `python3 -m minter.policy` and record its size.
# usage: 02_build_policy.sh PLAN_JSON OUT_POLICY_JSON session|role LABEL
# LABEL is the step (delete|update|create|replace|bulk); its claim comes from write_claim.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
[ $# -eq 4 ] || die "usage: $0 PLAN_JSON OUT_POLICY_JSON session|role LABEL"
write_claim "$4" "$STATE/$4.claim.json"
rm -f "$2"
build_policy "$1" "$2" "$3" "$STATE/$4.claim.json" || die "policy builder REFUSED $4 (exit $?); record it in FAILURES.md"
CHARS=$(python3 -c 'import json,sys;print(len(json.dumps(json.load(open(sys.argv[1])),separators=(",",":"))))' "$2")
LIMIT=$([ "$3" = session ] && echo 2048 || echo 10240)
rec "$RESULTS/policy_sizes.json" label="$4" mode="$3" policy_chars="$CHARS" limit_chars="$LIMIT"
echo "$4: $CHARS chars compact ($3, limit $LIMIT)"
