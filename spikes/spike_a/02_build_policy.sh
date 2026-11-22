#!/usr/bin/env bash
# Preview a policy from plan JSON and a synthetic claim, without AWS calls.
# usage: 02_build_policy.sh PLAN_JSON OUT_PREVIEW_JSON session|role LABEL ACCOUNT_ID
# LABEL is delete, update, create, replace or bulk.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ $# -eq 5 ] || die "usage: $0 PLAN_JSON OUT_PREVIEW_JSON session|role LABEL ACCOUNT_ID"
ACCOUNT=$5
[[ "$ACCOUNT" =~ ^[0-9]{12}$ ]] || die "expected a 12-digit preview account id"
BUCKET="bf-spike-a-${ACCOUNT}"
PLAN=$(realpath -ms -- "$1")
PREVIEW=$(realpath -ms -- "$2")
prepare_state
write_claim "$4" "$STATE/$4.claim.json"
rm -f -- "$PREVIEW"
preview_policy "$PLAN" "$PREVIEW" "$3" "$STATE/$4.claim.json" || die "policy preview REFUSED $4 (exit $?)"
CHARS=$(python3 -c 'import json,sys;print(len(json.dumps(json.load(open(sys.argv[1])),separators=(",",":"))))' "$PREVIEW")
LIMIT=$([ "$3" = session ] && echo 2048 || echo 10240)
rec "$RESULTS/policy_sizes.json" label="$4" mode="$3" policy_chars="$CHARS" limit_chars="$LIMIT"
echo "$4 preview: $CHARS chars compact ($3, limit $LIMIT)"
