#!/usr/bin/env bash
# Plan one change, build the session policy, assume the deploy role with it, apply under it.
# usage: 03_apply.sh delete|update|create|replace
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_trusted_runner
guard_not_root
load_ids
K=${1:?usage: $0 delete|update|create|replace}
OUT="$RESULTS/applies.json"
P="$STATE/$K"

# Plan with your own credentials (the plan role is exercised in 05; it is predicted to fail to
# refresh Lambda functions because lambda:GetFunction is denied - FAILURES.md 2026-11-22).
# shellcheck disable=SC2046
terraform -chdir="$TF_DIR" plan -input=false -out="$P.tfplan" $(kind_vars "$K") >/dev/null
terraform -chdir="$TF_DIR" show -json "$P.tfplan" >"$P.plan.json"

SUMMARY=$(python3 - "$P.plan.json" <<'PY'
import collections, json, sys
c = collections.Counter("+".join(r["change"]["actions"]) for r in json.load(open(sys.argv[1]))["resource_changes"]
                        if r["change"]["actions"] != ["no-op"])
print(",".join(f"{k}:{v}" for k, v in sorted(c.items())))
PY
)
echo "plan for $K -> $SUMMARY"
case "$K" in
  delete) [ "$SUMMARY" = "delete:1" ] || die "expected exactly one delete, got $SUMMARY" ;;
  update) [ "$SUMMARY" = "update:1" ] || die "expected exactly one update, got $SUMMARY" ;;
  create) [ "$SUMMARY" = "create:1" ] || die "expected exactly one create, got $SUMMARY" ;;
  replace) [ "$SUMMARY" = "create+delete:1" ] || [ "$SUMMARY" = "delete+create:1" ] || die "expected one replacement, got $SUMMARY" ;;
esac

# v1 must tier: delete and update only. A create or replace must be REFUSED by the builder.
if [ "$K" = create ] || [ "$K" = replace ]; then
  if "$SPIKE_DIR/02_build_policy.sh" "$P.plan.json" "$P.policy.json" session "$K" "$ACCOUNT" 2>"$P.refusal.txt"; then
    rec "$OUT" kind="$K" plan_summary="$SUMMARY" status=failed detail="builder minted a policy for $K"
    die "the policy builder did NOT refuse a $K plan"
  fi
  rec "$OUT" kind="$K" plan_summary="$SUMMARY" status=refused_as_expected detail="$(scrub <"$P.refusal.txt")"
  echo "$K refused by the builder, as v1 requires."
  exit 0
fi
"$SPIKE_DIR/02_build_policy.sh" "$P.plan.json" "$P.policy.json" session "$K" "$ACCOUNT"
CHARS=$(python3 -c 'import json,sys;print(len(json.dumps(json.load(open(sys.argv[1])),separators=(",",":"))))' "$P.policy.json")

assume "$DEPLOY_ROLE_ARN" "spike-$K" "$P.creds" "$P.policy.json"
echo "assumed deploy role; PackedPolicySize=${PACKED}%"

t0=$(now)
set +e
run_as "$P.creds" terraform -chdir="$TF_DIR" apply -input=false "$P.tfplan"
rc=$?
set -e
t1=$(now)
STATUS=$([ "$rc" -eq 0 ] && echo success || echo failed)
rec "$OUT" kind="$K" plan_summary="$SUMMARY" policy_chars="$CHARS" packed_policy_size_percent="$PACKED" \
  apply_seconds="$(python3 -c "print(round($t1-$t0,1))")" status="$STATUS" exit_code="$rc"
# A failed update is the PREDICTED lambda:GetFunction break (FAILURES.md 2026-11-22): record, do not widen.
[ "$rc" -eq 0 ] || die "apply under the key failed for $K (see FAILURES.md)"
