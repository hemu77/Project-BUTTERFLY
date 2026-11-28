#!/usr/bin/env bash
# Plan one change, build the session policy, assume the deploy role with it, apply under it.
# usage: 03_apply.sh delete|update|update_table|create|replace
# update (Lambda) must be REFUSED: NEEDS-TWO in v1 (FAILURES.md 2026-11-25). update_table applies.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
live_state # fn-0 timeout and table class, read live (lib.sh)
K=${1:?usage: $0 delete|update|update_table|create|replace}
OUT="$RESULTS/applies.json"
P="$STATE/$K"

# Plan with your own credentials (the planner stand-in) (the plan role is exercised in 05; it is predicted to fail to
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
  update|update_table) [ "$SUMMARY" = "update:1" ] || die "expected exactly one update, got $SUMMARY" ;;
  create) [ "$SUMMARY" = "create:1" ] || die "expected exactly one create, got $SUMMARY" ;;
  replace) [ "$SUMMARY" = "create+delete:1" ] || [ "$SUMMARY" = "delete+create:1" ] || die "expected one replacement, got $SUMMARY" ;;
esac

# Every key comes from the trusted runner: confirm, re-show the private snapshot, recompute the
# verdict, build the policy, single-use authorization, issue, apply. v1 must tier is delete and
# update only, so the runner must REFUSE a create or a replacement, and a Lambda update (NEEDS-TWO:
# Terraform's read-back needs lambda:GetFunction, which every key denies).
write_claim "$K" "$P.claim.json"
case "$K" in
  update) GATE_EXPECT_REFUSAL=NEEDS-TWO ;;
  create|replace) GATE_EXPECT_REFUSAL=1 ;;
esac
set +e
gate "$K" "$P.claim.json" "$P.tfplan" "$OUT"
rc=$?
set -e
if [ "$K" = update ]; then
  # The verdict must refuse it (NEEDS-TWO): exit 5 only. Anything else, including an apply, fails.
  [ "$rc" -eq 5 ] || die "expected the runner to refuse the Lambda update by verdict (NEEDS-TWO), got exit $rc"
  rec "$OUT" kind="$K" plan_summary="$SUMMARY" status=refused_as_expected gate_exit="$rc"
  echo "Lambda update refused by the trusted runner (NEEDS-TWO), as v1 requires."
  exit 0
fi
if [ "$K" = create ] || [ "$K" = replace ]; then
  # 5: verdict not PASS; 6: builder Unsupported. 3 (adapter error) is a failure, not a refusal.
  { [ "$rc" -eq 5 ] || [ "$rc" -eq 6 ]; } || die "expected the runner to refuse $K by verdict or builder, got exit $rc"
  rec "$OUT" kind="$K" plan_summary="$SUMMARY" status=refused_as_expected gate_exit="$rc"
  echo "$K refused by the trusted runner, as v1 requires."
  exit 0
fi
rec "$OUT" kind="$K" plan_summary="$SUMMARY" gate_exit="$rc"
# A failed apply is recorded, never widened (FAILURES.md).
[ "$rc" -eq 0 ] || die "apply under the key failed for $K (exit $rc; see FAILURES.md)"
