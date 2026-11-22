#!/usr/bin/env bash
# 20-resource delete under a per-change role with the boundary; seconds from role creation
# to first successful call. The role is created by the minter-iam role (so its limits apply).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_trusted_runner
guard_not_root
load_ids
O="$RESULTS/per_change_role.json"
P="$STATE/bulk"
NAME="${CHG_PREFIX}$(date +%s)"
# A cheap authorised read in the builder's policy for a Lambda delete (configuration only).
PROBE=${PROBE_CMD:-"aws lambda get-function-configuration --function-name bf-spike-a-bulk-0 --region $REGION"}

# shellcheck disable=SC2046
terraform -chdir="$TF_DIR" plan -input=false -out="$P.tfplan" $(kind_vars bulk) >/dev/null
terraform -chdir="$TF_DIR" show -json "$P.tfplan" >"$P.plan.json"
N=$(python3 -c 'import json,sys;print(sum(r["change"]["actions"]==["delete"] for r in json.load(open(sys.argv[1]))["resource_changes"]))' "$P.plan.json")
[ "$N" -eq 20 ] || die "expected 20 deletes, plan has $N"
"$SPIKE_DIR/02_build_policy.sh" "$P.plan.json" "$P.policy.json" role bulk "$ACCOUNT"

make_change_role "$NAME" "$P.policy.json"
echo "role $NAME created"

# Poll once a second until the role can be assumed, then until the probe call is authorised.
deadline=$(python3 -c "print($T_CREATED+120)")
t_assume=""; t_call=""
while :; do
  if assume "arn:aws:iam::${ACCOUNT}:role/$NAME" "spike-bulk" "$P.creds" 2>/dev/null; then
    [ -n "$t_assume" ] || t_assume=$(now)
    set +e; out=$(run_as "$P.creds" $PROBE 2>&1); rc=$?; set -e
    if [ "$rc" -eq 0 ] || ! grep -qiE 'AccessDenied|InvalidClientTokenId|ExpiredToken' <<<"$out"; then t_call=$(now); break; fi
  fi
  python3 -c "import sys;sys.exit(0 if $(now)<$deadline else 1)" || break
  sleep 1
done
sec() { python3 -c "print(round($1-$T_CREATED,1))"; }
rec "$O" step=propagation role_created_to_policy_attached_s="$(sec "$T_POLICY")" \
  role_created_to_first_assume_s="${t_assume:+$(sec "$t_assume")}" \
  role_created_to_first_authorised_call_s="${t_call:+$(sec "$t_call")}" probe_authorised="$([ -n "$t_call" ] && echo true || echo false)"
[ -n "$t_call" ] || { delete_change_role "$NAME"; die "probe never authorised within 120 s"; }

t0=$(now)
set +e; run_as "$P.creds" terraform -chdir="$TF_DIR" apply -input=false "$P.tfplan"; rc=$?; set -e
t1=$(now)
LEFT=$(aws lambda list-functions --region "$REGION" --query "length(Functions[?starts_with(FunctionName,'bf-spike-a-bulk-')])" --output text)
rec "$O" step=bulk_delete deletes_planned="$N" apply_exit_code="$rc" apply_seconds="$(python3 -c "print(round($t1-$t0,1))")" bulk_functions_left="$LEFT" \
  role_age_at_apply_end_s="$(sec "$t1")"
delete_change_role "$NAME"
rec "$O" step=cleanup role="$NAME" deleted=true
[ "$rc" -eq 0 ] && [ "$LEFT" = "0" ] || die "20-resource delete under the per-change role failed"
echo "20-resource delete succeeded under per-change role."
