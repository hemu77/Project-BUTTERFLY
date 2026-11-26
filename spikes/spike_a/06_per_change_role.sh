#!/usr/bin/env bash
# 20-resource delete under a per-change role with the boundary, issued by the trusted runner
# (role path: butterfly-minter-iam creates butterfly-chg-spike-*, runner deletes it after).
# A real change on the normal gate path, written to the dogfood log (PASS, then APPLIED or
# APPLY-FAILED). Before the apply, a wait script under the same key records seconds from key
# issue to the first authorised call; gate records role creation to first assume.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
live_state # fn-0 timeout and table class, read live (lib.sh)
O="$RESULTS/per_change_role.json"
P="$STATE/bulk"

# shellcheck disable=SC2046
terraform -chdir="$TF_DIR" plan -input=false -out="$P.tfplan" $(kind_vars bulk) >/dev/null
terraform -chdir="$TF_DIR" show -json "$P.tfplan" >"$P.plan.json"
N=$(python3 -c 'import json,sys;print(sum(r["change"]["actions"]==["delete"] for r in json.load(open(sys.argv[1]))["resource_changes"]))' "$P.plan.json")
[ "$N" -eq 20 ] || die "expected 20 deletes, plan has $N"
write_claim bulk "$P.claim.json"

# Under the key, before the runner's own apply: poll a call the plan-derived policy allows until
# the inline policy has propagated. It never applies; gate applies only if it exits 0.
probe_script "$STATE/wait_bulk.sh" O ACCOUNT <<'PROBE'
identity_ok ENV "$GATE_IDENTITY" || die "probe is not running under the runner-issued key (saw: $ID_SEEN)"
t0=$(now)
ok=0
for i in $(seq 1 120); do
  if aws lambda get-function-configuration --function-name bf-spike-a-bulk-0 --region "$REGION" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
rec "$O" step=propagation probe_authorised="$([ $ok = 1 ] && echo true || echo false)" \
  key_issued_to_first_authorised_call_s="$(python3 -c "print(round($(now)-$t0,1))")"
[ "$ok" = 1 ] || die "key never authorised within 120 s"
PROBE
set +e
gate --before-apply "$STATE/wait_bulk.sh" bulk "$P.claim.json" "$P.tfplan" "$O"
rc=$?
set -e
LEFT=$(aws lambda list-functions --region "$REGION" --query "length(Functions[?starts_with(FunctionName,'bf-spike-a-bulk-')])" --output text)
STRAY=$(aws iam list-roles --query "Roles[?starts_with(RoleName,'butterfly-chg-spike-')].RoleName" --output text | wc -w)
rec "$O" step=bulk_delete deletes_planned="$N" gate_exit="$rc" bulk_functions_left="$LEFT" change_roles_left="$STRAY"
[ "$rc" -eq 0 ] && [ "$LEFT" = "0" ] || die "20-resource delete under the per-change role failed"
[ "$STRAY" = "0" ] || die "per-change role was not deleted"
echo "20-resource delete succeeded under a runner-issued per-change role."
