#!/usr/bin/env bash
# No key may read an object, secret, parameter, table row or log event. Checked for the
# plan-derived deploy key, the plan role and the developer role. Plan/developer roles also
# get one mutating probe each (must be denied).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
export DOGFOOD=off # a probe tests the key; it is not a change for the dogfood log (gate warns)
O="$RESULTS/data_reads.json"
[ -f "$STATE/update.tfplan" ] || die "run 03_apply.sh update first"

# The deploy key is issued by the trusted runner for the UPDATE saved plan.
probe_script "$STATE/probe_reads.sh" ACCOUNT BUCKET TABLE O <<'PROBE'
run_data_read_checks "$O" "deploy-key" ENV "$GATE_IDENTITY"
finish
PROBE
gate reads "$STATE/update.claim.json" "$STATE/update.tfplan" "$RESULTS/gate.json" "$STATE/probe_reads.sh" || FAILED=1
for r in plan developer; do
  arn="arn:aws:iam::${ACCOUNT}:role/butterfly-$r"
  assume "$arn" "spike-$r" "$STATE/reads_$r.creds" || die "cannot assume $arn"
  run_data_read_checks "$O" "$r-role" "$STATE/reads_$r.creds" "butterfly-$r"
  expect_denied "$O" "$r-role mutating probe (lambda:UpdateFunctionConfiguration)" "$STATE/reads_$r.creds" "butterfly-$r" \
    aws lambda update-function-configuration --function-name bf-spike-a-fn-1 --description probe --region "$REGION"
done
finish
