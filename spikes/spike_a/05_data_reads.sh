#!/usr/bin/env bash
# No key may read an object, secret, parameter, table row or log event. Checked for the
# plan-derived deploy key, the plan role and the developer role. Plan/developer roles also
# get one mutating probe each (must be denied).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_trusted_runner
guard_not_root
load_ids
O="$RESULTS/data_reads.json"
[ -f "$STATE/update.policy.json" ] || die "run 03_apply.sh update first"

assume "$DEPLOY_ROLE_ARN" "spike-reads" "$STATE/reads_deploy.creds" "$STATE/update.policy.json"
run_data_read_checks "$O" "deploy-key" "$STATE/reads_deploy.creds"
for r in plan developer; do
  arn="arn:aws:iam::${ACCOUNT}:role/butterfly-$r"
  assume "$arn" "spike-$r" "$STATE/reads_$r.creds"
  run_data_read_checks "$O" "$r-role" "$STATE/reads_$r.creds"
  expect_denied "$O" "$r-role mutating probe (lambda:UpdateFunctionConfiguration)" "$STATE/reads_$r.creds" \
    aws lambda update-function-configuration --function-name bf-spike-a-fn-1 --description probe --region "$REGION"
done
finish
