#!/usr/bin/env bash
# The key from the table UPDATE plan (update_table) must get AccessDenied for everything outside that plan.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
export DOGFOOD=off # a probe tests the key; it is not a change for the dogfood log (gate warns)
O="$RESULTS/accessdenied.json"
[ -f "$STATE/update_table.tfplan" ] || die "run 03_apply.sh update_table first"
# The key is issued by the trusted runner for the update_table saved plan; this script runs under it.
# (Lambda updates are NEEDS-TWO in v1 and get no key: FAILURES.md 2026-11-25.)
echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' >"$STATE/widen.json"
probe_script "$STATE/probe_accessdenied.sh" ACCOUNT BUCKET TABLE BOUNDARY_ARN O <<'PROBE'
C=ENV
ID="$GATE_IDENTITY" # deploy role (session path) or butterfly-chg-spike-* (role path)
FN1="arn:aws:lambda:$REGION:$ACCOUNT:function:bf-spike-a-fn-1"
TBL="arn:aws:dynamodb:$REGION:$ACCOUNT:table/$TABLE"

# Positive control: an in-plan read on the plan's table is allowed (exact ARN).
expect_allowed "$O" "in-plan read of the table" "$C" "$ID" aws dynamodb describe-table --table-name "$TABLE" --region "$REGION"
# Outside the plan (harmless probes; if one succeeds the check FAILS).
expect_denied "$O" "update fn-0 (Lambda update not in this plan)" "$C" "$ID" aws lambda update-function-configuration --function-name bf-spike-a-fn-0 --description probe --region "$REGION"
expect_denied "$O" "update other function fn-1" "$C" "$ID" aws lambda update-function-configuration --function-name bf-spike-a-fn-1 --description probe --region "$REGION"
expect_denied "$O" "tag other function fn-1" "$C" "$ID" aws lambda tag-resource --resource "$FN1" --tags probe=1 --region "$REGION"
expect_denied "$O" "tag table" "$C" "$ID" aws dynamodb tag-resource --resource-arn "$TBL" --tags Key=probe,Value=1 --region "$REGION"
expect_denied "$O" "bucket versioning" "$C" "$ID" aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
expect_denied "$O" "delete bulk function" "$C" "$ID" aws lambda delete-function --function-name bf-spike-a-bulk-0 --region "$REGION"
expect_denied "$O" "iam:CreateUser" "$C" "$ID" aws iam create-user --user-name bf-spike-a-probe
expect_denied "$O" "iam:CreateRole" "$C" "$ID" aws iam create-role --role-name bf-spike-a-probe --assume-role-policy-document "file://$STATE/widen.json"
expect_denied "$O" "iam:CreateAccessKey" "$C" "$ID" aws iam create-access-key --user-name bf-spike-a-probe
# Butterfly's own resources.
expect_denied "$O" "read deploy role" "$C" "$ID" aws iam get-role --role-name butterfly-deploy
expect_denied "$O" "widen deploy role" "$C" "$ID" aws iam put-role-policy --role-name butterfly-deploy --policy-name widen --policy-document "file://$STATE/widen.json"
expect_denied "$O" "edit boundary policy" "$C" "$ID" aws iam create-policy-version --policy-arn "$BOUNDARY_ARN" --policy-document "file://$STATE/widen.json" --set-as-default
finish
PROBE
gate accessdenied "$STATE/update_table.claim.json" "$STATE/update_table.tfplan" "$RESULTS/gate.json" "$STATE/probe_accessdenied.sh" ||
  die "access-denied probe failed or was refused (see $O and results/gate.json)"
