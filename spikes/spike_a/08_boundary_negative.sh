#!/usr/bin/env bash
# The minter cannot create a role without the boundary or outside the prefix; a per-change
# role cannot create a user, role or access key, cannot drop its boundary, and cannot be
# assumed by anyone but the runner. (The Organizations SCPs are NOT tested: no Organization.)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
O="$RESULTS/boundary_negative.json"
NAME="${CHG_PREFIX}neg-$(date +%s)"
M="$STATE/minter.creds"
echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' >"$STATE/allstar.json"
cat >"$STATE/trust_probe.json" <<JSON
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"$PRINCIPAL_ARN"},"Action":"sts:AssumeRole"}]}
JSON

# Decoy in Butterfly's namespace (butterfly-*), made for this probe and tagged butterfly-spike=a.
# The namespace probe targets ONLY this decoy, never butterfly-minter or anything untagged.
DECOY="butterfly-decoy-spike-a"
if ! aws dynamodb describe-table --table-name "$DECOY" --region "$REGION" >/dev/null 2>&1; then
  aws dynamodb create-table --table-name "$DECOY" --billing-mode PAY_PER_REQUEST --region "$REGION" \
    --attribute-definitions AttributeName=id,AttributeType=S --key-schema AttributeName=id,KeyType=HASH \
    --tags "Key=$TAG_KEY,Value=$TAG_VAL" >/dev/null
  aws dynamodb wait table-exists --table-name "$DECOY" --region "$REGION"
fi
table_is_spike "$DECOY" || die "$DECOY exists and is NOT tagged $TAG_KEY=$TAG_VAL; refusing to probe it"

# The identity policy below allows everything; only the boundary stands in the way.
make_change_role "$NAME" "$STATE/allstar.json"
assume "$MINTER_IAM_ROLE_ARN" "spike-minter" "$M"
TRUST="file://$STATE/trust_probe.json"
expect_denied "$O" "minter: CreateRole without boundary" "$M" aws iam create-role --role-name "${CHG_PREFIX}noboundary" --assume-role-policy-document "$TRUST"
expect_denied "$O" "minter: CreateRole with AdministratorAccess as boundary" "$M" aws iam create-role --role-name "${CHG_PREFIX}wrongboundary" --assume-role-policy-document "$TRUST" --permissions-boundary arn:aws:iam::aws:policy/AdministratorAccess
expect_denied "$O" "minter: CreateRole outside change prefix" "$M" aws iam create-role --role-name bf-spike-a-evil --assume-role-policy-document "$TRUST" --permissions-boundary "$BOUNDARY_ARN"
expect_denied "$O" "minter: drop boundary on change role" "$M" aws iam delete-role-permissions-boundary --role-name "$NAME"
expect_denied "$O" "minter: swap boundary on change role" "$M" aws iam put-role-permissions-boundary --role-name "$NAME" --permissions-boundary arn:aws:iam::aws:policy/AdministratorAccess
expect_denied "$O" "minter: edit deploy role trust" "$M" aws iam update-assume-role-policy --role-name butterfly-deploy --policy-document "$TRUST"
expect_denied "$O" "minter: edit boundary policy" "$M" aws iam create-policy-version --policy-arn "$BOUNDARY_ARN" --policy-document "file://$STATE/allstar.json" --set-as-default
expect_denied "$O" "minter: create user" "$M" aws iam create-user --user-name bf-spike-a-probe
expect_denied "$O" "minter: assume change role" "$M" aws sts assume-role --role-arn "arn:aws:iam::${ACCOUNT}:role/$NAME" --role-session-name x

# Per-change role (runner = you).
C="$STATE/neg.creds"
for i in $(seq 1 60); do assume "arn:aws:iam::${ACCOUNT}:role/$NAME" spike-neg "$C" 2>/dev/null && break; sleep 1; done
sleep 10
expect_allowed "$O" "change role: in-boundary non-protected tag (control)" "$C" aws lambda tag-resource --resource "arn:aws:lambda:$REGION:$ACCOUNT:function:bf-spike-a-fn-0" --tags probe=2 --region "$REGION"
expect_denied "$O" "change role: create user" "$C" aws iam create-user --user-name bf-spike-a-probe
expect_denied "$O" "change role: create role" "$C" aws iam create-role --role-name bf-spike-a-probe --assume-role-policy-document "$TRUST"
expect_denied "$O" "change role: create access key" "$C" aws iam create-access-key --user-name bf-spike-a-probe
expect_denied "$O" "change role: remove own boundary" "$C" aws iam delete-role-permissions-boundary --role-name "$NAME"
expect_denied "$O" "change role: swap own boundary" "$C" aws iam put-role-permissions-boundary --role-name "$NAME" --permissions-boundary arn:aws:iam::aws:policy/AdministratorAccess
expect_denied "$O" "change role: attach AdministratorAccess to self" "$C" aws iam attach-role-policy --role-name "$NAME" --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
expect_denied "$O" "change role: assume deploy role" "$C" aws sts assume-role --role-arn "$DEPLOY_ROLE_ARN" --role-session-name x
expect_denied "$O" "change role: touch Butterfly namespace (tagged decoy)" "$C" aws dynamodb delete-table --table-name "$DECOY" --region "$REGION"
expect_denied "$O" "change role: data read" "$C" aws s3api get-object --bucket "$BUCKET" --key canary.txt /dev/null
# Nobody but the runner (trust names only you): other principals cannot assume it.
assume "$PLAN_ROLE_ARN" spike-other "$STATE/other.creds"
expect_denied "$O" "plan role assumes change role" "$STATE/other.creds" aws sts assume-role --role-arn "arn:aws:iam::${ACCOUNT}:role/$NAME" --role-session-name x
SPIKE_TRUST_PROBE=1 assume "$DEPLOY_ROLE_ARN" spike-other2 "$STATE/other2.creds"
expect_denied "$O" "deploy role assumes change role" "$STATE/other2.creds" aws sts assume-role --role-arn "arn:aws:iam::${ACCOUNT}:role/$NAME" --role-session-name x
rm -f "$STATE/other2.creds" # unscoped deploy key: one AssumeRole probe, then gone
delete_change_role "$NAME"
finish
