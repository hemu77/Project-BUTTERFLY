#!/usr/bin/env bash
# Remove what Spike A created, and ONLY that: every delete below is preceded by a check that the
# resource carries butterfly-spike=a; anything untagged is reported and left alone. Terraform
# destroys only its own spike state (the spike tf root and the IAM root's "spike-a" workspace).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
O="$RESULTS/teardown.json"
SKIPPED=""
skip() { echo "SKIP (not tagged $TAG_KEY=$TAG_VAL): $1" >&2; SKIPPED="$SKIPPED $1"; }

# 1. Stray per-change roles from interrupted runs: tagged ones only.
for r in $(aws iam list-roles --query "Roles[?starts_with(RoleName,'${CHG_PREFIX}')].RoleName" --output text); do
  if ! role_is_spike "$r"; then skip "role/$r"; continue; fi
  for p in $(aws iam list-role-policies --role-name "$r" --query PolicyNames --output text); do
    aws iam delete-role-policy --role-name "$r" --policy-name "$p"
  done
  aws iam delete-role --role-name "$r"
  echo "deleted stray change role $r"
done

# 2. Canary data: tagged ones only.
if aws secretsmanager describe-secret --secret-id bf-spike-a-canary --region "$REGION" >/dev/null 2>&1; then
  if secret_is_spike bf-spike-a-canary; then
    aws secretsmanager delete-secret --secret-id bf-spike-a-canary --force-delete-without-recovery --region "$REGION" >/dev/null
  else skip "secret/bf-spike-a-canary"; fi
fi
if aws ssm get-parameters --names /bf-spike-a/canary --region "$REGION" --query 'Parameters[0].Name' --output text 2>/dev/null | grep canary >/dev/null; then
  if param_is_spike /bf-spike-a/canary; then
    aws ssm delete-parameter --name /bf-spike-a/canary --region "$REGION"
  else skip "parameter//bf-spike-a/canary"; fi
fi
LG=/aws/lambda/bf-spike-a-fn-0
if [ "$(aws logs describe-log-groups --log-group-name-prefix "$LG" --region "$REGION" --query "length(logGroups[?logGroupName=='$LG'])" --output text)" != "0" ]; then
  if loggroup_is_spike "$LG"; then
    aws logs delete-log-group --log-group-name "$LG" --region "$REGION"
  else skip "log-group/$LG"; fi
fi

# Decoy table from 08 (Butterfly namespace): tagged only.
for t in $(aws dynamodb list-tables --region "$REGION" --query "TableNames[?starts_with(@,'butterfly-decoy-')]" --output text); do
  if table_is_spike "$t"; then aws dynamodb delete-table --table-name "$t" --region "$REGION" >/dev/null; else skip "table/$t"; fi
done

# 3. IAM root, spike workspace only. Refuse if the live deploy role is not the spike's (tagged).
if [ -f "$STATE/iam.tfvars.json" ]; then
  iam_tf init -input=false >/dev/null
  iam_ws
  if aws iam get-role --role-name butterfly-deploy >/dev/null 2>&1 && ! role_is_spike butterfly-deploy; then
    die "butterfly-deploy exists but is NOT tagged $TAG_KEY=$TAG_VAL: not the spike's; refusing to destroy the IAM root"
  fi
  iam_tf destroy -input=false -auto-approve -var-file="$STATE/iam.tfvars.json"
fi

# 4. Spike resources (every one tagged by the provider's default_tags). Destroy ignores values,
#    but variables without defaults must be set.
terraform -chdir="$TF_DIR" destroy -input=false -auto-approve $(kind_vars initial)

# 5. Execution role made by 01_setup.sh outside Terraform.
if aws iam get-role --role-name bf-spike-a-exec >/dev/null 2>&1; then
  if role_is_spike bf-spike-a-exec; then aws iam delete-role --role-name bf-spike-a-exec; else skip "role/bf-spike-a-exec"; fi
fi

# Probes that 04/08 expect to be DENIED: if one was wrongly allowed it left an UNTAGGED resource.
# Report it for a human to delete; never delete untagged resources here.
if aws iam get-user --user-name bf-spike-a-probe >/dev/null 2>&1; then skip "user/bf-spike-a-probe (a probe was NOT denied)"; fi
for r in bf-spike-a-probe bf-spike-a-evil "${CHG_PREFIX}noboundary" "${CHG_PREFIX}wrongboundary"; do
  if aws iam get-role --role-name "$r" >/dev/null 2>&1 && ! role_is_spike "$r"; then skip "role/$r (a probe was NOT denied)"; fi
done

# 6. Prove nothing tagged is left (report only; never deletes). The tagging API lags: retry 2 min.
LEFT=""
for i in $(seq 1 12); do
  LEFT=$(aws resourcegroupstaggingapi get-resources --region "$REGION" --tag-filters "Key=$TAG_KEY,Values=$TAG_VAL" --query 'ResourceTagMappingList[].ResourceARN' --output text)
  [ -z "$LEFT" ] && break
  sleep 10
done
for r in bf-spike-a-exec butterfly-deploy butterfly-plan butterfly-developer butterfly-minter-iam; do
  if role_is_spike "$r"; then LEFT="$LEFT role/$r"; fi
done
rec "$O" step=teardown tagged_resources_left="$(wc -w <<<"$LEFT" | tr -d ' ')" remaining="$(sed -E 's/[0-9]{12}/<acct>/g' <<<"$LEFT")" \
  untagged_skipped="$SKIPPED"
[ -z "$LEFT" ] || die "resources still tagged $TAG_KEY=$TAG_VAL: $LEFT"
rm -rf "$STATE"
echo "Teardown clean: nothing tagged $TAG_KEY=$TAG_VAL remains.${SKIPPED:+ Untagged and left alone:$SKIPPED}"
