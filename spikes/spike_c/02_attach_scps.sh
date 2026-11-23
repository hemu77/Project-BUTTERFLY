#!/usr/bin/env bash
# Step 2: create the two SCPs from infra/org/*.json and attach each to its own member account.
# HUMAN DECISION: this changes Organizations (AGENTS.md rule 7). It may also enable the
# SERVICE_CONTROL_POLICY type on the root, which attaches the AWS-managed FullAWSAccess policy
# to every root, OU and account; that alone denies nothing.
# Usage: I_APPROVE=attach-scps ./02_attach_scps.sh
# Idempotent: an existing spike policy (same name AND tagged butterfly-spike=c) is reused and its
# content updated if the file changed; an existing attachment is left as is.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_management
[ "${I_APPROVE:-}" = "attach-scps" ] || die "attaching SCPs is a human decision: re-run with I_APPROVE=attach-scps"

O="$RESULTS/scps.json"

# 1. SCPs must be enabled on the root.
# An Organization has exactly one root.
root_scp_status() {
  aws organizations list-roots --region "$REGION" --output json \
    | jq -r 'if (.Roots | length) != 1 then error("expected exactly one root") else
      ([.Roots[0].PolicyTypes[] | select(.Type == "SERVICE_CONTROL_POLICY") | .Status][0] // "NONE") end'
}
ROOT_ID=$(aws organizations list-roots --region "$REGION" --output json | one_or_none '[.Roots[].Id]')
[ -n "$ROOT_ID" ] || die "no organization root found"
scp_status=$(root_scp_status)
if [ "$scp_status" != "ENABLED" ]; then
  echo "enabling SERVICE_CONTROL_POLICY on root $ROOT_ID (was: $scp_status)"
  aws organizations enable-policy-type --root-id "$ROOT_ID" --policy-type SERVICE_CONTROL_POLICY \
    --region "$REGION" >/dev/null
  for ((i = 0; i < 20; i++)); do
    scp_status=$(root_scp_status)
    [ "$scp_status" = "ENABLED" ] && break
    sleep 5
  done
  [ "$scp_status" = "ENABLED" ] || die "SCP policy type still $scp_status on $ROOT_ID"
fi

# 2. Create or update each policy, then attach it to its member account only.
same_json() { # FILE_A FILE_B
  [ "$(jq -S -c . "$1")" = "$(jq -S -c . "$2")" ]
}

entries=()
for label in $SCP_LABELS; do
  file=$(scp_file "$label")
  name=$(scp_name "$label")
  [ -f "$file" ] || die "missing $file"
  jq -e . "$file" >/dev/null || die "$file is not valid JSON"
  target=$(member_id "$label")

  pid=$(scp_id_by_name "$name")
  if [ -z "$pid" ]; then
    pid=$(aws organizations create-policy --name "$name" --type SERVICE_CONTROL_POLICY --description "Butterfly Spike C: infra/org/scp_$label.json" --content "file://$file" --tags Key=$TAG_KEY,Value=$TAG_VAL --region "$REGION" \
      --query Policy.PolicySummary.Id --output text)
    echo "$label: created $name ($pid)"
  else
    scp_is_spike "$pid" || die "$name ($pid) exists but is not tagged $TAG_KEY=$TAG_VAL; refusing to adopt it"
    live=$(mktemp)
    aws organizations describe-policy --policy-id "$pid" --region "$REGION" \
      --query Policy.Content --output text >"$live"
    if same_json "$file" "$live"; then
      echo "$label: $name ($pid) already matches $file"
    else
      aws organizations update-policy --policy-id "$pid" --content "file://$file" \
        --region "$REGION" >/dev/null
      echo "$label: updated $name ($pid) from $file"
    fi
    rm -f "$live"
  fi

  targets=$(scp_targets "$pid")
  if ! grep -qx "$target" <<<"$targets"; then
    aws organizations attach-policy --policy-id "$pid" --target-id "$target" --region "$REGION"
    echo "$label: attached $pid to $target"
  else
    echo "$label: $pid already attached to $target"
  fi
  # Nothing of the spike's may be attached anywhere else (root, OU, other account).
  targets=$(scp_targets "$pid") # aborts on a failed listing (inherit_errexit)
  others=$(grep -vx "$target" <<<"$targets" || true)
  [ -z "$others" ] || die "$name is also attached to: $others (expected only $target)"

  entries+=("$(jq -n --arg l "$label" --arg n "$name" --arg p "$pid" --arg t "$target" \
    --arg f "infra/org/scp_$label.json" --argjson c "$(wc -c <"$file")" \
    '{label: $l, policy_name: $n, policy_id: $p, target_account: $t, file: $f, file_chars: $c}')")
done

printf '%s\n' "${entries[@]}" | jq -s --arg time "$(now)" --arg root "$ROOT_ID" \
  '{step: "02_attach_scps", time: $time, root: $root, policies: .}' >"$O"
echo "wrote $O"
cat "$O"
echo "SCPs can take a short while to take effect. Wait about a minute before 03_probe.sh."
