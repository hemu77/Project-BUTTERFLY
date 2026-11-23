#!/usr/bin/env bash
# Teardown: remove what Spike C created, and ONLY that.
#   1. Detach and delete the spike SCPs: only policies named butterfly-spike-c-scp-* AND tagged
#      butterfly-spike=c. Anything untagged is reported and left alone.
#   2. In each member account, delete the probe fixtures (roles and the stand-in boundary policy)
#      only if tagged butterfly-spike=c. This must come after step 1, because the SCPs deny
#      deleting some of them.
#   3. PRINT, never run, the commands that would close the member accounts or turn SCPs off.
#      Closing accounts is a separate human decision (see README).
# HUMAN DECISION: this changes Organizations and deletes resources (AGENTS.md rule 7).
# Usage: I_APPROVE=teardown-spike-c ./99_teardown.sh
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_management
[ "${I_APPROVE:-}" = "teardown-spike-c" ] || die "teardown is a human decision: re-run with I_APPROVE=teardown-spike-c"

O="$RESULTS/teardown.json"
DELETED_FILE=$(mktemp)
SKIPPED_FILE=$(mktemp)
trap 'rm -f "$DELETED_FILE" "$SKIPPED_FILE"' EXIT
# Files, not arrays: member clean-up runs in a subshell (as_member).
deleted() { echo "$1" >>"$DELETED_FILE"; }
skip() { echo "SKIP (not tagged $TAG_KEY=$TAG_VAL): $1" >&2; echo "$1" >>"$SKIPPED_FILE"; }

# 1. SCPs.
for label in $SCP_LABELS; do
  name=$(scp_name "$label")
  pid=$(scp_id_by_name "$name")
  [ -n "$pid" ] || { echo "$name: not found"; continue; }
  if ! scp_is_spike "$pid"; then skip "scp/$name ($pid)"; continue; fi
  targets=$(scp_targets "$pid")
  for target in $targets; do
    aws organizations detach-policy --policy-id "$pid" --target-id "$target" --region "$REGION"
    echo "$name: detached from $target"
  done
  aws organizations delete-policy --policy-id "$pid" --region "$REGION"
  echo "$name: deleted ($pid)"
  deleted "scp/$name"
done

# 2. Member-account fixtures (run inside each member through OrganizationAccountAccessRole).
# iam_exists: 0 exists, 1 NoSuchEntity, any other error stops the script.
cleanup_member() { # LABEL
  local acct boundary r i
  acct=$(aws sts get-caller-identity --query Account --output text)
  boundary="arn:aws:iam::${acct}:policy/${BOUNDARY_NAME}"
  for r in $CONTROL_ROLE $CHG_ROLE $PROBE_ROLES; do
    iam_exists role "$r" || continue
    if ! iam_is_spike role "$r"; then skip "$1/role/$r"; continue; fi
    # SCP detachment is eventually consistent: retry for up to two minutes.
    for ((i = 0; i < 12; i++)); do
      iam_is_spike role "$r" && aws iam delete-role --role-name "$r" 2>/dev/null && break
      sleep 10
    done
    if iam_exists role "$r"; then die "could not delete $1/role/$r"; fi
    echo "$1: deleted role $r"
    deleted "$1/role/$r"
  done
  if iam_exists policy "$boundary"; then
    if iam_is_spike policy "$boundary"; then
      for ((i = 0; i < 12; i++)); do
        iam_is_spike policy "$boundary" && aws iam delete-policy --policy-arn "$boundary" 2>/dev/null && break
        sleep 10
      done
      if iam_exists policy "$boundary"; then die "could not delete $1/policy/$BOUNDARY_NAME"; fi
      echo "$1: deleted policy $BOUNDARY_NAME"
      deleted "$1/policy/$BOUNDARY_NAME"
    else
      skip "$1/policy/$BOUNDARY_NAME"
    fi
  fi
}

# Count what is still there AND tagged butterfly-spike=c in this member account.
count_member_left() {
  local acct r n=0
  acct=$(aws sts get-caller-identity --query Account --output text)
  for r in $CONTROL_ROLE $CHG_ROLE $PROBE_ROLES; do
    if iam_exists role "$r" && iam_is_spike role "$r"; then n=$((n + 1)); fi
  done
  if iam_exists policy "arn:aws:iam::${acct}:policy/${BOUNDARY_NAME}" \
    && iam_is_spike policy "arn:aws:iam::${acct}:policy/${BOUNDARY_NAME}"; then n=$((n + 1)); fi
  echo "$n"
}

ACCOUNTS=()
for label in $SCP_LABELS; do
  id=$(account_id_by_name "$(account_name "$label")")
  [ -n "$id" ] || { echo "$label: no ACTIVE account, nothing to clean"; continue; }
  [ "$id" != "$EXPECTED_MGMT_ACCOUNT" ] || die "refusing: $label resolves to the management account"
  ACCOUNTS+=("$label=$id")
  as_member "$id" cleanup_member "$label"
done

# 3. Recount: tagged spike resources still present (SCPs and member fixtures).
LEFT=0
for label in $SCP_LABELS; do
  pid=$(scp_id_by_name "$(scp_name "$label")")
  if [ -n "$pid" ] && scp_is_spike "$pid"; then LEFT=$((LEFT + 1)); fi
done
for a in "${ACCOUNTS[@]+"${ACCOUNTS[@]}"}"; do
  n=$(as_member "${a#*=}" count_member_left)
  LEFT=$((LEFT + n))
done

# 4. Print only.
echo
echo "== NOT RUN. Account closure is a separate human decision (read the README first):"
for a in "${ACCOUNTS[@]+"${ACCOUNTS[@]}"}"; do
  printf '  aws organizations close-account --account-id %s --region %s   # %s\n' "${a#*=}" "$REGION" "${a%%=*}"
done
echo "== NOT RUN. Optional, only if nothing else in the Organization uses SCPs:"
printf '  aws organizations disable-policy-type --root-id %s --policy-type SERVICE_CONTROL_POLICY --region %s\n' \
  "$(aws organizations list-roots --region "$REGION" --output json | one_or_none '[.Roots[].Id]')" "$REGION"

jq -n --arg time "$(now)" --argjson left "$LEFT" \
  --argjson d "$(jq -R . "$DELETED_FILE" | jq -s .)" \
  --argjson s "$(jq -R . "$SKIPPED_FILE" | jq -s .)" \
  '{step: "99_teardown", time: $time, deleted: $d, skipped_untagged: $s,
    tagged_resources_left: $left, accounts_closed: false}' >"$O"
echo "wrote $O"
[ "$LEFT" -eq 0 ] || die "$LEFT tagged spike resource(s) still present; see $O"
