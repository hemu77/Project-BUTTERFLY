#!/usr/bin/env bash
# Step 1: create (or find) the two member accounts, tooling and workload.
# HUMAN DECISION: this creates AWS accounts in Organization o-exampleorg1 (AGENTS.md rule 7).
# Usage (CloudShell, management account, not root):
#   TOOLING_EMAIL=you+bf-tooling@example.com WORKLOAD_EMAIL=you+bf-workload@example.com \
#   I_APPROVE=create-member-accounts ./01_accounts.sh
# Idempotent: an ACTIVE account with the same name is reused; an in-progress request is polled.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_management

O="$RESULTS/accounts.json"
POLL_SECONDS=15
POLL_MAX=80 # 20 minutes; AWS usually finishes in a few minutes

feature_set=$(aws organizations describe-organization --region "$REGION" \
  --query Organization.FeatureSet --output text)
[ "$feature_set" = "ALL" ] || die "organization feature set is $feature_set; SCPs need ALL features"

# Poll one create-account request until it leaves IN_PROGRESS. Prints the new account id.
wait_for_request() { # REQUEST_ID
  local i state
  for ((i = 0; i < POLL_MAX; i++)); do
    state=$(aws organizations describe-create-account-status --create-account-request-id "$1" \
      --region "$REGION" --query CreateAccountStatus.State --output text)
    case "$state" in
      SUCCEEDED)
        aws organizations describe-create-account-status --create-account-request-id "$1" \
          --region "$REGION" --query CreateAccountStatus.AccountId --output text
        return 0
        ;;
      FAILED)
        die "create-account $1 FAILED: $(aws organizations describe-create-account-status \
          --create-account-request-id "$1" --region "$REGION" \
          --query CreateAccountStatus.FailureReason --output text)"
        ;;
      IN_PROGRESS) echo "  $1 still IN_PROGRESS ($((i * POLL_SECONDS)) s)" >&2; sleep "$POLL_SECONDS" ;;
      *) die "unexpected create-account state '$state' for $1" ;;
    esac
  done
  die "create-account $1 still IN_PROGRESS after $((POLL_MAX * POLL_SECONDS)) s; re-run this script later"
}

ensure_account() { # LABEL EMAIL -> prints account id
  local label=$1 email=$2 name id req
  name=$(account_name "$label")
  id=$(account_id_by_name "$name")
  if [ -n "$id" ]; then
    echo "$label: reusing ACTIVE account $name ($id)" >&2
    echo "$id"; return 0
  fi
  req=$(aws organizations list-create-account-status --states IN_PROGRESS --region "$REGION" \
    --output json | one_or_none "[.CreateAccountStatuses[] | select(.AccountName == \"$name\") | .Id]")
  if [ -n "$req" ]; then
    echo "$label: request $req for $name already IN_PROGRESS; polling" >&2
    wait_for_request "$req"; return 0
  fi
  [ -n "$email" ] || die "no ACTIVE account named $name and no e-mail given for $label (see README)"
  [ "${I_APPROVE:-}" = "create-member-accounts" ] || die "creating $name is a human decision: re-run with I_APPROVE=create-member-accounts"
  echo "$label: creating $name" >&2
  req=$(aws organizations create-account --email "$email" --account-name "$name" --role-name "$MEMBER_ROLE" --iam-user-access-to-billing DENY --tags Key=$TAG_KEY,Value=$TAG_VAL --region "$REGION" \
    --query CreateAccountStatus.Id --output text)
  echo "$label: request $req" >&2
  wait_for_request "$req"
}

TOOLING_ID=$(ensure_account tooling "${TOOLING_EMAIL:-}")
WORKLOAD_ID=$(ensure_account workload "${WORKLOAD_EMAIL:-}")
[ "$TOOLING_ID" != "$WORKLOAD_ID" ] || die "tooling and workload resolved to the same account"

# The member role is created by AWS a moment after SUCCEEDED; wait until it can be assumed.
ROLE_WAIT_TRIES=20 # x 15 s = 5 minutes
for id in "$TOOLING_ID" "$WORKLOAD_ID"; do
  ready=false
  for ((i = 0; i < ROLE_WAIT_TRIES; i++)); do
    if aws sts assume-role --role-arn "arn:aws:iam::${id}:role/${MEMBER_ROLE}" \
      --role-session-name butterfly-spike-c-check --query AssumedRoleUser.Arn --output text >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 15
  done
  [ "$ready" = true ] || die "$MEMBER_ROLE in $id still cannot be assumed after $((ROLE_WAIT_TRIES * 15)) s; re-run this script later"
done

# E-mail addresses are personal data: they are not written to the results file.
jq -n --arg t "$TOOLING_ID" --arg w "$WORKLOAD_ID" --arg time "$(now)" \
  --arg tn "$TOOLING_NAME" --arg wn "$WORKLOAD_NAME" --arg m "$MGMT_ACCOUNT" '
  {step: "01_accounts", time: $time, management: $m,
   tooling: {name: $tn, id: $t}, workload: {name: $wn, id: $w}}' >"$O"
echo "wrote $O"
cat "$O"
