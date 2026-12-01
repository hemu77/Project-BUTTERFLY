#!/usr/bin/env bash
# Shared helpers for Spike C. Sourced by every script; never run directly.
# AWS CLI v2, run in AWS CloudShell in the MANAGEMENT account as an IAM user or an IAM Identity
# Center role (NOT the root user). Organizations is global; every call still passes
# --region us-east-1 (AGENTS.md).
set -euo pipefail
shopt -s inherit_errexit # a failed lookup inside $( ) stops the script too

SPIKE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SPIKE_DIR/../.." && pwd)
RESULTS="$SPIKE_DIR/results"
REGION="us-east-1"
TAG_KEY="butterfly-spike"
TAG_VAL="c"

# Facts about this Organization. The scripts refuse to run anywhere else.
EXPECTED_MGMT_ACCOUNT="999988887777"
EXPECTED_ORG_ID="o-exampleorg1"

# Member accounts (names are fixed; the e-mail addresses are a human decision, see README).
TOOLING_NAME="butterfly-tooling"
WORKLOAD_NAME="butterfly-workload"
MEMBER_ROLE="OrganizationAccountAccessRole"

# SCP files and the spike's policy names. scp_<label>.json goes to the <label> account.
SCP_LABELS="tooling workload"
scp_file() { echo "$REPO_ROOT/infra/org/scp_$1.json"; }
scp_name() { echo "butterfly-spike-c-scp-$1"; }
account_name() { # LABEL
  case "$1" in
    tooling) echo "$TOOLING_NAME" ;;
    workload) echo "$WORKLOAD_NAME" ;;
    *) die "unknown account label $1" ;;
  esac
}

export AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""

die() { echo "ERROR: $*" >&2; exit 1; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

guard_not_root() {
  local arn
  arn=$(aws sts get-caller-identity --query Arn --output text)
  case "$arn" in
    *:root)
      cat >&2 <<MSG
REFUSING TO RUN: the caller is the account root user ($arn).
Why: the root user cannot be limited by IAM policies, a mistake would run with unlimited
power, and AWS recommends never using it for day-to-day work. Sign in as an IAM user or an
IAM Identity Center role in the management account and re-run.
MSG
      exit 2
      ;;
  esac
  mkdir -p "$RESULTS"
}

# Organization-level steps run only from the management account of THIS Organization.
guard_management() {
  local caller mgmt org
  caller=$(aws sts get-caller-identity --query Account --output text)
  mgmt=$(aws organizations describe-organization --region "$REGION" \
    --query Organization.MasterAccountId --output text)
  org=$(aws organizations describe-organization --region "$REGION" \
    --query Organization.Id --output text)
  [ "$caller" = "$mgmt" ] || die "caller account $caller is not the management account ($mgmt). Org steps run only from the management account."
  [ "$caller" = "$EXPECTED_MGMT_ACCOUNT" ] || die "management account $caller is not the expected $EXPECTED_MGMT_ACCOUNT"
  [ "$org" = "$EXPECTED_ORG_ID" ] || die "organization $org is not the expected $EXPECTED_ORG_ID"
  MGMT_ACCOUNT="$caller"
}

# Lookups below use --output json and filter the WHOLE result with jq. With --output text the
# CLI applies --query to each page separately, so "| [0]" could read a later page's null as
# "absent" or an earlier page's match as the only one. More than one match is an error.
one_or_none() { # JQ_FILTER_PRODUCING_AN_ARRAY (reads JSON on stdin)
  jq -r "$1 | if length > 1 then error(\"more than one match\") else (.[0] // \"\") end"
}

# Active member account id by name, or empty. Uses State (Status is retired, see README).
account_id_by_name() { # NAME
  aws organizations list-accounts --region "$REGION" --output json \
    | one_or_none "[.Accounts[] | select(.Name == \"$1\" and .State == \"ACTIVE\") | .Id]"
}

member_id() { # LABEL -> account id; dies if missing or if it is the management account
  local id
  id=$(account_id_by_name "$(account_name "$1")")
  [ -n "$id" ] || die "no ACTIVE account named $(account_name "$1"); run 01_accounts.sh first"
  [ "$id" != "$EXPECTED_MGMT_ACCOUNT" ] || die "refusing: $1 resolves to the management account"
  echo "$id"
}

# SCP id by name (customer-managed SERVICE_CONTROL_POLICY), or empty.
scp_id_by_name() { # NAME
  aws organizations list-policies --filter SERVICE_CONTROL_POLICY --region "$REGION" --output json \
    | one_or_none "[.Policies[] | select(.Name == \"$1\" and .AwsManaged == false) | .Id]"
}

# Tag guard: only policies carrying butterfly-spike=c are ever updated, detached or deleted.
# Any lookup error stops the script (never read as "untagged" or "tagged").
scp_is_spike() { # POLICY_ID
  local v
  # "|| die": errexit is off inside an if/while condition, so a failed lookup must stop explicitly.
  v=$(aws organizations list-tags-for-resource --resource-id "$1" --region "$REGION" --output json \
    | one_or_none "[(.Tags // [])[] | select(.Key == \"$TAG_KEY\") | .Value]") \
    || die "could not read tags of SCP $1"
  [ "$v" = "$TAG_VAL" ]
}

# Account ids a policy is attached to, one per line (whole result, all pages).
scp_targets() { # POLICY_ID
  aws organizations list-targets-for-policy --policy-id "$1" --region "$REGION" --output json \
    | jq -r '.Targets[].TargetId' || die "could not list targets of SCP $1"
}

# Run a command with the credentials of OrganizationAccountAccessRole in a member account.
# The keys live only in this function's environment; nothing is written to disk.
as_member() { # ACCOUNT_ID CMD...
  local acct=$1; shift
  local creds
  creds=$(aws sts assume-role --role-arn "arn:aws:iam::${acct}:role/${MEMBER_ROLE}" \
    --role-session-name butterfly-spike-c --duration-seconds 3600 \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  [ -n "$creds" ] || die "could not assume $MEMBER_ROLE in $acct"
  (
    # A set profile would make the CLI ignore the env keys; CloudShell's container credentials
    # come after env keys in the chain, but are cleared too so nothing falls back to management.
    unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_CONTAINER_CREDENTIALS_FULL_URI \
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_AUTHORIZATION_TOKEN
    read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN <<<"$creds"
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
    [ "$(aws sts get-caller-identity --query Account --output text)" = "$acct" ] \
      || die "member session is not in account $acct"
    "$@"
  )
}

# Does an IAM role or policy exist? 0 = yes, 1 = NoSuchEntity. Any other error stops the script,
# so throttling or AccessDenied is never read as "absent".
iam_exists() { # role NAME | policy ARN
  local err rc
  set +e
  case "$1" in
    role) err=$(aws iam get-role --role-name "$2" 2>&1 >/dev/null) ;;
    policy) err=$(aws iam get-policy --policy-arn "$2" 2>&1 >/dev/null) ;;
    *) set -e; die "iam_exists: unknown kind $1" ;;
  esac
  rc=$?
  set -e
  [ "$rc" -eq 0 ] && return 0
  grep -q "(NoSuchEntity)" <<<"$err" && return 1
  die "could not check $1 $2: $err"
}

# Tag guard for IAM resources inside a member account (call through as_member). Lookup errors
# stop the script.
iam_is_spike() { # role NAME | policy ARN
  local v
  case "$1" in
    role) v=$(aws iam list-role-tags --role-name "$2" --output json \
      | one_or_none "[(.Tags // [])[] | select(.Key == \"$TAG_KEY\") | .Value]") \
      || die "could not read tags of role $2" ;;
    policy) v=$(aws iam list-policy-tags --policy-arn "$2" --output json \
      | one_or_none "[(.Tags // [])[] | select(.Key == \"$TAG_KEY\") | .Value]") \
      || die "could not read tags of policy $2" ;;
    *) die "iam_is_spike: unknown kind $1" ;;
  esac
  [ "$v" = "$TAG_VAL" ]
}

# Fixture names created inside member accounts by 03_probe.sh (all tagged butterfly-spike=c).
CONTROL_ROLE="bf-spike-c-control-target"
CHG_ROLE="butterfly-chg-spike-c-target"
BOUNDARY_NAME="butterfly-chg-boundary"
# Roles a probe could create only if an SCP failed to bite (tagged; removed by 99_teardown.sh).
PROBE_ROLES="butterfly-release butterfly-chg-spike-c-noboundary"
