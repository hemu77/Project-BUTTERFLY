#!/usr/bin/env bash
# Shared helpers for Spike B. Sourced by every script; never run directly.
# AWS CLI v2 and ~/.butterfly-venv (Python 3.12 + boto3), in AWS CloudShell, us-east-1, as an IAM
# user or IAM Identity Center role (NOT the root user). The AgentCore calls are made by
# spike_b.py through boto3 (InvokeHarness is an event stream and has no AWS CLI command).
set -euo pipefail
shopt -s inherit_errexit # a failed lookup inside $( ) stops the script too

SPIKE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SPIKE_DIR/../.." && pwd)
RESULTS="$SPIKE_DIR/results"
REGION="us-east-1"

export AWS_DEFAULT_REGION="$REGION" AWS_REGION="$REGION" AWS_PAGER=""
export PATH="$HOME/.butterfly-venv/bin:$PATH" # venv built by spikes/spike_a/01_setup.sh
PY=${BF_PYTHON:-python3}

die() { echo "ERROR: $*" >&2; exit 1; }

# Sets ACCOUNT. Refuses the root user (exit 2) before anything else runs.
guard_not_root() {
  local arn
  arn=$(aws sts get-caller-identity --query Arn --output text)
  case "$arn" in
    *:root)
      cat >&2 <<MSG
REFUSING TO RUN: the caller is the account root user ($arn).
Why: the root user cannot be limited by IAM policies, and a mistake would run with unlimited
power. Sign in as an IAM user or an IAM Identity Center role and re-run.
MSG
      exit 2
      ;;
  esac
  ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
  [[ "$ACCOUNT" =~ ^[0-9]{12}$ ]] || die "could not read the caller's account id"
  mkdir -p "$RESULTS"
}

# AGENTS.md: nothing runs in the management account; the agent belongs in the tooling account.
# 0 = standalone account or member account. The management account is refused unless the human
# sets BF_SPIKE_B_IN_MANAGEMENT=yes (Spike A ran there before the member accounts existed).
# Any error other than "no Organization" stops the script; it is never read as "not management".
guard_account() {
  local out rc err
  err=$(mktemp)
  set +e
  out=$(aws organizations describe-organization --region "$REGION" \
    --query Organization.MasterAccountId --output text 2>"$err")
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    if grep -q "AWSOrganizationsNotInUseException" "$err"; then
      rm -f "$err"
      return 0
    fi
    cat "$err" >&2
    rm -f "$err"
    die "could not read the Organization (describe-organization failed)"
  fi
  rm -f "$err"
  if [ "$out" = "$ACCOUNT" ] && [ "${BF_SPIKE_B_IN_MANAGEMENT:-}" != "yes" ]; then
    die "account $ACCOUNT is the Organization's management account. AGENTS.md: nothing runs there. Run in the tooling account, or set BF_SPIKE_B_IN_MANAGEMENT=yes to accept it for this spike."
  fi
}

# require_approval VALUE : the step changes IAM, Lambda or AgentCore (AGENTS.md rule 7).
require_approval() {
  [ "${I_APPROVE:-}" = "$1" ] || die "this step is a human decision: re-run with I_APPROVE=$1 (see README)"
}

spike_py() { "$PY" "$SPIKE_DIR/spike_b.py" "$@"; }
