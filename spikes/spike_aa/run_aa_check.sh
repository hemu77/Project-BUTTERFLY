#!/usr/bin/env bash
# Spike AA: run IAM Access Analyzer's formal check (minter/formal_check.py) live on three policies:
# the honest C01 session policy (expect all PASS), C01 + lambda:* on * (expect CheckNoNewAccess FAIL),
# and C01 without its iam deny + iam:PassRole (expect CheckAccessNotGranted:iam FAIL).
# Read-only API, but billed: 15 calls at $0.0020 each (about $0.03;
# https://aws.amazon.com/iam/access-analyzer/pricing/). Changes nothing in the account.
# The caller needs access-analyzer:CheckNoNewAccess and access-analyzer:CheckAccessNotGranted.
# Usage: I_APPROVE=paid-aa-check ./spikes/spike_aa/run_aa_check.sh
# Result: results/live_<UTC date>/access_analyzer_checks.json (never overwritten) and a summary block.
set -euo pipefail
shopt -s inherit_errexit

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_PAGER=""
export PATH="$HOME/.butterfly-venv/bin:$PATH" # venv built by spikes/spike_a/01_setup.sh
PY=${BF_PYTHON:-python3}

[ "${I_APPROVE:-}" = "paid-aa-check" ] || {
  echo "ERROR: billed per call: re-run with I_APPROVE=paid-aa-check (see spikes/spike_aa/README.md)" >&2
  exit 2
}
arn=$(aws sts get-caller-identity --query Arn --output text)
case "$arn" in
  *:root)
    echo "REFUSING TO RUN: the caller is the account root user. Use an IAM user or role." >&2
    exit 2
    ;;
esac
exec "$PY" "$DIR/run_aa_check.py" --live "$@"
