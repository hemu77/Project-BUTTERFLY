#!/usr/bin/env bash
# Shared helpers for Spike B2. Sourced by every script; never run directly.
# Reuses Spike B's lib.sh as is (root refusal, management-account guard with the
# BF_SPIKE_B_IN_MANAGEMENT=yes override, I_APPROVE gates, AWS_PAGER='', the ~/.butterfly-venv
# Python), then points it at this folder and at spike_b2.py.
set -euo pipefail
shopt -s inherit_errexit # a failed lookup inside $( ) stops the script too

B2_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../spike_b/lib.sh
source "$B2_DIR/../spike_b/lib.sh"
SPIKE_DIR="$B2_DIR"
RESULTS="$SPIKE_DIR/results"
# The Claude Haiku 5.5 inference profile used live on 2026-12-01; setup still checks its name.
BF_MODEL_ID=${BF_MODEL_ID:-us.anthropic.claude-haiku-5-5}

spike_py() { "$PY" "$SPIKE_DIR/spike_b2.py" "$@"; }
