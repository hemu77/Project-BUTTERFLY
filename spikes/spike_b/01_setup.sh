#!/usr/bin/env bash
# Step 1: create the spike: 3 IAM roles, 2 Lambdas (+ their log groups), a policy engine with two
# Cedar policies, a gateway (ENFORCE) with one Lambda target and three tools, and a harness on
# Claude Haiku 5.5 with one before_tool_call hook. Everything is tagged butterfly-spike=b.
# HUMAN DECISION: creates IAM roles (AGENTS.md rule 7).
# Usage: I_APPROVE=create-spike-b BF_MODEL_ID=<Haiku 5.5 inference profile id> ./01_setup.sh
# Rerun-safe: existing spike resources (same name AND tagged) are reused or updated; anything with
# a spike name but without the tag stops the run.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
require_approval create-spike-b
[ -n "${BF_MODEL_ID:-}" ] || die "set BF_MODEL_ID to the Claude Haiku 5.5 inference profile id (README step 0)"
spike_py setup --account-id "$ACCOUNT" --model-id "$BF_MODEL_ID"
echo "Setup done. Next: ./02_direct_probe.sh"
