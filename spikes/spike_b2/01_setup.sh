#!/usr/bin/env bash
# Step 1: build the review Lambda package (repo engine + vendored jsonschema/python-hcl2 for
# Python 3.12 x86_64, self-checked), then create: 3 IAM roles, 2 Lambdas (+ log groups), a policy
# engine with the B2 Cedar policies, a gateway (ENFORCE) with one Lambda target and two tools
# (butterfly_review, mint_key), and a harness on Claude Haiku 5.5 with a before_tool_call hook that
# allows only butterfly_review. Everything is tagged butterfly-spike=b2.
# HUMAN DECISION: creates IAM roles (AGENTS.md rule 7).
# Usage: I_APPROVE=create-spike-b2 ./01_setup.sh     (BF_MODEL_ID defaults to us.anthropic.claude-haiku-5-5)
# Rerun-safe: tagged B2 resources are reused or updated; a B2-named resource without the tag stops it;
# a B2 policy left CREATE_FAILED/UPDATE_FAILED is deleted and recreated.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_account
require_approval create-spike-b2
spike_py setup --account-id "$ACCOUNT" --model-id "$BF_MODEL_ID"
echo "Setup done. Next: ./02_review_runs.sh"
