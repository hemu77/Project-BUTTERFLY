#!/usr/bin/env bash
# Dogfood run: drive real, small, reversible sandbox changes through the gate and the locked log.
# Run in AWS CloudShell, us-east-1, as the same IAM Identity Center user or role that ran Spike A
# (never root). No model is involved: tickets and claims are the author's files in changes/.
#
#   ./run_changes.sh check      offline: validate every change file (no AWS call)
#   ./run_changes.sh setup      create the canaries with a normal terraform apply, OUTSIDE Butterfly
#   ./run_changes.sh run        every change through gate.py --dogfood; then export DOGFOOD.md
#   ./run_changes.sh export     verify the chain and write DOGFOOD.md (read-only)
#   ./run_changes.sh teardown   destroy the remaining canaries, OUTSIDE Butterfly
#
# setup and run need I_APPROVE=run-dogfood-changes; teardown needs I_APPROVE=destroy-dogfood-canaries.
# See README.md for the order and what each step proves.
set -euo pipefail

DOGFOOD_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MIN_PASS=15 # PLAN.md WP7: 15+ real changes

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

[ $# -eq 1 ] || usage
CMD=$1
case "$CMD" in check | setup | run | export | teardown) ;; *) usage ;; esac

need_approval() { # PHRASE
  if [ "${I_APPROVE:-}" != "$1" ]; then
    echo "REFUSING: '$CMD' changes real AWS resources. Re-run with I_APPROVE=$1 ./run_changes.sh $CMD" >&2
    exit 2
  fi
}
case "$CMD" in
  setup | run) need_approval run-dogfood-changes ;;
  teardown) need_approval destroy-dogfood-canaries ;;
esac

# Spike A's helpers: guard_not_root, load_ids, gate (the trusted runner), venv and provider cache.
# shellcheck source=../spike_a/lib.sh
source "$DOGFOOD_DIR/../spike_a/lib.sh"
TF_DIR="$DOGFOOD_DIR/tf" # gate() passes this to gate.py
CHANGES="$DOGFOOD_DIR/changes"
DRESULTS="$DOGFOOD_DIR/results"
helper() { python3 "$DOGFOOD_DIR/changes.py" "$@"; }

if [ "$CMD" = check ]; then
  helper check
  exit
fi

guard_not_root
load_ids
helper check >/dev/null || die "change files are invalid; run ./run_changes.sh check"
DSTATE="$STATE/dogfood"
mkdir -p "$DSTATE" "$DRESULTS"
chmod 700 "$DSTATE"
# One source for the bucket name: engine.signatures.dogfood_bucket_name (tested equal to Terraform).
LOG_BUCKET=$(cd "$REPO_ROOT" && python3 -c 'import sys; from engine.signatures import dogfood_bucket_name as n; print(n(sys.argv[1]))' "$ACCOUNT")
PROGRESS="$DSTATE/progress"
touch "$PROGRESS"

tf() { terraform -chdir="$TF_DIR" "$@"; }
tf_vars() { echo "-var exec_role_arn=$EXEC_ROLE_ARN -var-file=$CHANGES/$1/desired.tfvars.json"; }

check_log_bucket() {
  local lock ver
  lock=$(aws s3api get-object-lock-configuration --bucket "$LOG_BUCKET" --region "$REGION" \
    --query '[ObjectLockConfiguration.ObjectLockEnabled, ObjectLockConfiguration.Rule.DefaultRetention.Mode]' \
    --output text) || die "dogfood log bucket $LOG_BUCKET not readable; apply infra/envs/sandbox/dogfood first"
  [ "$lock" = "$(printf 'Enabled\tGOVERNANCE')" ] || die "$LOG_BUCKET Object Lock is '$lock', must be Enabled GOVERNANCE"
  ver=$(aws s3api get-bucket-versioning --bucket "$LOG_BUCKET" --region "$REGION" --query Status --output text)
  [ "$ver" = Enabled ] || die "$LOG_BUCKET versioning is '$ver', must be Enabled"
  echo "log bucket ok: $LOG_BUCKET (Object Lock GOVERNANCE, versioning Enabled)"
}

export_log() {
  local anchors=() a
  for a in ${EXPECT_HEAD:-}; do anchors+=(--expect-head "$a"); done
  python3 "$REPO_ROOT/scripts/export_dogfood.py" --bucket "$LOG_BUCKET" --region "$REGION" \
    --out "$REPO_ROOT/DOGFOOD.md" --min-pass "$MIN_PASS" "${anchors[@]}"
  echo "wrote $REPO_ROOT/DOGFOOD.md. Put the Dogfood-Head line above in the commit message."
}

case "$CMD" in
  setup)
    role_is_spike bf-spike-a-exec || die "bf-spike-a-exec missing or not tagged $TAG_KEY=$TAG_VAL; run spikes/spike_a/01_setup.sh"
    [ -s "$SPIKE_DIR/build/fn.zip" ] || die "no $SPIKE_DIR/build/fn.zip; run spikes/spike_a/01_setup.sh"
    check_log_bucket
    tf init -input=false
    estate=""
    if [ -f "$TF_DIR/terraform.tfstate" ]; then
      estate=$(tf state list) # aborts on error
    fi
    if [ -n "$estate" ] && [ "${DOGFOOD_RESET:-0}" != 1 ]; then
      echo "skip: canaries already in state ($(wc -l <<<"$estate") resources); DOGFOOD_RESET=1 re-applies 00-setup"
    else
      echo "== creating canaries OUTSIDE Butterfly (v1 cannot create): normal terraform apply"
      # shellcheck disable=SC2046
      tf apply -input=false -auto-approve $(tf_vars 00-setup)
    fi
    ;;

  run)
    check_log_bucket
    [ -f "$TF_DIR/terraform.tfstate" ] || die "no canary state; run I_APPROVE=run-dogfood-changes ./run_changes.sh setup"
    tf init -input=false >/dev/null
    # fd 3, so nothing in the loop (terraform, gate) can read the list from stdin
    while read -r name expect <&3; do
      [ "$expect" = setup ] && continue
      if grep -q "^$name " "$PROGRESS"; then
        echo "skip $name ($(grep "^$name " "$PROGRESS" | cut -d' ' -f2))"
        continue
      fi
      echo "== $name (expect $expect)"
      plan="$DSTATE/$name.tfplan"
      claim="$DSTATE/$name.claim.json"
      # Plan with YOUR credentials (as Spike A); the key comes only from the runner inside gate.
      # shellcheck disable=SC2046
      tf plan -input=false -out="$plan" $(tf_vars "$name")
      helper claim "$name" "$claim"
      set +e
      if [ "$expect" = apply ]; then
        DOGFOOD=1 gate "dogfood-$name" "$claim" "$plan" "$DRESULTS/gate.json"
      else
        DOGFOOD=1 GATE_EXPECT_REFUSAL=1 gate "dogfood-$name" "$claim" "$plan" "$DRESULTS/gate.json"
      fi
      rc=$?
      set -e
      if [ "$expect" = apply ]; then
        [ "$rc" -eq 0 ] || die "$name: gate exit $rc (expected 0). See $DRESULTS/gate.json; append the cause to FAILURES.md. Rerun resumes here."
        # The estate must now equal the author's desired state: no drift, nothing left over.
        set +e
        # shellcheck disable=SC2046
        tf plan -input=false -detailed-exitcode $(tf_vars "$name") >/dev/null
        drc=$?
        set -e
        [ "$drc" -eq 0 ] || die "$name: applied, but the estate does not match desired.tfvars.json (plan exit $drc)"
        echo "$name applied" >>"$PROGRESS"
      else
        case "$rc" in
          5 | 6) echo "$name refused" >>"$PROGRESS" ;;
          8) die "$name: expected a refusal but the verdict was PASS (not applied, no key). Append to FAILURES.md." ;;
          *) die "$name: gate exit $rc (expected 5 or 6). See $DRESULTS/gate.json." ;;
        esac
      fi
      rm -f "$plan"
    done 3< <(helper list)
    echo "== all changes done; exporting"
    export_log
    ;;

  export)
    export_log
    ;;

  teardown)
    echo "== destroying the remaining canaries OUTSIDE Butterfly (the whole fixture; the log bucket is untouched)"
    # shellcheck disable=SC2046
    tf destroy -input=false -auto-approve $(tf_vars 00-setup)
    ;;
esac
