#!/usr/bin/env bash
# Dogfood run: drive real, small, reversible sandbox changes through the gate and the locked log.
# Run in AWS CloudShell, us-east-1, as the same IAM Identity Center user or role that ran Spike A
# (never root). No model is involved: tickets and claims are the author's files in changes/.
#
#   ./run_changes.sh check                offline: validate every change file (no AWS call)
#   ./run_changes.sh setup                create the canaries with a normal terraform apply, OUTSIDE Butterfly
#   ./run_changes.sh run [--first-run]    every change through gate.py --dogfood; then export DOGFOOD.md
#   ./run_changes.sh export               verify the chain and write DOGFOOD.md (read-only)
#   ./run_changes.sh teardown-gated       delete canaries THROUGH the gate where the group floor allows
#   ./run_changes.sh teardown             destroy what is left, OUTSIDE Butterfly
#
# Approvals: setup, run and teardown-gated need I_APPROVE=run-dogfood-changes; teardown needs
# I_APPROVE=destroy-dogfood-canaries-outside-butterfly. --first-run only for a brand-new log (no
# stored head yet). See README.md for the order and what each step proves.
set -euo pipefail

DOGFOOD_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MIN_APPLIED=15 # PLAN.md WP7: 15+ real changes (distinct applied plan hashes)

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

CMD=${1:-}
FIRST_RUN=()
case "$#:$CMD" in
  1:check | 1:setup | 1:run | 1:export | 1:teardown-gated | 1:teardown) ;;
  2:run | 2:export | 2:teardown-gated)
    [ "$2" = --first-run ] || usage
    FIRST_RUN=(--first-run)
    ;;
  *) usage ;;
esac

need_approval() { # PHRASE [WHY]
  if [ "${I_APPROVE:-}" != "$1" ]; then
    [ -z "${2:-}" ] || echo "$2" >&2
    echo "REFUSING: '$CMD' changes real AWS resources. Re-run with I_APPROVE=$1 ./run_changes.sh $CMD" >&2
    exit 2
  fi
}
OUTSIDE_WHY="teardown destroys the remaining canaries OUTSIDE Butterfly: no ticket, no verdict, no log
entry. It exists because v1 cannot delete the last member of a group (min_capacity floor) and has no
backup lookup for security groups. Run ./run_changes.sh teardown-gated first, so every delete the
gate can check goes through it."
case "$CMD" in
  setup | run | teardown-gated) need_approval run-dogfood-changes ;;
  teardown) need_approval destroy-dogfood-canaries-outside-butterfly "$OUTSIDE_WHY" ;;
esac

# Spike A's helpers: guard_not_root, load_ids, gate (the trusted runner), venv and provider cache.
# shellcheck source=../spike_a/lib.sh
source "$DOGFOOD_DIR/../spike_a/lib.sh"
TF_DIR="$DOGFOOD_DIR/tf" # gate() passes this to gate.py
CHANGES="$DOGFOOD_DIR/changes"
TEARDOWN="$DOGFOOD_DIR/teardown"
DRESULTS="$DOGFOOD_DIR/results"
helper() { python3 "$DOGFOOD_DIR/changes.py" "$@"; }

if [ "$CMD" = check ]; then
  helper check
  helper --teardown check
  exit
fi

guard_not_root
load_ids
helper check >/dev/null || die "change files are invalid; run ./run_changes.sh check"
helper --teardown check >/dev/null || die "teardown change files are invalid; run ./run_changes.sh check"
DSTATE="$STATE/dogfood"
mkdir -p "$DSTATE" "$DRESULTS"
chmod 700 "$DSTATE"
# One source for the bucket name: engine.signatures.dogfood_bucket_name (tested equal to Terraform).
LOG_BUCKET=$(cd "$REPO_ROOT" && python3 -c 'import sys; from engine.signatures import dogfood_bucket_name as n; print(n(sys.argv[1]))' "$ACCOUNT")
PROGRESS="$DSTATE/progress"
PENDING="$DSTATE/pending-drift" # step whose successful apply still needs its drift check
HEAD_FILE="$DSTATE/head" # last verified Dogfood-Head (COUNT:HASH); every later run must still contain it
touch "$PROGRESS"

tf() { terraform -chdir="$TF_DIR" "$@"; }
tf_vars() { # SET_DIR CHANGE -> the TFV array (quoted, so no path or ARN is word-split)
  TFV=(-var "exec_role_arn=$EXEC_ROLE_ARN" -var-file="$1/$2/desired.tfvars.json")
}

check_log_bucket() {
  local lock ver
  lock=$(aws s3api get-object-lock-configuration --bucket "$LOG_BUCKET" --region "$REGION" \
    --query '[ObjectLockConfiguration.ObjectLockEnabled, ObjectLockConfiguration.Rule.DefaultRetention.Mode, ObjectLockConfiguration.Rule.DefaultRetention.Days]' \
    --output text) || die "dogfood log bucket $LOG_BUCKET not readable; apply infra/envs/sandbox/dogfood first"
  [ "$lock" = "$(printf 'Enabled\tGOVERNANCE\t35')" ] || die "$LOG_BUCKET Object Lock is '$lock', must be Enabled GOVERNANCE 35"
  ver=$(aws s3api get-bucket-versioning --bucket "$LOG_BUCKET" --region "$REGION" --query Status --output text)
  [ "$ver" = Enabled ] || die "$LOG_BUCKET versioning is '$ver', must be Enabled"
  echo "log bucket ok: $LOG_BUCKET (Object Lock GOVERNANCE 35 days, versioning Enabled)"
}

# Extra anchors from EXPECT_HEAD (space-separated COUNT:HASH), e.g. every published Dogfood-Head.
anchor_args() {
  ANCHORS=()
  local a
  for a in ${EXPECT_HEAD:-}; do ANCHORS+=(--expect-head "$a"); done
}

# verify_log: the chain, the stored head and any anchors still hold; then the stored head advances.
# --first-run is passed only while no head is stored (the exporter refuses it once one exists).
verify_log() {
  local first=()
  [ -f "$HEAD_FILE" ] || first=("${FIRST_RUN[@]}")
  anchor_args
  python3 "$REPO_ROOT/scripts/export_dogfood.py" --bucket "$LOG_BUCKET" --region "$REGION" --verify-only \
    --head-file "$HEAD_FILE" "${first[@]}" "${ANCHORS[@]}" >/dev/null ||
    die "dogfood log does not verify against the stored head $HEAD_FILE (no head yet: --first-run, only for a brand-new log)"
}

export_log() {
  local first=()
  [ -f "$HEAD_FILE" ] || first=("${FIRST_RUN[@]}")
  anchor_args
  python3 "$REPO_ROOT/scripts/export_dogfood.py" --bucket "$LOG_BUCKET" --region "$REGION" \
    --out "$REPO_ROOT/DOGFOOD.md" --min-applied "$MIN_APPLIED" --head-file "$HEAD_FILE" "${first[@]}" "${ANCHORS[@]}"
  echo "wrote $REPO_ROOT/DOGFOOD.md; head stored in $HEAD_FILE. Put the Dogfood-Head line above in the commit message."
}

verify_estate() {
  local key=$1
  tf plan -input=false -detailed-exitcode "${TFV[@]}" >/dev/null ||
    die "$key: applied, but the estate does not match desired.tfvars.json (plan exit $?)"
  rm -f "$PENDING"
}

# drive SET_DIR PROGRESS_PREFIX: every change of one set, in order, through the gate.
drive() {
  local set_dir=$1 prefix=$2 name expect key plan claim rc prc steps flag=()
  [ "$set_dir" = "$TEARDOWN" ] && flag=(--teardown)
  steps=$(helper "${flag[@]}" list) || die "could not list changes in $set_dir"
  [ -n "$steps" ] || die "empty change list in $set_dir"
  # fd 3, so nothing in the loop (terraform, gate) can read the list from stdin
  while read -r name expect <&3; do
    [ "$expect" = setup ] && continue
    key="$prefix$name"
    if grep -q "^$key " "$PROGRESS"; then
      if [ -f "$PENDING" ] && [ "$(<"$PENDING")" = "$key" ]; then
        tf_vars "$set_dir" "$name"
        verify_estate "$key"
      fi
      echo "skip $key ($(grep "^$key " "$PROGRESS" | cut -d' ' -f2-))"
      continue
    fi
    echo "== $key (expect $expect)"
    plan="$DSTATE/${key//\//-}.tfplan"
    claim="$DSTATE/${key//\//-}.claim.json"
    tf_vars "$set_dir" "$name"
    # Plan with YOUR credentials (as Spike A); the key comes only from the runner inside gate.
    set +e
    tf plan -input=false -detailed-exitcode -out="$plan" "${TFV[@]}"
    prc=$?
    set -e
    case "$prc" in
      0)
        # Nothing to change: the estate already equals this change's desired state (an earlier run
        # applied it and stopped before recording progress). Not gated again: no new log entry.
        if [ "$expect" = apply ]; then
          echo "$key applied-earlier (empty plan, not gated)" >>"$PROGRESS"
          rm -f "$PENDING"
          echo "skip $key: already applied (empty plan); no gate call, no new log entry"
          rm -f "$plan"
          continue
        fi
        die "$key: the refused change is already in the estate (empty plan). Investigate; append to FAILURES.md."
        ;;
      2) ;;
      *) die "$key: terraform plan failed (exit $prc)" ;;
    esac
    helper "${flag[@]}" claim "$name" "$claim"
    if [ "$expect" = apply ]; then printf '%s\n' "$key" >"$PENDING"; fi
    set +e
    if [ "$expect" = apply ]; then
      DOGFOOD=on gate "dogfood-$key" "$claim" "$plan" "$DRESULTS/gate.json"
    else
      DOGFOOD=on GATE_EXPECT_REFUSAL=1 gate "dogfood-$key" "$claim" "$plan" "$DRESULTS/gate.json"
    fi
    rc=$?
    set -e
    if [ "$expect" = apply ]; then
      if [ "$rc" -eq 0 ]; then
        echo "$key applied" >>"$PROGRESS"
      else
        verify_log
        die "$key: gate exit $rc (expected 0). See $DRESULTS/gate.json; append the cause to FAILURES.md. Rerun resumes here."
      fi
      verify_log
      verify_estate "$key"
    else
      verify_log
      case "$rc" in
        5 | 6) echo "$key refused" >>"$PROGRESS" ;;
        8) die "$key: expected a refusal but the verdict was PASS (not applied, no key). Append to FAILURES.md." ;;
        *) die "$key: gate exit $rc (expected 5 or 6). See $DRESULTS/gate.json." ;;
      esac
    fi
    rm -f "$plan"
  done 3<<<"$steps"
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
      echo "skip: canaries already in state ($(wc -l <<<"$estate") resources); DOGFOOD_RESET=1 re-applies 00-setup and resets progress"
    else
      if [ "${DOGFOOD_RESET:-0}" = 1 ] || [ -s "$PROGRESS" ]; then
        # The estate goes back to 00-setup, so the progress goes with it (kept, renamed). The log is
        # never reset: its head stays the anchor.
        mv "$PROGRESS" "$PROGRESS.reset-$(date -u +%Y%m%dT%H%M%SZ)"
        touch "$PROGRESS"
        echo "progress reset with the estate (old file kept as $PROGRESS.reset-*)"
      fi
      rm -f "$PENDING"
      echo "== creating canaries OUTSIDE Butterfly (v1 cannot create): normal terraform apply"
      tf_vars "$CHANGES" 00-setup
      tf apply -input=false -auto-approve "${TFV[@]}"
    fi
    ;;

  run)
    check_log_bucket
    [ -f "$TF_DIR/terraform.tfstate" ] || die "no canary state; run I_APPROVE=run-dogfood-changes ./run_changes.sh setup"
    tf init -input=false >/dev/null
    verify_log # before the first gate: the stored head must still be in the log
    drive "$CHANGES" ""
    echo "== all changes done; exporting"
    export_log
    ;;

  teardown-gated)
    check_log_bucket
    [ -f "$TF_DIR/terraform.tfstate" ] || die "no canary state"
    if [ -f "$PENDING" ]; then
      read -r pending_key <"$PENDING" || die "cannot read the pending drift check"
      case "$pending_key" in
        teardown/*) ;;
        *) die "main change $pending_key still needs verification; finish ./run_changes.sh run first" ;;
      esac
    fi
    steps=$(helper list) || die "could not list the main changes"
    [ -n "$steps" ] || die "empty list of main changes"
    while read -r name expect; do
      [ "$expect" = setup ] || grep -q "^$name " "$PROGRESS" || die "main change $name not done; finish ./run_changes.sh run first"
    done <<<"$steps"
    tf init -input=false >/dev/null
    verify_log
    drive "$TEARDOWN" teardown/
    export_log
    echo "Left at each group's floor: I_APPROVE=destroy-dogfood-canaries-outside-butterfly ./run_changes.sh teardown"
    ;;

  export)
    export_log
    ;;

  teardown)
    echo "$OUTSIDE_WHY"
    echo "== destroying the remaining canaries OUTSIDE Butterfly (the log bucket is untouched)"
    tf init -input=false >/dev/null # the plugin cache is in /tmp, which a CloudShell restart empties
    tf_vars "$CHANGES" 00-setup
    tf destroy -input=false -auto-approve "${TFV[@]}"
    ;;
esac
