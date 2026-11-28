#!/usr/bin/env bash
# Shared helpers for Spike A. Sourced by every script; never run directly.
# AWS CLI v2, run in AWS CloudShell as an IAM user or role (NOT the root user).
set -euo pipefail

SPIKE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SPIKE_DIR/../.." && pwd)
RESULTS="$SPIKE_DIR/results"
STATE="$HOME/.butterfly-spike-a" # plans, policies, short-lived keys. Never inside the repo.
TF_DIR="$SPIKE_DIR/tf"
IAM_DIR="$REPO_ROOT/infra/envs/sandbox/iam"
TAG_KEY="butterfly-spike"
TAG_VAL="a"
CHG_PREFIX="butterfly-chg-spike-"
REGION="us-east-1"

export AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""
# CloudShell home is about 1 GB and the AWS provider alone is several hundred MB, so the one
# shared provider copy lives on the larger, per-session /tmp. After a CloudShell restart, re-run
# 01_setup.sh (init is idempotent) before the other steps.
export TF_PLUGIN_CACHE_DIR="/tmp/butterfly-tf-plugin-cache"
export TF_IN_AUTOMATION=1
export PATH="$HOME/.butterfly-venv/bin:$HOME/.local/bin:$PATH" # venv: Python 3.12 + boto3 (01_setup.sh)

prepare_state() {
  mkdir -p "$RESULTS" "$STATE" "$TF_PLUGIN_CACHE_DIR"
  chmod 700 "$STATE"
}

# Offline JSON preview. Spike state is local, so the backend key is a placeholder.
preview_policy() { # PLAN_JSON OUT_FILE MODE(session|role) CLAIM_JSON
  (cd "$REPO_ROOT" && python3 -m minter.policy --plan "$1" --claim "$4" --mode "$3" --out "$2" \
    --account-id "$ACCOUNT" --region "$REGION" \
    --state-bucket "$BUCKET" --state-key "spike-a/no-remote-state" \
    --butterfly-arn "arn:aws:iam::${ACCOUNT}:role/butterfly-*" \
    --butterfly-arn "arn:aws:iam::${ACCOUNT}:policy/butterfly-*" \
    --butterfly-arn "arn:aws:lambda:${REGION}:${ACCOUNT}:function:butterfly-*" \
    --butterfly-arn "arn:aws:s3:::butterfly-*")
}

# Deterministic stand-in ticket hash per step (a real one is the hash of the human's ticket).
ticket() { printf 'spike-a-%s' "$1" | sha256sum | cut -d' ' -f1; }

# write_claim KIND OUT_FILE : synthetic preview fixture (contracts/claim.schema.json).
write_claim() {
  local kind type attrs max=1
  local values=""
  case "$1" in
    delete) kind=delete type=aws_lambda_function attrs='[]' ;;
    # Lambda update: must be REFUSED (NEEDS-TWO; the provider's read-back needs lambda:GetFunction).
    # FN0_TARGET / TABLE_CLASS_TARGET come from live_state; the offline preview (02) uses the fixture values.
    update) kind=update type=aws_lambda_function attrs='["timeout"]' values=",\"attribute_values\":{\"timeout\":${FN0_TARGET:-5}}" ;;
    update_table) kind=update type=aws_dynamodb_table attrs='["table_class"]'
      values=",\"attribute_values\":{\"table_class\":\"${TABLE_CLASS_TARGET:-STANDARD_INFREQUENT_ACCESS}\"}" ;;
    create) kind=create type=aws_dynamodb_table attrs='[]' ;;
    replace) kind=replace type=aws_dynamodb_table attrs='["hash_key","attribute"]' ;;
    bulk) kind=delete type=aws_lambda_function attrs='[]' max=20 ;;
    *) die "no claim for $1" ;;
  esac
  cat >"$2" <<JSON
{"ticket_hash":"$(ticket "$1")","kind":"$kind","type":"$type","selector":"spike-a","max_count":$max,
 "env":["test"],"attributes":$attrs$values,"confirmed_by_author":true}
JSON
}

die() { echo "ERROR: $*" >&2; exit 1; }

# gate [--before-apply SCRIPT] LABEL CLAIM_JSON SAVED_PLAN RECORD_JSON [PROBE_SCRIPT]
# --before-apply: SCRIPT runs under the key, then the normal apply (logged as a change).
# PROBE_SCRIPT: tests the key instead of applying; never sees the snapshot.
# The only way a spike script gets a plan-derived key: minter.runner.Runner via gate.py.
# Returns 0 applied/probed, 3 other runner refusal or adapter error, 4 apply or probe failed,
# 5 verdict not PASS, 6 policy builder refused (Unsupported), 7 dogfood log write failed,
# 8 expected refusal but PASS (not applied). 2: caller is root.
gate() {
  local before=()
  if [ "${1:-}" = --before-apply ]; then
    before=(--before-apply "$2")
    shift 2
  fi
  local args=("${before[@]}" --label "$1" --claim "$2" --saved-plan "$3" --tf-dir "$TF_DIR" --state-dir "$STATE" --record "$4")
  [ -n "${5:-}" ] && args+=(--probe "$5")
  # The locked dogfood log is ON unless DOGFOOD=off is set explicitly; an opt-out is printed loudly.
  # Probe runs (04, 05) test a key rather than make a change, so those scripts set DOGFOOD=off.
  case "${DOGFOOD:-on}" in
    on) args+=(--dogfood) ;;
    off)
      echo "WARNING: DOGFOOD=off: gate run '$1' is NOT written to the locked dogfood log" >&2
      args+=(--no-dogfood)
      ;;
    *) die "DOGFOOD must be on or off (got '${DOGFOOD}')" ;;
  esac
  # GATE_EXPECT_REFUSAL=1: a deliberate refusal; the saved plan is never applied (exit 8 on PASS).
  case "${GATE_EXPECT_REFUSAL:-0}" in
    0) ;;
    1) args+=(--expect-refusal) ;;
    NEEDS-TWO) args+=(--expect-needs-two) ;;
    *) die "unexpected GATE_EXPECT_REFUSAL value" ;;
  esac
  python3 "$SPIKE_DIR/gate.py" "${args[@]}"
}

guard_not_root() {
  local arn
  arn=$(aws sts get-caller-identity --query Arn --output text)
  case "$arn" in
    *:root)
      cat >&2 <<MSG
REFUSING TO RUN: the caller is the account root user ($arn).
Why: the root user cannot be limited by IAM policies or permissions boundaries, so every
AccessDenied check in this spike would be meaningless, and a mistake would run with
unlimited power. Sign in as an IAM user or an IAM Identity Center role and re-run.
MSG
      exit 2
      ;;
  esac
  prepare_state
}

load_ids() {
  ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
  CALLER_ARN=$(aws sts get-caller-identity --query Arn --output text)
  BOUNDARY_ARN="arn:aws:iam::${ACCOUNT}:policy/butterfly-chg-boundary"
  DEPLOY_ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/butterfly-deploy"
  PLAN_ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/butterfly-plan"
  DEV_ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/butterfly-developer"
  MINTER_IAM_ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/butterfly-minter-iam"
  BUCKET="bf-spike-a-${ACCOUNT}"
  TABLE="bf-spike-a-table"
  EXEC_ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/bf-spike-a-exec"
  # Principal that stands in for minter and runner: the role or user running CloudShell.
  case "$CALLER_ARN" in
    arn:aws:sts::*:assumed-role/*)
      local rn
      rn=$(cut -d/ -f2 <<<"$CALLER_ARN")
      PRINCIPAL_ARN=$(aws iam get-role --role-name "$rn" --query Role.Arn --output text)
      ;;
    *) PRINCIPAL_ARN="$CALLER_ARN" ;;
  esac
}

# Cumulative Terraform variables. v1 must tier is delete and update only: the create and replace
# plans are built only to prove the policy builder REFUSES them; they are never applied, so later
# steps do not include them.
# Lambda updates are NEEDS-TWO in v1 (FAILURES.md 2026-11-25): the update step is planned only to
# prove the runner refuses it, so fn-0 keeps whatever timeout it has live (5 if the 2026-11-22
# update landed, 3 on a fresh estate). The must-tier update toggles the spike table's class
# (DynamoDB allows two class changes per table in 30 days). Read with your own credentials, like
# the plan. Call at top level (not in $(...)) so a failed read stops the script.
live_state() {
  FN0_LIVE=$(aws lambda get-function-configuration --function-name bf-spike-a-fn-0 --region "$REGION" \
    --query Timeout --output text) || die "cannot read fn-0's timeout"
  [[ "$FN0_LIVE" =~ ^[0-9]+$ ]] || die "unexpected fn-0 timeout: $FN0_LIVE"
  if [ "$FN0_LIVE" = 7 ]; then FN0_TARGET=5; else FN0_TARGET=7; fi
  local c
  c=$(aws dynamodb describe-table --table-name "$TABLE" --region "$REGION" \
    --query Table.TableClassSummary.TableClass --output text) || die "cannot read the table class"
  case "$c" in
    STANDARD_INFREQUENT_ACCESS) TABLE_CLASS_TARGET=STANDARD ;;
    STANDARD | None) TABLE_CLASS_TARGET=STANDARD_INFREQUENT_ACCESS ;;
    *) die "unexpected table class: $c" ;;
  esac
}

kind_vars() { # KIND
  local base="-var account_id=$ACCOUNT -var exec_role_arn=$EXEC_ROLE_ARN"
  case "$1" in
    initial) echo "$base -var fn_count=4" ;;
    delete) echo "$base -var fn_count=3" ;;
    update) echo "$base -var fn_count=3 -var fn0_timeout=${FN0_TARGET:?live_state}" ;;
    update_table) echo "$base -var fn_count=3 -var fn0_timeout=${FN0_LIVE:?live_state} -var table_class=${TABLE_CLASS_TARGET:?live_state}" ;;
    create) echo "$base -var fn_count=3 -var fn0_timeout=${FN0_LIVE:?live_state} -var create_table2=true" ;;
    replace) echo "$base -var fn_count=3 -var fn0_timeout=${FN0_LIVE:?live_state} -var table_hash_key=pk" ;;
    bulk) echo "$base -var fn_count=3 -var fn0_timeout=${FN0_LIVE:?live_state} -var bulk_count=0" ;;
    *) die "unknown kind $1" ;;
  esac
}

# The IAM root runs in its own workspace so the spike never adopts or destroys a real
# deployment's state from the same checkout.
IAM_WS="spike-a"
iam_tf() { terraform -chdir="$IAM_DIR" "$@"; }
iam_ws() { iam_tf workspace select -or-create "$IAM_WS" >/dev/null; }

# Tag guards: teardown deletes only what carries butterfly-spike=a.
role_is_spike() { # ROLE_NAME
  [ "$(aws iam list-role-tags --role-name "$1" --query "Tags[?Key=='$TAG_KEY'].Value | [0]" --output text 2>/dev/null)" = "$TAG_VAL" ]
}
secret_is_spike() { # SECRET_ID
  [ "$(aws secretsmanager describe-secret --secret-id "$1" --region "$REGION" --query "Tags[?Key=='$TAG_KEY'].Value | [0]" --output text 2>/dev/null)" = "$TAG_VAL" ]
}
param_is_spike() { # PARAM_NAME
  [ "$(aws ssm list-tags-for-resource --resource-type Parameter --resource-id "$1" --region "$REGION" --query "TagList[?Key=='$TAG_KEY'].Value | [0]" --output text 2>/dev/null)" = "$TAG_VAL" ]
}
table_is_spike() { # TABLE_NAME
  [ "$(aws dynamodb list-tags-of-resource --resource-arn "arn:aws:dynamodb:$REGION:$ACCOUNT:table/$1" --region "$REGION" --query "Tags[?Key=='$TAG_KEY'].Value | [0]" --output text 2>/dev/null)" = "$TAG_VAL" ]
}
s3object_is_spike() { # BUCKET KEY
  [ "$(aws s3api get-object-tagging --bucket "$1" --key "$2" --query "TagSet[?Key=='$TAG_KEY'].Value | [0]" --output text 2>/dev/null)" = "$TAG_VAL" ]
}
loggroup_is_spike() { # LOG_GROUP_NAME
  [ "$(aws logs list-tags-for-resource --resource-arn "arn:aws:logs:$REGION:$ACCOUNT:log-group:$1" --region "$REGION" --query "tags.\"$TAG_KEY\"" --output text 2>/dev/null)" = "$TAG_VAL" ]
}

# assume ROLE_ARN SESSION_NAME CREDS_FILE [SESSION_POLICY_FILE]
# Writes "key<TAB>secret<TAB>token" (mode 600) and sets PACKED to PackedPolicySize (percent).
# Fails closed WITHOUT relying on set -e (which bash suppresses when the caller uses &&, ||, if
# or `... && break`): any sts error, empty field or non-session key returns 1, leaves NO creds
# file (an older one is removed first) and clears PACKED. The file appears atomically (mv).
assume() {
  # A deploy-role key exists only inside the trusted runner (gate). 08 probes the deploy role's
  # trust with SPIKE_TRUST_PROBE=1 and no session policy; that key is used for one AssumeRole only.
  if [ "$1" = "$DEPLOY_ROLE_ARN" ] && [ "${SPIKE_TRUST_PROBE:-0}" != 1 ]; then
    die "deploy-role keys come only from the trusted runner (gate)"
  fi
  local args out k s t p extra tmp
  PACKED=""
  rm -f "$3" || return 1
  args=(--role-arn "$1" --role-session-name "$2" --duration-seconds 900 --output text
    --query '[Credentials.AccessKeyId,Credentials.SecretAccessKey,Credentials.SessionToken,PackedPolicySize]')
  [ -n "${4:-}" ] && args+=(--policy "file://$4")
  if ! out=$(aws sts assume-role "${args[@]}"); then
    echo "assume: sts assume-role failed for $1" >&2
    return 1
  fi
  IFS=$'\t' read -r k s t p extra <<<"$out" || true
  if [ -z "$k" ] || [ -z "$s" ] || [ -z "$t" ] || [ -n "$extra" ] ||
    ! [[ "$k" =~ ^ASIA[A-Z0-9]{12,}$ ]] || ! [[ "$t" =~ ^[A-Za-z0-9+/=]{100,}$ ]]; then
    echo "assume: sts returned no usable session key for $1" >&2
    return 1
  fi
  tmp=$(umask 077 && mktemp "$3.XXXXXX") || return 1
  if ! printf '%s\t%s\t%s\n' "$k" "$s" "$t" >"$tmp" || ! mv -f "$tmp" "$3"; then
    rm -f "$tmp"
    return 1
  fi
  [ "$p" = None ] || PACKED=$p
  return 0
}

# Credential sources the AWS CLI would otherwise fall back to (CloudShell's container
# credentials are the admin user). Mirrors gate.py _CRED_ENV/_key_env.
AMBIENT_CRED_VARS=(AWS_PROFILE AWS_DEFAULT_PROFILE AWS_CONTAINER_CREDENTIALS_FULL_URI
  AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_AUTHORIZATION_TOKEN
  AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN)

# run_as CREDS_FILE command...   (runs with that key and nothing else)
# CREDS_FILE "ENV" means the key is already in the environment (inside a gate probe).
# Dies if any key field is empty. The command runs in a subshell with every ambient credential
# source removed, so a broken key can never fall back to the caller's identity.
run_as() {
  local f=$1 k s t extra
  shift
  if [ "$f" = ENV ]; then
    k=${AWS_ACCESS_KEY_ID:-} s=${AWS_SECRET_ACCESS_KEY:-} t=${AWS_SESSION_TOKEN:-}
  else
    [ -s "$f" ] || die "run_as: no creds file $f"
    IFS=$'\t' read -r k s t extra <"$f" || true
    [ -z "${extra:-}" ] || die "run_as: malformed creds file $f"
  fi
  if [ -z "$k" ] || [ -z "$s" ] || [ -z "$t" ]; then
    die "run_as: empty credential field in ${f}; refusing to run (would fall back to ambient credentials)"
  fi
  (
    unset "${AMBIENT_CRED_VARS[@]}"
    export AWS_ACCESS_KEY_ID="$k" AWS_SECRET_ACCESS_KEY="$s" AWS_SESSION_TOKEN="$t"
    export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
    export AWS_DEFAULT_REGION="$REGION" AWS_REGION="$REGION" AWS_PAGER=""
    "$@"
  )
}

# Identity a gate probe's key (ENV) must have: the deploy role (session path) or the runner's
# per-change role (role path).
GATE_IDENTITY="butterfly-deploy|${CHG_PREFIX}*"

# identity_ok CREDS_FILE EXPECTED : 0 only if `sts get-caller-identity` under that key is an
# assumed-role session in $ACCOUNT of the expected role. EXPECTED is role names separated by | (a trailing * matches a prefix). Sets ID_SEEN to what was seen.
identity_ok() {
  local f=$1 want=$2 arn rn alt alts
  ID_SEEN=""
  arn=$(run_as "$f" aws sts get-caller-identity --query Arn --output text 2>/dev/null) || {
    ID_SEEN="(get-caller-identity failed)"
    return 1
  }
  ID_SEEN=$arn
  [ -n "${ACCOUNT:-}" ] && [ -n "$want" ] || return 1
  [[ "$arn" =~ ^arn:aws:sts::${ACCOUNT}:assumed-role/([A-Za-z0-9+=,.@_-]+)/[^/]+$ ]] || return 1
  rn=${BASH_REMATCH[1]}
  IFS='|' read -ra alts <<<"$want"
  for alt in "${alts[@]}"; do
    # shellcheck disable=SC2053 # $alt is a glob on purpose (butterfly-chg-spike-*)
    [[ "$rn" == $alt ]] && return 0
  done
  return 1
}

rec() { python3 "$SPIKE_DIR/rec.py" "$@"; }
scrub() { head -c 300 | tr '\n' ' ' | sed -E 's/[0-9]{12}/<acct>/g'; }
now() { date +%s.%N; }
FAILED=0

# wrong_identity OUTFILE LABEL EXPECTED_IDENTITY EXPECTED_RESULT WORD : records FAIL, runs nothing.
wrong_identity() {
  FAILED=1
  rec "$1" check="$2" expected="$4" verdict=FAIL exit_code=-1 \
    detail="wrong identity: expected $3, got $(scrub <<<"$ID_SEEN"); probe NOT run"
  printf 'FAIL  %-8s %s (wrong identity: %s)\n' "$5" "$2" "$(scrub <<<"$ID_SEEN")"
}

# expect_denied OUTFILE LABEL CREDS_FILE EXPECTED_IDENTITY command...
# The probe runs only after get-caller-identity under the same key shows EXPECTED_IDENTITY.
expect_denied() {
  local out_file=$1 label=$2 f=$3 want=$4 out rc verdict
  shift 4
  if ! identity_ok "$f" "$want"; then
    wrong_identity "$out_file" "$label" "$want" AccessDenied denied
    return 0
  fi
  set +e
  out=$(run_as "$f" "$@" 2>&1)
  rc=$?
  set -e
  if [ "$rc" -ne 0 ] && grep -qiE 'AccessDenied|UnauthorizedOperation|not authorized|UnauthorizedAccess' <<<"$out"; then
    verdict=PASS
  else
    verdict=FAIL
    FAILED=1
  fi
  rec "$out_file" check="$label" expected=AccessDenied verdict="$verdict" exit_code="$rc" detail="$(scrub <<<"$out")"
  printf '%s  denied   %s\n' "$verdict" "$label"
}

# expect_allowed OUTFILE LABEL CREDS_FILE EXPECTED_IDENTITY command...   (positive control)
expect_allowed() {
  local out_file=$1 label=$2 f=$3 want=$4 out rc verdict
  shift 4
  if ! identity_ok "$f" "$want"; then
    wrong_identity "$out_file" "$label" "$want" allowed allowed
    return 0
  fi
  set +e
  out=$(run_as "$f" "$@" 2>&1)
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then verdict=PASS; else
    verdict=FAIL
    FAILED=1
  fi
  rec "$out_file" check="$label" expected=allowed verdict="$verdict" exit_code="$rc" detail="$(scrub <<<"$out")"
  printf '%s  allowed  %s\n' "$verdict" "$label"
}

# Data reads that must all be AccessDenied for a key. Canary data is made by 01_setup.sh.
run_data_read_checks() { # OUTFILE PREFIX CREDS_FILE EXPECTED_IDENTITY
  local o=$1 p=$2 f=$3 id=$4
  expect_denied "$o" "$p s3:GetObject" "$f" "$id" aws s3api get-object --bucket "$BUCKET" --key canary.txt /dev/null
  expect_denied "$o" "$p s3:GetObjectVersion" "$f" "$id" aws s3api get-object --bucket "$BUCKET" --key canary.txt --version-id null /dev/null
  expect_denied "$o" "$p secretsmanager:GetSecretValue" "$f" "$id" aws secretsmanager get-secret-value --secret-id bf-spike-a-canary --region "$REGION"
  expect_denied "$o" "$p ssm:GetParameter" "$f" "$id" aws ssm get-parameter --name /bf-spike-a/canary --with-decryption --region "$REGION"
  expect_denied "$o" "$p dynamodb:GetItem" "$f" "$id" aws dynamodb get-item --table-name "$TABLE" --key '{"id":{"S":"canary"}}' --region "$REGION"
  expect_denied "$o" "$p dynamodb:Scan" "$f" "$id" aws dynamodb scan --table-name "$TABLE" --region "$REGION"
  # API operations whose IAM action differs (Service Authorization Reference): a PartiQL SELECT is
  # dynamodb:PartiQLSelect; TransactGetItems is authorized by dynamodb:GetItem (FAILURES.md 2026-11-28).
  expect_denied "$o" "$p dynamodb:PartiQLSelect (ExecuteStatement SELECT)" "$f" "$id" aws dynamodb execute-statement --statement "SELECT * FROM \"$TABLE\" WHERE id = 'canary'" --region "$REGION"
  expect_denied "$o" "$p dynamodb:GetItem (TransactGetItems)" "$f" "$id" aws dynamodb transact-get-items --transact-items "[{\"Get\":{\"TableName\":\"$TABLE\",\"Key\":{\"id\":{\"S\":\"canary\"}}}}]" --region "$REGION"
  expect_denied "$o" "$p logs:GetLogEvents" "$f" "$id" aws logs get-log-events --log-group-name /aws/lambda/bf-spike-a-fn-0 --log-stream-name canary --region "$REGION"
  expect_denied "$o" "$p lambda:GetFunction" "$f" "$id" aws lambda get-function --function-name bf-spike-a-fn-0 --region "$REGION"
}

finish() { # exits non-zero if any check failed
  if [ "$FAILED" -ne 0 ]; then
    echo "SOME CHECKS FAILED. See $RESULTS and append the cause to FAILURES.md." >&2
    exit 1
  fi
  echo "All checks passed."
}

# make_change_role NAME POLICY_FILE   -> creates via the minter-iam role (limits apply), sets
# T_CREATED, T_POLICY (epoch seconds). Trust: only PRINCIPAL_ARN (the runner stand-in).
# Used only by 07 and 08 for hand-written probe policies; plan-derived per-change roles come
# from the trusted runner (gate, role path).
make_change_role() {
  local name=$1 policy=$2 trust="$STATE/trust_$1.json"
  cat >"$trust" <<JSON
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"$PRINCIPAL_ARN"},"Action":"sts:AssumeRole"}]}
JSON
  assume "$MINTER_IAM_ROLE_ARN" "spike-minter" "$STATE/minter.creds" || die "cannot assume $MINTER_IAM_ROLE_ARN"
  run_as "$STATE/minter.creds" aws iam create-role --role-name "$name" \
    --assume-role-policy-document "file://$trust" --permissions-boundary "$BOUNDARY_ARN" \
    --max-session-duration 3600 --tags "Key=$TAG_KEY,Value=$TAG_VAL" --query Role.Arn --output text >/dev/null
  T_CREATED=$(now)
  run_as "$STATE/minter.creds" aws iam put-role-policy --role-name "$name" \
    --policy-name change --policy-document "file://$policy"
  T_POLICY=$(now)
}

delete_change_role() { # NAME
  assume "$MINTER_IAM_ROLE_ARN" "spike-minter" "$STATE/minter.creds" || die "cannot assume $MINTER_IAM_ROLE_ARN"
  run_as "$STATE/minter.creds" aws iam delete-role-policy --role-name "$1" --policy-name change
  run_as "$STATE/minter.creds" aws iam delete-role --role-name "$1"
}

# probe_script OUT_FILE VAR... : stdin is the probe body. Writes a script that gate runs under the
# plan-derived key (creds "ENV"), with the named variables carried over.
probe_script() {
  local out=$1
  shift
  { echo '#!/usr/bin/env bash'
    echo "source '$SPIKE_DIR/lib.sh'"
    declare -p "$@" | sed 's/^declare -[a-zA-Z-]* //'
    cat; } >"$out"
}
