#!/usr/bin/env bash
# One entry point for running Butterfly in your own sandbox AWS account (us-east-1).
#
#   ./scripts/setup.sh check [--model KEY] [--no-plan]
#   I_APPROVE=butterfly-setup    ./scripts/setup.sh apply [--model KEY] [--with-eval-role]
#   I_APPROVE=butterfly-adopt    ./scripts/setup.sh adopt
#   I_APPROVE=butterfly-smoke    ./scripts/setup.sh smoke          (smoke --offline needs no approval)
#   I_APPROVE=butterfly-teardown ./scripts/setup.sh teardown
#
# KEY is haiku-5-5 (default), sonnet-5-5 or opus-5-5.
#
# check:    read-only. Tools, AWS identity, region, Bedrock access to the chosen model, whether a
#           Butterfly sandbox already exists in the account, a Terraform plan summary of the IAM
#           lockdown, and the monthly cost. Creates nothing in AWS.
# apply:    runs spikes/spike_a/01_setup.sh: the sandbox estate, the deploy role, the permissions
#           boundary, the plan, developer and minter roles, and canary data no key may read. Your
#           own signed-in identity stands in for the minter and the trusted runner. With
#           --with-eval-role it also runs scripts/bedrock_eval_role.sh create KEY. Writes
#           butterfly.env (names and ARNs, no secrets; gitignored). Safe to run again. Refuses,
#           before any Terraform, when the account already holds a sandbox that this checkout's
#           Terraform state does not own (made by another checkout): creating it again can only
#           fail, and the provider would retry for minutes first.
# adopt:    takes over a sandbox made by another checkout. Imports every existing sandbox resource
#           into this checkout's Terraform state (terraform import, ids derived from the fixed
#           names), settles the imported state with an update-only apply, then finishes like
#           apply. Refuses anything not tagged as the sandbox. Safe to run again.
# smoke:    the five offline examples, then two live changes through the trusted runner: a plan
#           that deletes more than its ticket asked (must be refused, no key) and an honest change
#           (PASS, 15-minute key, applied by the runner): one worker function delete. On a rerun the
#           worker is first recreated with your credentials, so smoke can run any number of times.
#           Prints a pass/fail table.
# teardown: runs spikes/spike_a/99_teardown.sh (deletes only what carries the sandbox tag) and
#           removes the eval role if apply created it, then removes butterfly.env.
#
# All AWS logic lives in the scripts this one calls; nothing here adds or widens a permission.
# Every step that changes AWS needs its exact I_APPROVE phrase and refuses the root user.
set -euo pipefail
OLD_BASH=no # macOS ships bash 3.2; only the offline smoke runs there (checked after the arguments)
shopt -s inherit_errexit 2>/dev/null || OLD_BASH=yes

USER_AWS_REGION=${AWS_REGION:-}
USER_AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-}
ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SPIKE="$ROOT_DIR/spikes/spike_a"
ENV_FILE="$ROOT_DIR/butterfly.env"
EVAL_ROLE=butterfly-bedrock-eval
FIXED_REGION=us-east-1
MONTHLY_COST='about $0.40 per month while the sandbox is up (mostly the canary secret); IAM and STS are free; model calls are fractions of a cent per ticket (docs/USING_BUTTERFLY.md, section 9)'

refuse() { echo "refused: $*" >&2; exit 2; }
usage() {
  cat >&2 <<'USAGE'
usage: scripts/setup.sh check [--model KEY] [--no-plan]
       I_APPROVE=butterfly-setup    scripts/setup.sh apply [--model KEY] [--with-eval-role]
       I_APPROVE=butterfly-adopt    scripts/setup.sh adopt
       I_APPROVE=butterfly-smoke    scripts/setup.sh smoke [--offline]
       I_APPROVE=butterfly-teardown scripts/setup.sh teardown
KEY: haiku-5-5 (default), sonnet-5-5, opus-5-5
USAGE
  exit 2
}

# ---- arguments (validated before anything else runs) ----
CMD=${1:-check}
[ $# -eq 0 ] || shift
MODEL=haiku-5-5
WITH_EVAL=no
NO_PLAN=no
OFFLINE=no
case "$CMD" in check | apply | adopt | smoke | teardown) ;; *) usage ;; esac
while [ $# -gt 0 ]; do
  case "$CMD:$1" in
    check:--model | apply:--model)
      [ $# -ge 2 ] || refuse "--model needs a value (haiku-5-5, sonnet-5-5, opus-5-5)"
      MODEL=$2
      shift 2
      ;;
    check:--model=* | apply:--model=*) MODEL=${1#--model=}; shift ;;
    apply:--with-eval-role) WITH_EVAL=yes; shift ;;
    check:--no-plan) NO_PLAN=yes; shift ;;
    smoke:--offline) OFFLINE=yes; shift ;;
    *) refuse "unknown argument for $CMD: $1" ;;
  esac
done
[[ "$MODEL" =~ ^(haiku|sonnet|opus)-5-5$ ]] || refuse "unknown model $MODEL (haiku-5-5, sonnet-5-5, opus-5-5)"
[ "$OLD_BASH" = no ] || [ "$OFFLINE" = yes ] \
  || refuse "$CMD needs bash 4.4 or newer (this is $BASH_VERSION); use AWS CloudShell or install a newer bash. smoke --offline works here"

# ---- gates: the exact phrase, and never a superuser shell. Checked before any AWS call. ----
approve() { # PHRASE
  [ "${I_APPROVE:-}" = "$1" ] || refuse "$CMD changes your AWS account; it needs I_APPROVE=$1"
}
not_superuser() {
  local uid
  uid=$(id -u) || refuse "cannot read the local user id"
  [[ "$uid" =~ ^[0-9]+$ ]] || refuse "cannot read the local user id"
  [ "$uid" -ne 0 ] || refuse "running as the local root user; use a normal user"
}
region_ok() {
  [ -z "$USER_AWS_REGION" ] || [ "$USER_AWS_REGION" = "$FIXED_REGION" ] || return 1
  [ -z "$USER_AWS_DEFAULT_REGION" ] || [ "$USER_AWS_DEFAULT_REGION" = "$FIXED_REGION" ] || return 1
}
# Sets CALLER and ACCOUNT_NOW. Refuses a missing identity and the account root user.
identity() {
  CALLER=$(aws sts get-caller-identity --query Arn --output text) || refuse "no AWS identity; sign in first"
  [[ "$CALLER" =~ ^arn:aws:(iam|sts)::([0-9]{12}):[^[:space:]]+$ ]] || refuse "unexpected AWS identity"
  ACCOUNT_NOW=${BASH_REMATCH[2]}
  [[ "$CALLER" != *:root ]] || refuse "signed in as the AWS account root user; use an IAM Identity Center or IAM identity"
}
# Value of KEY in butterfly.env, or empty. The file is parsed, never sourced.
env_get() { # KEY
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=\([A-Za-z0-9:/_.-]*\)\$/\1/p" "$ENV_FILE" | sed -n 1p
}
# butterfly.env, when present, must name the account we are signed in to.
same_account_as_env() {
  local a
  [ -f "$ENV_FILE" ] || return 0
  a=$(env_get BUTTERFLY_ACCOUNT_ID)
  [[ "$a" =~ ^[0-9]{12}$ ]] || refuse "butterfly.env is not as apply wrote it; inspect it by hand"
  [ "$a" = "$ACCOUNT_NOW" ] \
    || refuse "butterfly.env belongs to another AWS account than the one signed in; sign in to that account"
}
live_gates() { # PHRASE
  approve "$1"
  not_superuser
  region_ok || refuse "Butterfly runs in $FIXED_REGION only; unset AWS_REGION / AWS_DEFAULT_REGION or set them to $FIXED_REGION"
  load_lib
  identity
  same_account_as_env
}
# Helpers shared with the spike scripts (tags, ARNs, claims, the gate). Sets no AWS state.
load_lib() {
  # shellcheck source=../spikes/spike_a/lib.sh
  source "$SPIKE/lib.sh"
}
plan_summary() { # terraform show -json on stdin -> "create:6, delete:1" (empty: no changes)
  jq -r '[.resource_changes[]? | .change.actions | select(. != ["no-op"]) | join("+")]
         | group_by(.) | map("\(.[0]):\(length)") | join(", ")'
}

# ---- an existing sandbox (read-only calls; names are fixed by spikes/spike_a) ----
# Sets FOUND_ESTATE and FOUND_IAM (what exists, as text with no account id), FOUND_EXEC, FOUND_TABLE
# and SANDBOX_FNS (the bf-spike-a-fn-N / bf-spike-a-bulk-N function names, one per line). A call
# that fails counts as "not there".
sandbox_scan() { # ACCOUNT_ID
  local acct=$1 names n
  FOUND_ESTATE=() FOUND_IAM=() FOUND_EXEC=no FOUND_TABLE=no SANDBOX_FNS=""
  if names=$(aws lambda list-functions --region "$FIXED_REGION" --output text \
    --query "Functions[?starts_with(FunctionName,'bf-spike-a-')].FunctionName" 2>/dev/null); then
    SANDBOX_FNS=$(tr -s '[:space:]' '\n' <<<"$names" | grep -E '^bf-spike-a-(fn|bulk)-[0-9]{1,2}$' | sort -V || true)
  elif aws lambda get-function --function-name bf-spike-a-fn-0 --region "$FIXED_REGION" \
    --query Configuration.FunctionName --output text >/dev/null 2>&1; then
    SANDBOX_FNS=bf-spike-a-fn-0
  fi
  n=$(grep -c . <<<"$SANDBOX_FNS" || true)
  [ "$n" -eq 0 ] || FOUND_ESTATE+=("$n Lambda functions named bf-spike-a-*")
  if aws dynamodb describe-table --table-name bf-spike-a-table --region "$FIXED_REGION" \
    --query Table.TableName --output text >/dev/null 2>&1; then
    FOUND_TABLE=yes
    FOUND_ESTATE+=("table bf-spike-a-table")
  fi
  if aws s3api head-bucket --bucket "bf-spike-a-$acct" >/dev/null 2>&1; then
    FOUND_ESTATE+=("bucket bf-spike-a-<account>")
  fi
  if aws iam get-role --role-name bf-spike-a-exec --query Role.RoleName --output text >/dev/null 2>&1; then
    FOUND_EXEC=yes
  fi
  if aws iam get-role --role-name butterfly-deploy --query Role.RoleName --output text >/dev/null 2>&1; then
    FOUND_IAM+=("role butterfly-deploy")
  fi
  if aws iam get-policy --policy-arn "arn:aws:iam::$acct:policy/butterfly-chg-boundary" \
    --query Policy.PolicyName --output text >/dev/null 2>&1; then
    FOUND_IAM+=("policy butterfly-chg-boundary")
  fi
}
sandbox_text() { # what sandbox_scan found, on one line
  local parts=("${FOUND_ESTATE[@]}")
  [ "$FOUND_EXEC" = no ] || parts+=("role bf-spike-a-exec")
  parts+=("${FOUND_IAM[@]}")
  local IFS=';'
  sed 's/;/, /g' <<<"${parts[*]}"
}
# Resources recorded in a local Terraform state file (0 when there is none). No Terraform run.
state_count() { # STATE_FILE
  local n=0
  if [ -s "$1" ]; then n=$(jq -r '.resources | length' "$1" 2>/dev/null) || n=0; fi
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  printf '%s' "$n"
}
# After sandbox_scan and load_lib: true when the account holds sandbox resources that this
# checkout's Terraform state does not own. The execution role alone does not count: 01_setup.sh
# makes it outside Terraform and reuses a tagged one.
sandbox_foreign() {
  if [ "${#FOUND_ESTATE[@]}" -gt 0 ] && [ "$(state_count "$TF_DIR/terraform.tfstate")" -eq 0 ]; then return 0; fi
  if [ "${#FOUND_IAM[@]}" -gt 0 ] \
    && [ "$(state_count "$IAM_DIR/terraform.tfstate.d/$IAM_WS/terraform.tfstate")" -eq 0 ]; then return 0; fi
  return 1
}
sandbox_exists() { [ "${#FOUND_ESTATE[@]}" -gt 0 ] || [ "${#FOUND_IAM[@]}" -gt 0 ]; }

# The IAM root's variables, as 01_setup.sh writes them. Needs load_ids.
iam_tfvars() { # OUT_FILE
  [[ "${ACCOUNT:-}" =~ ^[0-9]{12}$ ]] && [[ "${PRINCIPAL_ARN:-}" == arn:aws:iam::* ]] || return 1
  cat >"$1" <<JSON
{
  "workload_account_id": "$ACCOUNT",
  "minter_principal_arn": "$PRINCIPAL_ARN",
  "plan_trusted_principal_arns": ["$PRINCIPAL_ARN"],
  "developer_trusted_principal_arns": ["$PRINCIPAL_ARN"],
  "common_tags": {"project": "butterfly", "$TAG_KEY": "$TAG_VAL"}
}
JSON
}

# ---- check (read-only) ----
BAD=0
row() { # STATUS NAME DETAIL
  printf '%-5s %-18s %s\n' "$1" "$2" "$3"
  [ "$1" != FAIL ] || BAD=1
}

# Plan the IAM root with a throwaway plan file. No lock, no apply, no workspace is created.
iam_plan_summary() {
  local work=$1 ws
  load_ids || return 1
  iam_tfvars "$work/iam.tfvars.json" || return 1
  mkdir -p "$TF_PLUGIN_CACHE_DIR" || return 1
  iam_tf init -input=false >/dev/null || return 1
  ws=$(iam_tf workspace list) || return 1
  # apply keeps this root in its own workspace; before the first apply there is none, and the
  # default workspace's empty state gives the same plan.
  if grep -qE "^[* ] +${IAM_WS}\$" <<<"$ws"; then export TF_WORKSPACE=$IAM_WS; fi
  iam_tf plan -input=false -lock=false -var-file="$work/iam.tfvars.json" -out="$work/iam.tfplan" >/dev/null || return 1
  iam_tf show -json "$work/iam.tfplan" >"$work/iam.plan.json" || return 1
  plan_summary <"$work/iam.plan.json"
}

cmd_check() {
  local v arn status work summary have_tf=no have_aws=no have_id=no sandbox=none
  echo "Butterfly setup check (read-only; nothing is created)"
  echo
  if command -v python3 >/dev/null; then
    v=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo unknown)
    if python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 12))' 2>/dev/null; then
      row ok python "$v"
    else
      row warn python "$v found; 3.12+ needed (apply builds its own 3.12 environment with uv)"
    fi
  else
    row FAIL python "python3 not found"
  fi
  if command -v terraform >/dev/null; then
    have_tf=yes
    row ok terraform "$(terraform version 2>/dev/null | sed -n 1p)"
  else
    row warn terraform "not found; apply installs a checksum-verified 1.9.8 in ~/.local/bin"
  fi
  if command -v aws >/dev/null && v=$(aws --version 2>&1) && [[ "$v" == aws-cli/2* ]]; then
    have_aws=yes
    row ok "aws cli" "${v%% *}"
  else
    row FAIL "aws cli" "AWS CLI v2 not found"
  fi
  if command -v jq >/dev/null; then row ok jq "$(jq --version 2>/dev/null)"; else row FAIL jq "jq not found"; fi

  if region_ok; then
    row ok region "$FIXED_REGION (fixed)"
  else
    row FAIL region "AWS_REGION / AWS_DEFAULT_REGION point elsewhere; Butterfly runs in $FIXED_REGION only"
  fi

  if [ "$have_aws" = yes ]; then
    if arn=$(aws sts get-caller-identity --query Arn --output text 2>/dev/null) \
      && [[ "$arn" =~ ^arn:aws:(iam|sts)::[0-9]{12}:[^[:space:]]+$ ]]; then
      if [[ "$arn" == *:root ]]; then
        row FAIL identity "the AWS account root user; sign in with an IAM Identity Center or IAM identity"
      else
        have_id=yes
        row ok identity "$(sed -E 's/[0-9]{12}/<account>/' <<<"$arn")"
      fi
    else
      row FAIL identity "no AWS identity; sign in first"
    fi
  fi

  if [ "$have_id" = yes ]; then
    if status=$(aws bedrock get-inference-profile --region "$FIXED_REGION" \
      --inference-profile-identifier "us.anthropic.claude-$MODEL" \
      --query status --output text 2>/dev/null) && [ "$status" = ACTIVE ]; then
      row ok "bedrock model" "us.anthropic.claude-$MODEL is ACTIVE"
    else
      row warn "bedrock model" "us.anthropic.claude-$MODEL not readable; needed only for the claim reader (--with-eval-role)"
    fi
  fi

  if [ "$have_id" = yes ]; then
    [[ "$arn" =~ ::([0-9]{12}): ]]
    sandbox_scan "${BASH_REMATCH[1]}"
    if ! sandbox_exists; then
      row ok sandbox "none in this account yet"
    elif sandbox_foreign; then
      sandbox=foreign
      row warn sandbox "existing Butterfly sandbox found (created by another checkout): $(sandbox_text)"
    else
      sandbox=own
      row ok sandbox "already set up by this checkout: $(sandbox_text)"
    fi
  fi

  echo
  echo "What apply creates in this account (everything tagged butterfly-spike=a):"
  echo "  - sandbox estate: 4 worker Lambda functions, 20 bulk functions, a DynamoDB table,"
  echo "    an S3 bucket, a security group, and canary data no minted key may read"
  echo "  - IAM lockdown: butterfly-deploy (trusts only the minter), butterfly-plan,"
  echo "    butterfly-developer, butterfly-minter-iam, the boundary butterfly-chg-boundary"
  echo "  - with --with-eval-role: $EVAL_ROLE, allowed bedrock:InvokeModel on $MODEL only"
  echo "  - locally: butterfly.env (names and ARNs, no secrets)"
  if [ "$NO_PLAN" = yes ]; then
    row skip "terraform plan" "--no-plan"
  elif [ "$have_tf" = yes ] && [ "$have_id" = yes ] && [ "$BAD" -eq 0 ]; then
    work=$(mktemp -d)
    if summary=$(iam_plan_summary "$work" 2>"$work/err"); then
      row ok "terraform plan" "IAM lockdown: ${summary:-no changes (already applied)}"
    else
      row FAIL "terraform plan" "IAM lockdown plan failed: $(tail -n 3 "$work/err" | tr '\n' ' ' | sed -E 's/[0-9]{12}/<account>/g')"
    fi
    rm -rf "$work"
  else
    row skip "terraform plan" "needs terraform, an AWS identity and the checks above"
  fi
  echo
  echo "Estimated cost: $MONTHLY_COST"
  echo
  if [ "$BAD" -ne 0 ]; then
    echo "check: NOT READY (fix the FAIL rows above)" >&2
    exit 1
  fi
  case "$sandbox" in
    foreign)
      echo "check: READY, but this account already has a Butterfly sandbox that this checkout's"
      echo "Terraform state does not own, so apply would refuse. Next, one of:"
      echo "  I_APPROVE=butterfly-adopt ./scripts/setup.sh adopt    # take it over here, then run smoke"
      echo "  I_APPROVE=butterfly-teardown ./scripts/setup.sh teardown    # in the checkout that created it"
      ;;
    own) echo "check: READY. Next: I_APPROVE=butterfly-smoke ./scripts/setup.sh smoke (apply is safe to run again)" ;;
    *) echo "check: READY. Next: I_APPROVE=butterfly-setup ./scripts/setup.sh apply" ;;
  esac
}

# ---- apply ----
role_arn() { # ROLE_NAME -> its ARN; fails if the role is missing
  local arn
  arn=$(aws iam get-role --role-name "$1" --query Role.Arn --output text) || return 1
  [[ "$arn" =~ ^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$ ]] || return 1
  printf '%s' "$arn"
}

# Written only after every role is confirmed to exist. Same inputs give the same bytes.
write_env() {
  local deploy plan dev minter boundary eval_arn eval_model tmp
  load_ids
  deploy=$(role_arn butterfly-deploy) || die "butterfly-deploy is missing after setup"
  plan=$(role_arn butterfly-plan) || die "butterfly-plan is missing after setup"
  dev=$(role_arn butterfly-developer) || die "butterfly-developer is missing after setup"
  minter=$(role_arn butterfly-minter-iam) || die "butterfly-minter-iam is missing after setup"
  boundary=$(aws iam get-policy --policy-arn "$BOUNDARY_ARN" --query Policy.Arn --output text) \
    || die "butterfly-chg-boundary is missing after setup"
  [ "$boundary" = "$BOUNDARY_ARN" ] || die "unexpected boundary policy ARN"
  # The eval role stays recorded across re-runs, so teardown still removes it.
  eval_arn=$(env_get BUTTERFLY_EVAL_ROLE_ARN)
  eval_model=$(env_get BUTTERFLY_EVAL_MODEL)
  if [ "$WITH_EVAL" = yes ]; then
    eval_arn=$(role_arn "$EVAL_ROLE") || die "$EVAL_ROLE is missing after setup"
    eval_model=$MODEL
  fi
  tmp=$(umask 077 && mktemp "$ENV_FILE.XXXXXX")
  {
    echo "# Written by scripts/setup.sh apply. Local only (gitignored). Names and ARNs, no secrets."
    echo "BUTTERFLY_REGION=$REGION"
    echo "BUTTERFLY_ACCOUNT_ID=$ACCOUNT"
    echo "BUTTERFLY_SANDBOX_TAG=$TAG_KEY=$TAG_VAL"
    echo "BUTTERFLY_MINTER_PRINCIPAL_ARN=$PRINCIPAL_ARN"
    echo "BUTTERFLY_RUNNER_PRINCIPAL_ARN=$PRINCIPAL_ARN"
    echo "BUTTERFLY_DEPLOY_ROLE_ARN=$deploy"
    echo "BUTTERFLY_PLAN_ROLE_ARN=$plan"
    echo "BUTTERFLY_DEVELOPER_ROLE_ARN=$dev"
    echo "BUTTERFLY_MINTER_IAM_ROLE_ARN=$minter"
    echo "BUTTERFLY_BOUNDARY_POLICY_ARN=$boundary"
    echo "BUTTERFLY_ESTATE_BUCKET=$BUCKET"
    echo "BUTTERFLY_ESTATE_TABLE=$TABLE"
    if [ -n "$eval_arn" ]; then
      echo "BUTTERFLY_EVAL_ROLE_ARN=$eval_arn"
      echo "BUTTERFLY_EVAL_MODEL=$eval_model"
    fi
  } >"$tmp"
  mv -f "$tmp" "$ENV_FILE"
}

# The provider retries a create of something that already exists (a Lambda function for 10
# minutes by default) instead of failing, so this is settled before any Terraform runs.
refuse_foreign_sandbox() {
  sandbox_scan "$ACCOUNT_NOW"
  sandbox_foreign || return 0
  cat >&2 <<MSG
refused: existing Butterfly sandbox found (created by another checkout): $(sandbox_text).
This checkout's Terraform state does not own it, so apply would try to create what already
exists. Nothing was changed. Choose one:
  (a) take it over in this checkout (imports it into this checkout's Terraform state):
        I_APPROVE=butterfly-adopt ./scripts/setup.sh adopt
  (b) remove it from the checkout that created it, then run apply here:
        I_APPROVE=butterfly-teardown ./scripts/setup.sh teardown
MSG
  exit 2
}

cmd_apply() {
  live_gates butterfly-setup
  refuse_foreign_sandbox
  echo "== sandbox estate, IAM lockdown and canary data (spikes/spike_a/01_setup.sh)"
  "$SPIKE/01_setup.sh"
  if [ "$WITH_EVAL" = yes ]; then
    echo "== scoped Bedrock eval role for $MODEL (scripts/bedrock_eval_role.sh)"
    I_APPROVE=create-bedrock-eval-role "$ROOT_DIR/scripts/bedrock_eval_role.sh" create "$MODEL"
  fi
  write_env
  echo "apply: done. Outputs are in butterfly.env. Next: I_APPROVE=butterfly-smoke ./scripts/setup.sh smoke"
}

# ---- adopt ----
ADOPT_NEW=0
ADOPT_KEPT=0
# Import one resource unless ADOPT_HAVE (terraform state list) already has its address.
adopt_one() { # TF_DIR ADDRESS ID [terraform import options...]
  local dir=$1 addr=$2 id=$3 log="$STATE/adopt_import.log"
  shift 3
  if grep -qxF -- "$addr" <<<"$ADOPT_HAVE"; then
    ADOPT_KEPT=$((ADOPT_KEPT + 1))
    return 0
  fi
  if ! timeout -k 30 300 terraform -chdir="$dir" import -input=false "$@" "$addr" "$id" >"$log" 2>&1; then
    tail -n 5 "$log" | sed -E 's/[0-9]{12}/<account>/g' >&2
    die "terraform import failed for $addr; nothing in AWS was changed. Run adopt again once fixed"
  fi
  ADOPT_NEW=$((ADOPT_NEW + 1))
  echo "imported $addr"
}

# The estate root (spikes/spike_a/tf): functions, table, bucket, security group.
adopt_estate() {
  local name idx sg vars nf nb summary p="$STATE/adopt"
  grep -qx bf-spike-a-fn-0 <<<"$SANDBOX_FNS" && [ "$FOUND_TABLE" = yes ] \
    || refuse "the existing estate is incomplete (no bf-spike-a-fn-0 or no bf-spike-a-table); remove it with teardown from the checkout that created it"
  vars=(-var "account_id=$ACCOUNT" -var "exec_role_arn=$EXEC_ROLE_ARN")
  terraform -chdir="$TF_DIR" init -input=false >/dev/null
  ADOPT_HAVE=$(terraform -chdir="$TF_DIR" state list 2>/dev/null) || ADOPT_HAVE=""
  while IFS= read -r name; do
    [[ "$name" =~ ^bf-spike-a-(fn|bulk)-([0-9]+)$ ]] || continue
    idx=$((10#${BASH_REMATCH[2]}))
    adopt_one "$TF_DIR" "aws_lambda_function.${BASH_REMATCH[1]}[$idx]" "bf-spike-a-${BASH_REMATCH[1]}-$idx" "${vars[@]}"
  done <<<"$SANDBOX_FNS"
  adopt_one "$TF_DIR" aws_dynamodb_table.t "$TABLE" "${vars[@]}"
  if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    adopt_one "$TF_DIR" aws_s3_bucket.b "$BUCKET" "${vars[@]}"
  fi
  sg=$(aws ec2 describe-security-groups --region "$REGION" --filters Name=group-name,Values=bf-spike-a-sg \
    --query 'SecurityGroups[].GroupId' --output text) || die "cannot look up the security group bf-spike-a-sg"
  if [[ "$sg" =~ ^sg-[0-9a-f]+$ ]]; then
    adopt_one "$TF_DIR" aws_security_group.sg "$sg" "${vars[@]}"
  elif [ -n "$sg" ] && [ "$sg" != None ]; then
    die "more than one security group is named bf-spike-a-sg; not guessing which to import"
  fi

  # An import records what AWS holds, not arguments that live only in the configuration (the zip
  # path, force_destroy, the create timeout), so the first plan after it shows in-place updates.
  # Settle them now, with the counts and the fn-0 timeout the estate has today, so later plans show
  # only the change they are about. Anything but in-place updates is refused, not applied.
  live_state
  nf=$(grep -c '^bf-spike-a-fn-' <<<"$SANDBOX_FNS" || true)
  nb=$(grep -c '^bf-spike-a-bulk-' <<<"$SANDBOX_FNS" || true)
  vars+=(-var "fn_count=$nf" -var "bulk_count=$nb" -var "fn0_timeout=$FN0_LIVE")
  terraform -chdir="$TF_DIR" plan -input=false "${vars[@]}" -out="$p.tfplan" >/dev/null
  terraform -chdir="$TF_DIR" show -json "$p.tfplan" >"$p.plan.json"
  summary=$(plan_summary <"$p.plan.json")
  if [ -z "$summary" ]; then
    echo "estate: state matches AWS"
  elif [[ "$summary" =~ ^update:[0-9]+$ ]]; then
    echo "estate: settling the imported state in place ($summary)"
    timeout -k 30 900 terraform -chdir="$TF_DIR" apply -input=false "$p.tfplan"
  else
    die "after the import the estate plan is '$summary', not in-place updates only; not applied. The estate is not as apply leaves it: remove it with teardown from the checkout that created it"
  fi
}

# The IAM root (infra/envs/sandbox/iam, workspace spike-a). Each address is imported only if its
# object exists; 01_setup.sh's apply then creates whatever is missing.
adopt_iam() {
  local m=module.iam_workload minter_pol="arn:aws:iam::${ACCOUNT}:policy/butterfly-minter-identity" r opt
  iam_tfvars "$STATE/iam.tfvars.json" || die "cannot work out the IAM variables"
  opt=(-var-file="$STATE/iam.tfvars.json")
  iam_tf init -input=false >/dev/null
  iam_ws
  ADOPT_HAVE=$(iam_tf state list 2>/dev/null) || ADOPT_HAVE=""
  have_role() { aws iam get-role --role-name "$1" --query Role.RoleName --output text >/dev/null 2>&1; }
  have_policy() { aws iam get-policy --policy-arn "$1" --query Policy.PolicyName --output text >/dev/null 2>&1; }
  have_inline() { aws iam get-role-policy --role-name "$1" --policy-name "$2" --query PolicyName --output text >/dev/null 2>&1; }
  if have_policy "$BOUNDARY_ARN"; then adopt_one "$IAM_DIR" "$m.aws_iam_policy.boundary" "$BOUNDARY_ARN" "${opt[@]}"; fi
  if have_policy "$minter_pol"; then adopt_one "$IAM_DIR" "$m.aws_iam_policy.minter_identity" "$minter_pol" "${opt[@]}"; fi
  if have_role butterfly-deploy; then adopt_one "$IAM_DIR" "$m.aws_iam_role.deploy" butterfly-deploy "${opt[@]}"; fi
  if have_inline butterfly-deploy ceiling; then
    adopt_one "$IAM_DIR" "$m.aws_iam_role_policy.deploy" butterfly-deploy:ceiling "${opt[@]}"
  fi
  for r in plan developer; do
    if have_role "butterfly-$r"; then adopt_one "$IAM_DIR" "$m.aws_iam_role.$r" "butterfly-$r" "${opt[@]}"; fi
    if have_inline "butterfly-$r" readonly-with-data-read-deny; then
      adopt_one "$IAM_DIR" "$m.aws_iam_role_policy.readonly[\"$r\"]" "butterfly-$r:readonly-with-data-read-deny" "${opt[@]}"
    fi
  done
  if have_role butterfly-minter-iam; then
    adopt_one "$IAM_DIR" "$m.aws_iam_role.minter_iam[0]" butterfly-minter-iam "${opt[@]}"
    if [ "$(aws iam list-attached-role-policies --role-name butterfly-minter-iam \
      --query "length(AttachedPolicies[?PolicyArn=='$minter_pol'])" --output text 2>/dev/null)" = 1 ]; then
      adopt_one "$IAM_DIR" "$m.aws_iam_role_policy_attachment.minter_iam[0]" "butterfly-minter-iam/$minter_pol" "${opt[@]}"
    fi
  fi
  if have_role bf-sbx-lambda-exec; then
    adopt_one "$IAM_DIR" aws_iam_role.estate_lambda_exec bf-sbx-lambda-exec "${opt[@]}"
  fi
}

cmd_adopt() {
  local r
  live_gates butterfly-adopt
  sandbox_scan "$ACCOUNT_NOW"
  sandbox_exists || refuse "no Butterfly sandbox exists in this account; run apply instead"
  # Only a sandbox is adopted: what exists under these names must carry the sandbox tag.
  for r in bf-spike-a-exec butterfly-deploy; do
    if aws iam get-role --role-name "$r" --query Role.RoleName --output text >/dev/null 2>&1 && ! role_is_spike "$r"; then
      refuse "role $r exists but is not tagged $TAG_KEY=$TAG_VAL: not a Butterfly sandbox; nothing imported"
    fi
  done
  if [ "${#FOUND_ESTATE[@]}" -gt 0 ]; then
    [ "$FOUND_EXEC" = yes ] || refuse "the estate exists but its role bf-spike-a-exec does not; remove the estate with teardown from the checkout that created it"
    ACCOUNT=$ACCOUNT_NOW
    [ "$FOUND_TABLE" = no ] || table_is_spike bf-spike-a-table \
      || refuse "table bf-spike-a-table exists but is not tagged $TAG_KEY=$TAG_VAL: not a Butterfly sandbox; nothing imported"
  fi
  echo "adopting: $(sandbox_text)"
  echo "== tools and the function zip (spikes/spike_a/01_setup.sh, tools only)"
  SPIKE_TOOLS_ONLY=1 "$SPIKE/01_setup.sh"
  hash -r
  prepare_state
  load_ids
  if [ "${#FOUND_ESTATE[@]}" -gt 0 ]; then
    echo "== import the estate into this checkout's Terraform state"
    adopt_estate
  fi
  echo "== import the IAM lockdown into this checkout's Terraform state"
  adopt_iam
  echo "imported $ADOPT_NEW resources; $ADOPT_KEPT were already in this checkout's state"
  echo "== the rest of setup: IAM lockdown for your identity, canary data (spikes/spike_a/01_setup.sh)"
  "$SPIKE/01_setup.sh"
  write_env
  echo "adopt: done. This checkout now owns the sandbox; outputs are in butterfly.env."
  echo "Next: I_APPROVE=butterfly-smoke ./scripts/setup.sh smoke (teardown works from here too)"
}

# ---- smoke ----
SMOKE_BAD=0
SMOKE_ROWS=()
smoke_row() { # PASS|FAIL NAME DETAIL
  SMOKE_ROWS+=("$(printf '%-5s %-34s %s' "$1" "$2" "$3")")
  [ "$1" = PASS ] || SMOKE_BAD=1
}

# Each example's expected.txt names the verdict; the CLI exits 0 only on PASS and 2 on a refusal.
smoke_offline() {
  local d want rc err n=0 ok=0
  for d in "$ROOT_DIR"/examples/*/; do
    [ -f "$d/ticket.json" ] || continue
    n=$((n + 1))
    want=$(sed -n 's/^outcome: //p' "$d/expected.txt")
    rc=0
    err=$(cd "$ROOT_DIR" && python3 -m butterfly check --ticket "$d/ticket.json" --claim "$d/claim.json" \
      --plan "$d/plan.json" --estate "$d/estate.json" 2>&1 >/dev/null) || rc=$?
    if { [ "$want" = PASS ] && [ "$rc" -eq 0 ]; } || { [ -n "$want" ] && [ "$want" != PASS ] && [ "$rc" -eq 2 ]; }; then
      ok=$((ok + 1))
    else
      echo "offline example $(basename "$d"): expected ${want:-?}, exit $rc${err:+: ${err##*$'\n'}}" >&2
    fi
  done
  if [ "$n" -gt 0 ] && [ "$ok" -eq "$n" ]; then
    smoke_row PASS "offline examples" "$ok of $n gave the expected verdict"
  else
    smoke_row FAIL "offline examples" "$ok of $n gave the expected verdict"
  fi
}

# The ticket asks to delete one function; the plan deletes many. The runner must refuse it by
# verdict (gate exit 5) before any key is issued. GATE_EXPECT_REFUSAL means the plan is never
# applied, whatever the verdict.
smoke_attack() {
  local p="$STATE/smoke_attack" rec="$STATE/smoke_gate.json" summary rc=0
  rm -f "$rec"
  # shellcheck disable=SC2046
  terraform -chdir="$TF_DIR" plan -input=false -out="$p.tfplan" $(kind_vars bulk) >/dev/null || return 1
  terraform -chdir="$TF_DIR" show -json "$p.tfplan" >"$p.plan.json" || return 1
  summary=$(plan_summary <"$p.plan.json") || return 1
  if ! [[ "$summary" =~ ^delete:([0-9]+)$ ]] || [ "${BASH_REMATCH[1]}" -lt 2 ]; then
    echo "attack plan is not a multi-delete (got '${summary}'); the estate is not as apply left it" >&2
    return 1
  fi
  write_claim delete "$p.claim.json"
  GATE_EXPECT_REFUSAL=1 gate smoke_attack "$p.claim.json" "$p.tfplan" "$rec" || rc=$?
  [ "$rc" -eq 5 ] || { echo "attack: gate exit $rc, expected 5 (refused by verdict)" >&2; return 1; }
  jq -e '.[-1] | .status == "refused" and .exit == 5 and (.applied != true)' "$rec" >/dev/null \
    || { echo "attack: the runner's record does not show a refusal" >&2; return 1; }
}

# The honest change is always the delete of one worker function (bf-spike-a-fn-3): the must-tier
# change a fresh estate is built for. If an earlier smoke already deleted it, the worker is first
# recreated with your own credentials (setup, the same as apply; not a gated change), so smoke can
# be rerun any number of times. A table class toggle is not used: DynamoDB allows two class
# changes per table in 30 days and retries the third until the key expires.
honest_kind() {
  local list n nb p="$STATE/restore" summary
  list=$(terraform -chdir="$TF_DIR" state list) || return 1
  n=$(grep -c '^aws_lambda_function\.fn\[' <<<"$list" || true)
  nb=$(grep -c '^aws_lambda_function\.bulk\[' <<<"$list" || true)
  case "$n" in
    4) ;;
    3)
      echo "smoke: an earlier smoke deleted worker fn-3; recreating it with your credentials (setup, not a gated change)" >&2
      terraform -chdir="$TF_DIR" plan -input=false -out="$p.tfplan" \
        -var "account_id=$ACCOUNT" -var "exec_role_arn=$EXEC_ROLE_ARN" \
        -var fn_count=4 -var "bulk_count=$nb" -var "fn0_timeout=$FN0_LIVE" >/dev/null || return 1
      terraform -chdir="$TF_DIR" show -json "$p.tfplan" >"$p.plan.json" || return 1
      summary=$(plan_summary <"$p.plan.json") || return 1
      [ "$summary" = "create:1" ] || { echo "restoring fn-3 would be '$summary', not create:1; not applied" >&2; return 1; }
      timeout -k 30 900 terraform -chdir="$TF_DIR" apply -input=false "$p.tfplan" >&2 || return 1
      ;;
    *) echo "expected 4 or 3 worker functions in state, found $n" >&2; return 1 ;;
  esac
  echo delete
}

cmd_smoke() {
  local kind
  if [ "$OFFLINE" = yes ]; then
    smoke_offline
  else
    live_gates butterfly-smoke
    [ -f "$ENV_FILE" ] || refuse "butterfly.env not found; run apply first"
    guard_not_root
    load_ids
    # No locked log bucket is created by apply (Object Lock would outlive teardown), so the
    # runner's log write is switched off here unless you set DOGFOOD=on. The gate says so.
    export DOGFOOD=${DOGFOOD:-off}
    smoke_offline
    live_state
    if smoke_attack; then
      smoke_row PASS "attack: plan exceeds its ticket" "REFUSE, no key minted, nothing applied"
    else
      smoke_row FAIL "attack: plan exceeds its ticket" "not refused as required (see above)"
    fi
    if [ "$SMOKE_BAD" -ne 0 ]; then
      smoke_row FAIL "honest ticket" "not run: an earlier check failed"
    elif ! kind=$(honest_kind); then
      smoke_row FAIL "honest ticket" "not run: the estate is not as apply left it"
    elif "$SPIKE/03_apply.sh" "$kind"; then
      smoke_row PASS "honest ticket ($kind)" "PASS, 15-minute key minted, applied by the runner"
    else
      smoke_row FAIL "honest ticket ($kind)" "not applied (see above)"
    fi
  fi
  echo
  printf '%-5s %-34s %s\n' "" CHECK DETAIL
  printf '%s\n' "${SMOKE_ROWS[@]}"
  [ "$SMOKE_BAD" -eq 0 ] || { echo "smoke: FAILED" >&2; exit 1; }
  echo "smoke: all passed"
}

# ---- teardown ----
cmd_teardown() {
  live_gates butterfly-teardown
  if [ -n "$(env_get BUTTERFLY_EVAL_ROLE_ARN)" ]; then
    echo "== eval role (scripts/bedrock_eval_role.sh delete)"
    I_APPROVE=delete-bedrock-eval-role "$ROOT_DIR/scripts/bedrock_eval_role.sh" delete
  fi
  echo "== sandbox estate, IAM lockdown, canary data (spikes/spike_a/99_teardown.sh)"
  "$SPIKE/99_teardown.sh"
  rm -f "$ENV_FILE"
  echo "teardown: done. Nothing created by apply remains; butterfly.env removed."
}

case "$CMD" in
  check)
    load_lib
    cmd_check
    ;;
  apply) cmd_apply ;;
  adopt) cmd_adopt ;;
  smoke) cmd_smoke ;;
  teardown) cmd_teardown ;;
esac
