#!/usr/bin/env bash
# Short-lived, scoped credentials for the paid claim-reader eval. Run in CloudShell, us-east-1,
# signed in through the IAM Identity Center portal (not root: root cannot assume roles).
#
#   I_APPROVE=create-bedrock-eval-role scripts/bedrock_eval_role.sh create
#   I_APPROVE=paid-bedrock-eval scripts/bedrock_eval_role.sh run --live --only 01_delete_lambdas.json --out results/smoke.json
#   I_APPROVE=delete-bedrock-eval-role scripts/bedrock_eval_role.sh delete
#
# create: one role, butterfly-bedrock-eval, tagged butterfly=bedrock-eval. Trust: only the
#   caller's own Identity Center role. Permission: bedrock:InvokeModel on the Haiku 5.5 US
#   inference profile and exactly the model ARNs that profile routes to. Nothing else.
# run: assumes the role for 900 s, checks the identity, and runs scripts/eval_claims.py with
#   only those credentials in its environment. Arguments pass through.
# delete: removes the role and its inline policy, only if tagged.
set -euo pipefail
shopt -s inherit_errexit

ROLE=butterfly-bedrock-eval
POLICY=invoke-haiku-5-5
PROFILE_ID=us.anthropic.claude-haiku-5-5
REGION=us-east-1
TAG_KEY=butterfly
TAG_VAL=bedrock-eval
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
PY=${PY:-python3}

die() { echo "refused: $*" >&2; exit 2; }

caller_arn() {
  local arn
  arn=$(aws sts get-caller-identity --query Arn --output text)
  [[ -n "$arn" ]] || die "no caller identity"
  printf '%s' "$arn"
}

not_root() {
  local arn=$1
  [[ "$arn" != *":root" ]] || die "signed in as root; sign in through the access portal"
}

role_tagged() {
  local tags
  tags=$(aws iam list-role-tags --role-name "$ROLE" \
    --query "Tags[?Key=='$TAG_KEY'].Value" --output text)
  [[ "$tags" == "$TAG_VAL" ]]
}

role_exists() {
  local err
  if err=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text 2>&1 >/dev/null); then
    return 0
  fi
  [[ "$err" == *NoSuchEntity* ]] || { echo "$err" >&2; exit 3; }
  return 1
}

# The role must carry exactly our one inline policy and nothing attached.
role_policies_ok() {
  local inline attached
  # Called as `role_policies_ok || die`, where set -e is off: return 1 on any CLI error.
  inline=$(aws iam list-role-policies --role-name "$ROLE" --query 'PolicyNames' --output text) || return 1
  attached=$(aws iam list-attached-role-policies --role-name "$ROLE" --query 'AttachedPolicies[].PolicyArn' --output text) || return 1
  [[ ( -z "$inline" || "$inline" == "$POLICY" ) && -z "$attached" ]]
}

# Run a command with a clean environment: only the scoped session, no profiles, no container
# or web-identity credentials, no instance metadata.
scoped() {
  env -i PATH="$PATH" HOME="$HOME" LANG="${LANG:-C.UTF-8}" \
    AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true \
    AWS_ACCESS_KEY_ID="$key" AWS_SECRET_ACCESS_KEY="$secret" AWS_SESSION_TOKEN="$token" \
    AWS_DEFAULT_REGION="$REGION" "$@"
}

cmd_create() {
  [[ "${I_APPROVE:-}" == "create-bedrock-eval-role" ]] || die "needs I_APPROVE=create-bedrock-eval-role"
  local arn acct sso_role sso_arn profile_json work
  arn=$(caller_arn); not_root "$arn"
  [[ "$arn" =~ ^arn:aws:sts::([0-9]{12}):assumed-role/(AWSReservedSSO_[A-Za-z0-9_+=,.@-]+)/ ]] \
    || die "caller is not an Identity Center session: $arn"
  acct=${BASH_REMATCH[1]}; sso_role=${BASH_REMATCH[2]}
  sso_arn=$(aws iam get-role --role-name "$sso_role" --query Role.Arn --output text)
  work=$(mktemp -d)
  aws bedrock get-inference-profile --region "$REGION" \
    --inference-profile-identifier "$PROFILE_ID" --output json >"$work/profile.json"
  "$PY" - "$acct" "$sso_arn" "$work" <<'PYEOF'
import json, sys
acct, sso_arn, work = sys.argv[1:4]
prof = json.load(open(f"{work}/profile.json"))
models = sorted({m["modelArn"] for m in prof["models"]})
assert prof["inferenceProfileArn"].startswith(f"arn:aws:bedrock:us-east-1:{acct}:inference-profile/")
assert models and all(":foundation-model/anthropic.claude-haiku-5-5" in m for m in models), models
trust = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
    "Action": "sts:AssumeRole",
    "Condition": {"ArnEquals": {"aws:PrincipalArn": sso_arn}}}]}
perm = {"Version": "2012-10-17", "Statement": [{
    "Sid": "InvokeHaikuOnly", "Effect": "Allow", "Action": "bedrock:InvokeModel",
    "Resource": [prof["inferenceProfileArn"], *models]}]}
json.dump(trust, open(f"{work}/trust.json", "w"))
json.dump(perm, open(f"{work}/perm.json", "w"))
print("resources:", *perm["Statement"][0]["Resource"], sep="\n  ")
PYEOF
  if role_exists; then
    role_tagged || die "$ROLE exists but is not tagged $TAG_KEY=$TAG_VAL"
    role_policies_ok || die "$ROLE has other policies attached; inspect it by hand"
    aws iam update-assume-role-policy --role-name "$ROLE" --policy-document "file://$work/trust.json"
  else
    aws iam create-role --role-name "$ROLE" --max-session-duration 3600 \
      --assume-role-policy-document "file://$work/trust.json" \
      --tags "Key=$TAG_KEY,Value=$TAG_VAL" --query Role.Arn --output text
  fi
  aws iam put-role-policy --role-name "$ROLE" --policy-name "$POLICY" \
    --policy-document "file://$work/perm.json"
  rm -rf "$work"
  echo "created $ROLE (trust: $sso_arn)"
}

cmd_run() {
  [[ "${I_APPROVE:-}" == "paid-bedrock-eval" ]] || die "needs I_APPROVE=paid-bedrock-eval"
  local arn acct creds key secret token who
  arn=$(caller_arn); not_root "$arn"
  acct=$(aws sts get-caller-identity --query Account --output text)
  role_exists || die "$ROLE does not exist; run create first"
  role_tagged || die "$ROLE is not tagged $TAG_KEY=$TAG_VAL"
  role_policies_ok || die "$ROLE has other policies attached; inspect it by hand"
  creds=$(aws sts assume-role --role-arn "arn:aws:iam::$acct:role/$ROLE" \
    --role-session-name bf-eval --duration-seconds 900 \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
  read -r key secret token <<<"$creds"
  [[ "$key" == ASIA* && -n "$secret" && -n "$token" ]] || die "assume-role returned no session"
  who=$(scoped aws sts get-caller-identity --query Arn --output text)
  [[ "$who" == "arn:aws:sts::$acct:assumed-role/$ROLE/bf-eval" ]] || die "unexpected identity $who"
  echo "running as $who"
  cd "$ROOT_DIR"
  scoped I_APPROVE=paid-bedrock-eval "$PY" scripts/eval_claims.py "$@"
}

cmd_delete() {
  [[ "${I_APPROVE:-}" == "delete-bedrock-eval-role" ]] || die "needs I_APPROVE=delete-bedrock-eval-role"
  local arn
  arn=$(caller_arn); not_root "$arn"
  if ! role_exists; then echo "$ROLE already absent"; return 0; fi
  role_tagged || die "$ROLE is not tagged $TAG_KEY=$TAG_VAL; not deleting"
  local err
  if ! err=$(aws iam delete-role-policy --role-name "$ROLE" --policy-name "$POLICY" 2>&1); then
    [[ "$err" == *NoSuchEntity* ]] || { echo "$err" >&2; exit 3; }
  fi
  aws iam delete-role --role-name "$ROLE"
  echo "deleted $ROLE"
}

case "${1:-}" in
  create) shift; cmd_create "$@" ;;
  run) shift; cmd_run "$@" ;;
  delete) shift; cmd_delete "$@" ;;
  *) echo "usage: $0 create|run [eval args]|delete" >&2; exit 2 ;;
esac
