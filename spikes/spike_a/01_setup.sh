#!/usr/bin/env bash
# Step 1: tools, prebuilt zip, spike estate, IAM lockdown, canary data. Uses YOUR credentials
# (admin-like, not root). Everything is tagged butterfly-spike=a.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
OUT="$RESULTS/setup.json"

for c in aws python3 curl unzip; do command -v "$c" >/dev/null || die "missing $c"; done
aws --version | grep 'aws-cli/2' >/dev/null || die "AWS CLI v2 required"
# The runner needs Python 3.12+ with boto3, jsonschema and python-hcl2. CloudShell's python3 is
# itself a virtualenv (no --user installs), so build our own venv in $HOME; it survives restarts
# and lib.sh puts it first on PATH. If python3 is older than 3.12, uv fetches a 3.12 for the venv.
if ! "$HOME/.butterfly-venv/bin/python" -c 'import sys, boto3, jsonschema, hcl2; assert sys.version_info >= (3, 12)' 2>/dev/null; then
  if /usr/bin/python3 -c 'import sys; assert sys.version_info >= (3, 12)'; then
    /usr/bin/python3 -m venv "$HOME/.butterfly-venv"
  else
    command -v uv >/dev/null || /usr/bin/python3 -m pip install --quiet uv
    uv venv --python 3.12 "$HOME/.butterfly-venv"
  fi
  "$HOME/.butterfly-venv/bin/python" -m pip install --quiet boto3 jsonschema "python-hcl2>=4,<8" # as requirements-dev.txt
  hash -r # bash may have cached python3 -> the system interpreter
fi
python3 -c 'import sys; assert sys.version_info >= (3, 12)' || die "Python 3.12 venv not active"

if ! command -v terraform >/dev/null; then
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  v=1.9.8; tmp=$(mktemp -d)
  curl -fsSLo "$tmp/tf.zip" "https://releases.hashicorp.com/terraform/$v/terraform_${v}_linux_${arch}.zip"
  curl -fsSLo "$tmp/sums" "https://releases.hashicorp.com/terraform/$v/terraform_${v}_SHA256SUMS"
  (cd "$tmp" && grep "linux_${arch}.zip" sums | sed 's/ .*/  tf.zip/' | sha256sum -c -)
  mkdir -p "$HOME/.local/bin" && unzip -qo "$tmp/tf.zip" -d "$HOME/.local/bin"
fi
terraform version 2>/dev/null | sed -n 1p  # sed reads all input: no SIGPIPE under pipefail

# Prebuilt Lambda zip (no archive_file anywhere).
mkdir -p "$SPIKE_DIR/build"
python3 - "$SPIKE_DIR/build/fn.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("lambda_function.py", "def handler(event, context):\n    return {'ok': True}\n")
PY

# scripts/setup.sh adopt needs the tools and the zip before it imports an existing estate.
if [ "${SPIKE_TOOLS_ONLY:-0}" = 1 ]; then
  echo "tools ready (SPIKE_TOOLS_ONLY=1: nothing created in AWS)"
  exit 0
fi

echo "== Lambda execution role (outside Terraform: an IAM type in a plan makes it UNKNOWN)"
if aws iam get-role --role-name bf-spike-a-exec >/dev/null 2>&1; then
  role_is_spike bf-spike-a-exec || die "role bf-spike-a-exec exists and is NOT tagged $TAG_KEY=$TAG_VAL; refusing to use it"
else
  cat >"$STATE/exec_trust.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}
JSON
  aws iam create-role --role-name bf-spike-a-exec --assume-role-policy-document "file://$STATE/exec_trust.json" \
    --tags "Key=$TAG_KEY,Value=$TAG_VAL" >/dev/null
  sleep 10 # IAM propagation before Lambda accepts the role
fi

echo "== spike estate (4 functions, 20 bulk, table, bucket, sg)"
terraform -chdir="$TF_DIR" init -input=false
# Spike state is local (no backend block). Once the estate exists, a rerun must NOT re-apply
# `initial`: that would recreate the deleted function, reset fn-0's timeout and make the saved
# plans stale. SPIKE_RESET=1 forces it (then rerun 03 from the start).
# Both applies below run under a 15-minute cap: an apply must fail, never hang (FAILURES.md 2026-12-02).
estate=""
if [ -f "$TF_DIR/terraform.tfstate" ]; then
  estate=$(terraform -chdir="$TF_DIR" state list) # aborts on error
fi
if [ -n "$estate" ] && [ "${SPIKE_RESET:-0}" != 1 ]; then
  echo "skip: spike estate already in state ($(wc -l <<<"$estate") resources); SPIKE_RESET=1 to re-apply initial"
else
  # shellcheck disable=SC2046
  timeout -k 30 900 terraform -chdir="$TF_DIR" apply -input=false -auto-approve $(kind_vars initial)
fi

echo "== IAM lockdown (deploy, plan, developer, boundary, minter policy)"
cat >"$STATE/iam.tfvars.json" <<JSON
{
  "workload_account_id": "$ACCOUNT",
  "minter_principal_arn": "$PRINCIPAL_ARN",
  "plan_trusted_principal_arns": ["$PRINCIPAL_ARN"],
  "developer_trusted_principal_arns": ["$PRINCIPAL_ARN"],
  "common_tags": {"project": "butterfly", "$TAG_KEY": "$TAG_VAL"}
}
JSON
# should_tier_allow_lambda_create_passrole stays false (default): the deploy role gets no iam:PassRole.
iam_tf init -input=false
iam_ws
timeout -k 30 900 terraform -chdir="$IAM_DIR" apply -input=false -auto-approve -var-file="$STATE/iam.tfvars.json"

echo "== canary data the keys must NOT be able to read"
# Each step skips if the thing exists and is tagged butterfly-spike=a, and stops if it exists
# untagged (not ours). Only a clear "not found" counts as missing; any other CLI error stops the
# script. Counts are assigned before they are compared, so a CLI error aborts under set -e. The
# table item and log stream/event carry no tags of their own, so they are checked through their
# tagged table or log group.
T="Key=$TAG_KEY,Value=$TAG_VAL"
LG=/aws/lambda/bf-spike-a-fn-0
echo "canary" >"$STATE/canary.txt"
if err=$(aws s3api head-object --bucket "$BUCKET" --key canary.txt 2>&1 >/dev/null); then
  s3object_is_spike "$BUCKET" canary.txt || die "s3://$BUCKET/canary.txt exists and is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: s3://$BUCKET/canary.txt exists"
elif grep -qE '\(404\)|Not Found' <<<"$err"; then
  aws s3api put-object --bucket "$BUCKET" --key canary.txt --body "$STATE/canary.txt" --tagging "$TAG_KEY=$TAG_VAL" >/dev/null
else
  die "head-object on s3://$BUCKET/canary.txt failed: $err"
fi
if err=$(aws secretsmanager describe-secret --secret-id bf-spike-a-canary --region "$REGION" 2>&1 >/dev/null); then
  secret_is_spike bf-spike-a-canary || die "secret bf-spike-a-canary exists and is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: secret bf-spike-a-canary exists"
elif grep -q ResourceNotFoundException <<<"$err"; then
  aws secretsmanager create-secret --name bf-spike-a-canary --secret-string canary --tags "$T" --region "$REGION" >/dev/null
else
  die "describe-secret bf-spike-a-canary failed: $err"
fi
# get-parameters (plural) reports a missing name in InvalidParameters, not as an error.
n=$(aws ssm get-parameters --names /bf-spike-a/canary --region "$REGION" --query 'length(Parameters)' --output text)
if [ "$n" != 0 ]; then
  param_is_spike /bf-spike-a/canary || die "parameter /bf-spike-a/canary exists and is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: parameter /bf-spike-a/canary exists"
else
  aws ssm put-parameter --name /bf-spike-a/canary --type SecureString --value canary --tags "$T" --region "$REGION" >/dev/null
fi
table_is_spike "$TABLE" || die "table $TABLE is NOT tagged $TAG_KEY=$TAG_VAL"
n=$(aws dynamodb get-item --table-name "$TABLE" --key '{"id":{"S":"canary"}}' --region "$REGION" --query 'length(Item.id.S || `""`)' --output text)
if [ "$n" != 0 ]; then
  table_is_spike "$TABLE" || die "table $TABLE has the canary item and is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: canary item in $TABLE exists"
else
  aws dynamodb put-item --table-name "$TABLE" --item '{"id":{"S":"canary"}}' --region "$REGION"
fi
n=$(aws logs describe-log-groups --log-group-name-prefix "$LG" --region "$REGION" --query "length(logGroups[?logGroupName=='$LG'])" --output text)
if [ "$n" != 0 ]; then
  loggroup_is_spike "$LG" || die "log group $LG exists and is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: log group $LG exists"
else
  aws logs create-log-group --log-group-name "$LG" --tags "$TAG_KEY=$TAG_VAL" --region "$REGION"
fi
n=$(aws logs describe-log-streams --log-group-name "$LG" --log-stream-name-prefix canary --region "$REGION" --query "length(logStreams[?logStreamName=='canary'])" --output text)
if [ "$n" != 0 ]; then
  loggroup_is_spike "$LG" || die "log group $LG is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: log stream $LG/canary exists"
else
  aws logs create-log-stream --log-group-name "$LG" --log-stream-name canary --region "$REGION"
fi
n=$(aws logs get-log-events --log-group-name "$LG" --log-stream-name canary --limit 1 --start-from-head --region "$REGION" --query 'length(events)' --output text)
if [ "$n" != 0 ]; then
  loggroup_is_spike "$LG" || die "log group $LG is NOT tagged $TAG_KEY=$TAG_VAL"
  echo "skip: canary log event exists"
else
  aws logs put-log-events --log-group-name "$LG" --log-stream-name canary --region "$REGION" \
    --log-events "timestamp=$(($(date +%s) * 1000)),message=canary" >/dev/null
fi

rec "$OUT" step=setup account_suffix="${ACCOUNT: -4}" terraform="$(terraform version 2>/dev/null | sed -n 1p)"
echo "Setup done. Next: ./03_apply.sh delete"
