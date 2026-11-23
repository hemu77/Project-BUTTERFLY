#!/usr/bin/env bash
# Step 1: tools, prebuilt zip, spike estate, IAM lockdown, canary data. Uses YOUR credentials
# (admin-like, not root). Everything is tagged butterfly-spike=a.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
load_ids
OUT="$RESULTS/setup.json"

for c in aws python3 curl unzip; do command -v "$c" >/dev/null || die "missing $c"; done
aws --version | grep -q 'aws-cli/2' || die "AWS CLI v2 required"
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
terraform version | head -1

# Prebuilt Lambda zip (no archive_file anywhere).
mkdir -p "$SPIKE_DIR/build"
python3 - "$SPIKE_DIR/build/fn.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("lambda_function.py", "def handler(event, context):\n    return {'ok': True}\n")
PY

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
terraform -chdir="$TF_DIR" apply -input=false -auto-approve $(kind_vars initial)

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
iam_tf apply -input=false -auto-approve -var-file="$STATE/iam.tfvars.json"

echo "== canary data the keys must NOT be able to read"
T="Key=$TAG_KEY,Value=$TAG_VAL"
echo "canary" >"$STATE/canary.txt"
aws s3api put-object --bucket "$BUCKET" --key canary.txt --body "$STATE/canary.txt" --tagging "$TAG_KEY=$TAG_VAL" >/dev/null
aws secretsmanager create-secret --name bf-spike-a-canary --secret-string canary --tags "$T" --region "$REGION" >/dev/null
aws ssm put-parameter --name /bf-spike-a/canary --type SecureString --value canary --tags "$T" --region "$REGION" >/dev/null
aws dynamodb put-item --table-name "$TABLE" --item '{"id":{"S":"canary"}}' --region "$REGION"
aws logs create-log-group --log-group-name /aws/lambda/bf-spike-a-fn-0 --tags "$TAG_KEY=$TAG_VAL" --region "$REGION"
aws logs create-log-stream --log-group-name /aws/lambda/bf-spike-a-fn-0 --log-stream-name canary --region "$REGION"
aws logs put-log-events --log-group-name /aws/lambda/bf-spike-a-fn-0 --log-stream-name canary --region "$REGION" \
  --log-events "timestamp=$(($(date +%s) * 1000)),message=canary" >/dev/null

rec "$OUT" step=setup account_suffix="${ACCOUNT: -4}" terraform="$(terraform version | head -1)"
echo "Setup done. Next: ./03_apply.sh delete"
