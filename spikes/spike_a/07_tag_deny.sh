#!/usr/bin/env bash
# aws:TagKeys deny on the four protected tags, tested on each sandbox resource type
# (Lambda, DynamoDB, S3, security group) from a per-change role whose own identity policy
# would otherwise allow tagging. Non-protected keys are the positive control.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_trusted_runner
guard_not_root
load_ids
O="$RESULTS/tag_deny.json"
NAME="${CHG_PREFIX}tag-$(date +%s)"
cat >"$STATE/tagpol.json" <<'JSON'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["lambda:TagResource","lambda:UntagResource","dynamodb:TagResource","dynamodb:UntagResource","s3:PutBucketTagging","s3:DeleteBucketTagging","ec2:CreateTags","ec2:DeleteTags"],"Resource":"*"}]}
JSON
make_change_role "$NAME" "$STATE/tagpol.json"
SG=$(aws ec2 describe-security-groups --region "$REGION" --filters Name=group-name,Values=bf-spike-a-sg --query 'SecurityGroups[0].GroupId' --output text)
FN="arn:aws:lambda:$REGION:$ACCOUNT:function:bf-spike-a-fn-0"
TBL="arn:aws:dynamodb:$REGION:$ACCOUNT:table/$TABLE"
C="$STATE/tag.creds"
for i in $(seq 1 60); do assume "arn:aws:iam::${ACCOUNT}:role/$NAME" spike-tag "$C" 2>/dev/null && break; sleep 1; done
sleep 10 # let the inline policy settle; propagation timing is measured in 06

for key in group env role min_capacity; do
  expect_denied "$O" "lambda tag $key" "$C" aws lambda tag-resource --resource "$FN" --tags "$key=x" --region "$REGION"
  expect_denied "$O" "dynamodb tag $key" "$C" aws dynamodb tag-resource --resource-arn "$TBL" --tags "Key=$key,Value=x" --region "$REGION"
  expect_denied "$O" "security group tag $key" "$C" aws ec2 create-tags --resources "$SG" --tags "Key=$key,Value=x" --region "$REGION"
  expect_denied "$O" "s3 put-bucket-tagging $key" "$C" aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging "TagSet=[{Key=$key,Value=x}]"
  expect_denied "$O" "lambda untag $key" "$C" aws lambda untag-resource --resource "$FN" --tag-keys "$key" --region "$REGION"
  expect_denied "$O" "dynamodb untag $key" "$C" aws dynamodb untag-resource --resource-arn "$TBL" --tag-keys "$key" --region "$REGION"
done
expect_denied "$O" "s3 delete-bucket-tagging (wipes tag set)" "$C" aws s3api delete-bucket-tagging --bucket "$BUCKET"
expect_denied "$O" "ec2 delete-tags without keys (wipes tag set)" "$C" aws ec2 delete-tags --resources "$SG" --region "$REGION"
# Positive controls: a non-protected key still works.
expect_allowed "$O" "lambda tag probe (non-protected)" "$C" aws lambda tag-resource --resource "$FN" --tags probe=1 --region "$REGION"
expect_allowed "$O" "dynamodb tag probe (non-protected)" "$C" aws dynamodb tag-resource --resource-arn "$TBL" --tags Key=probe,Value=1 --region "$REGION"
expect_allowed "$O" "security group tag probe (non-protected)" "$C" aws ec2 create-tags --resources "$SG" --tags Key=probe,Value=1 --region "$REGION"
delete_change_role "$NAME"
finish
