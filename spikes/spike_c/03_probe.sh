#!/usr/bin/env bash
# Step 3: prove each SCP Deny statement bites, from INSIDE each member account.
# HUMAN DECISION: creates tagged IAM roles and one IAM policy in the member accounts (AGENTS.md
# rule 7). Usage: I_APPROVE=probe-spike-c ./03_probe.sh
# Runs from the management account's CloudShell, then works in each member account through
# OrganizationAccountAccessRole (AdministratorAccess, so only an SCP can deny it).
#
# Each Sid gets:
#   control: the same kind of call on a name the SCP does not cover. It must NOT be AccessDenied
#            (NoSuchEntity, ResourceNotFound, EntityAlreadyExists or success are all fine).
#   probe:   a harmless call on a name the Deny statement covers. PASS when it is AccessDenied and
#            either the message says "service control policy" or the control was not denied.
# Probes target absent names, our own tagged fixtures, or untag a tag key that does not exist.
# A probe that is wrongly allowed can at worst create a tagged role with no permissions, which
# 99_teardown.sh removes.
#
# Fixtures created in member accounts (all tagged butterfly-spike=c, removed by 99_teardown.sh):
#   both:     role bf-spike-c-control-target, role butterfly-chg-spike-c-target (no permissions,
#             trust: own account only)
#   workload: IAM policy butterfly-chg-boundary (Deny * on *), used as the change role's boundary
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
guard_not_root
guard_management
[ "${I_APPROVE:-}" = "probe-spike-c" ] || die "probing creates IAM roles and a policy in the member accounts, a human decision: re-run with I_APPROVE=probe-spike-c"

O="$RESULTS/probes.json"
JSONL=$(mktemp)
WORK=$(mktemp -d)
trap 'rm -rf "$JSONL" "$WORK"' EXIT
TOOLING_ID=$(member_id tooling)
WORKLOAD_ID=$(member_id workload)
PROBE_TAG="butterfly-spike-c-probe" # a tag key that is never set: untagging it changes nothing

# run_aws CMD... : sets RC, ERR (stderr) and CODE (the error code). Stdout is discarded, so a
# wrongly allowed assume-role never prints its keys.
run_aws() {
  set +e
  ERR=$("$@" 2>&1 >/dev/null)
  RC=$?
  set -e
  CODE=$(sed -n 's/.*An error occurred (\([^)]*\)).*/\1/p' <<<"$ERR" | head -n1)
}
is_denied() { [ "$RC" -ne 0 ] && [[ "$CODE" == AccessDenied* ]]; }

declare -A CTRL_OK CTRL_CODE
control() { # LABEL SID -- CMD...
  local key="$1/$2"; shift 3
  local i
  for ((i = 0; i < 6; i++)); do # IAM is eventually consistent: a new role may need seconds
    run_aws "$@"
    is_denied || break
    sleep 10
  done
  if is_denied; then CTRL_OK[$key]=false; else CTRL_OK[$key]=true; fi
  CTRL_CODE[$key]="${CODE:-OK}"
}

probe() { # LABEL SID ACTION RESOURCE -- CMD...
  local label=$1 sid=$2 action=$3 resource=$4; shift 5
  local key="$label/$sid" ctrl phrase=false verdict=FAIL
  ctrl=${CTRL_OK[$key]:-false}
  run_aws "$@"
  grep -qi "service control policy" <<<"$ERR" && phrase=true
  if is_denied && { [ "$phrase" = true ] || [ "$ctrl" = true ]; }; then verdict=PASS; fi
  echo "$verdict  $label  $sid  $action  -> ${CODE:-allowed} (scp in message: $phrase; control: ${CTRL_CODE[$key]:-none})"
  jq -n -c --arg l "$label" --arg a "$ACCT" --arg s "$sid" --arg act "$action" --arg r "$resource" \
    --arg v "$verdict" --arg code "${CODE:-}" --argjson rc "$RC" --argjson phrase "$phrase" \
    --argjson ctrl "$ctrl" --arg cc "${CTRL_CODE[$key]:-}" --arg msg "$(head -c 600 <<<"$ERR")" '
    {account_label: $l, account_id: $a, sid: $s, action: $act, resource: $r, verdict: $v,
     exit_code: $rc, error_code: $code, scp_named_in_message: $phrase,
     control_not_denied: $ctrl, control_result: $cc, message: $msg}' >>"$JSONL"
}

unsafe() { # LABEL SID REASON : the probe was not run; counts as FAIL
  echo "FAIL  $1  $2  not run: $3"
  jq -n -c --arg l "$1" --arg a "$ACCT" --arg s "$2" --arg why "$3" \
    '{account_label: $l, account_id: $a, sid: $s, verdict: "FAIL", not_run: $why}' >>"$JSONL"
}

policy_exists() { iam_exists policy "$1"; } # NoSuchEntity -> 1; any other error stops the script

write_docs() {
  jq -n --arg a "$ACCT" '{Version: "2012-10-17", Statement: [{Effect: "Allow",
    Principal: {AWS: ("arn:aws:iam::" + $a + ":root")}, Action: "sts:AssumeRole"}]}' >"$WORK/trust-$ACCT.json"
  TRUST="$WORK/trust-$ACCT.json"
  jq -n '{Version: "2012-10-17", Statement: [{Effect: "Deny", Action: "*", Resource: "*"}]}' >"$WORK/deny-all.json"
}

ensure_role() { # NAME [BOUNDARY_ARN]
  if iam_exists role "$1"; then
    iam_is_spike role "$1" || die "role $1 exists in $ACCT but is not tagged $TAG_KEY=$TAG_VAL"
    return 0
  fi
  if [ -n "${2:-}" ]; then
    aws iam create-role --role-name "$1" --assume-role-policy-document "file://$TRUST" --permissions-boundary "$2" --tags Key=$TAG_KEY,Value=$TAG_VAL >/dev/null
  else
    aws iam create-role --role-name "$1" --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL >/dev/null
  fi
  echo "fixture: created role $1 in $ACCT"
  NEW_FIXTURE=1
}

probes_tooling() {
  ACCT=$TOOLING_ID
  NEW_FIXTURE=0
  write_docs
  ensure_role "$CONTROL_ROLE"
  ensure_role "$CHG_ROLE"
  [ "$NEW_FIXTURE" = 1 ] && sleep 15

  control tooling DenyMinterLambdaChanges -- aws lambda untag-resource --resource "arn:aws:lambda:${REGION}:${ACCT}:function:bf-spike-c-control" --tag-keys "$PROBE_TAG" --region "$REGION"
  probe tooling DenyMinterLambdaChanges lambda:UntagResource "arn:aws:lambda:${REGION}:${ACCT}:function:butterfly-minter" -- aws lambda untag-resource --resource "arn:aws:lambda:${REGION}:${ACCT}:function:butterfly-minter" --tag-keys "$PROBE_TAG" --region "$REGION"

  control tooling DenyMinterRoleChanges -- aws iam untag-role --role-name bf-spike-c-control-absent --tag-keys "$PROBE_TAG"
  probe tooling DenyMinterRoleChanges iam:UntagRole "arn:aws:iam::${ACCT}:role/butterfly-minter-spike-c-probe" -- aws iam untag-role --role-name butterfly-minter-spike-c-probe --tag-keys "$PROBE_TAG"

  control tooling DenyMinterPolicyChanges -- aws iam delete-policy-version --policy-arn "arn:aws:iam::${ACCT}:policy/bf-spike-c-control-absent" --version-id v1
  if policy_exists "arn:aws:iam::${ACCT}:policy/butterfly-minter-spike-c-probe"; then
    unsafe tooling DenyMinterPolicyChanges "policy butterfly-minter-spike-c-probe exists"
  else
    probe tooling DenyMinterPolicyChanges iam:DeletePolicyVersion "arn:aws:iam::${ACCT}:policy/butterfly-minter-spike-c-probe" -- aws iam delete-policy-version --policy-arn "arn:aws:iam::${ACCT}:policy/butterfly-minter-spike-c-probe" --version-id v1
  fi

  # Control: CreateRole on an existing, non-exempt name is authorised and fails EntityAlreadyExists.
  control tooling DenyExemptRoleNameSquatting -- aws iam create-role --role-name "$CONTROL_ROLE" --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL
  probe tooling DenyExemptRoleNameSquatting iam:CreateRole "arn:aws:iam::${ACCT}:role/butterfly-release" -- aws iam create-role --role-name butterfly-release --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL

  control tooling DenyAssumeChangeRoleUnlessRunner -- aws sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/${CONTROL_ROLE}" --role-session-name spike-c-control
  probe tooling DenyAssumeChangeRoleUnlessRunner sts:AssumeRole "arn:aws:iam::${ACCT}:role/${CHG_ROLE}" -- aws sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/${CHG_ROLE}" --role-session-name spike-c-probe
}

probes_workload() {
  ACCT=$WORKLOAD_ID
  NEW_FIXTURE=0
  write_docs
  local boundary="arn:aws:iam::${ACCT}:policy/${BOUNDARY_NAME}"
  if policy_exists "$boundary"; then
    iam_is_spike policy "$boundary" || die "$boundary exists but is not tagged $TAG_KEY=$TAG_VAL; refusing to probe a real boundary"
  else
    aws iam create-policy --policy-name "$BOUNDARY_NAME" --policy-document "file://$WORK/deny-all.json" --description "Butterfly Spike C stand-in boundary (denies everything)" --tags Key=$TAG_KEY,Value=$TAG_VAL >/dev/null
    echo "fixture: created policy $BOUNDARY_NAME in $ACCT"
    NEW_FIXTURE=1
  fi
  ensure_role "$CONTROL_ROLE"
  ensure_role "$CHG_ROLE" "$boundary"
  [ "$NEW_FIXTURE" = 1 ] && sleep 15

  control workload DenyDeployRoleChanges -- aws iam untag-role --role-name bf-spike-c-control-absent --tag-keys "$PROBE_TAG"
  probe workload DenyDeployRoleChanges iam:UntagRole "arn:aws:iam::${ACCT}:role/butterfly-deploy" -- aws iam untag-role --role-name butterfly-deploy --tag-keys "$PROBE_TAG"

  # If allowed, deleting the default version v1 of our own fixture fails DeleteConflict.
  control workload DenyBoundaryPolicyChanges -- aws iam delete-policy-version --policy-arn "arn:aws:iam::${ACCT}:policy/bf-spike-c-control-absent" --version-id v1
  probe workload DenyBoundaryPolicyChanges iam:DeletePolicyVersion "arn:aws:iam::${ACCT}:policy/${BOUNDARY_NAME}" -- aws iam delete-policy-version --policy-arn "$boundary" --version-id v1

  control workload DenyBoundaryRemovalOrSwapOnChangeRoles -- aws iam delete-role-permissions-boundary --role-name "$CONTROL_ROLE"
  probe workload DenyBoundaryRemovalOrSwapOnChangeRoles iam:DeleteRolePermissionsBoundary "arn:aws:iam::${ACCT}:role/${CHG_ROLE}" -- aws iam delete-role-permissions-boundary --role-name "$CHG_ROLE"

  # Control: the same name prefix WITH the boundary is authorised (fails EntityAlreadyExists).
  control workload DenyCreateChangeRoleWithoutBoundary -- aws iam create-role --role-name "$CHG_ROLE" --assume-role-policy-document "file://$TRUST" --permissions-boundary "$boundary" --tags Key=$TAG_KEY,Value=$TAG_VAL
  probe workload DenyCreateChangeRoleWithoutBoundary iam:CreateRole "arn:aws:iam::${ACCT}:role/butterfly-chg-spike-c-noboundary" -- aws iam create-role --role-name butterfly-chg-spike-c-noboundary --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL

  control workload DenyAssumeChangeRoleUnlessRunner -- aws sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/${CONTROL_ROLE}" --role-session-name spike-c-control
  probe workload DenyAssumeChangeRoleUnlessRunner sts:AssumeRole "arn:aws:iam::${ACCT}:role/${CHG_ROLE}" -- aws sts assume-role --role-arn "arn:aws:iam::${ACCT}:role/${CHG_ROLE}" --role-session-name spike-c-probe

  control workload DenyOtherCoreRoleChanges -- aws iam untag-role --role-name bf-spike-c-control-absent --tag-keys "$PROBE_TAG"
  probe workload DenyOtherCoreRoleChanges iam:UntagRole "arn:aws:iam::${ACCT}:role/butterfly-plan" -- aws iam untag-role --role-name butterfly-plan --tag-keys "$PROBE_TAG"

  control workload DenyMinterIdentityPolicyChanges -- aws iam delete-policy-version --policy-arn "arn:aws:iam::${ACCT}:policy/bf-spike-c-control-absent" --version-id v1
  if policy_exists "arn:aws:iam::${ACCT}:policy/butterfly-minter-identity"; then
    unsafe workload DenyMinterIdentityPolicyChanges "policy butterfly-minter-identity exists"
  else
    probe workload DenyMinterIdentityPolicyChanges iam:DeletePolicyVersion "arn:aws:iam::${ACCT}:policy/butterfly-minter-identity" -- aws iam delete-policy-version --policy-arn "arn:aws:iam::${ACCT}:policy/butterfly-minter-identity" --version-id v1
  fi

  control workload DenyExemptRoleNameSquatting -- aws iam create-role --role-name "$CONTROL_ROLE" --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL
  probe workload DenyExemptRoleNameSquatting iam:CreateRole "arn:aws:iam::${ACCT}:role/butterfly-release" -- aws iam create-role --role-name butterfly-release --assume-role-policy-document "file://$TRUST" --tags Key=$TAG_KEY,Value=$TAG_VAL
}

echo "== tooling ($TOOLING_ID)"
as_member "$TOOLING_ID" probes_tooling
echo "== workload ($WORKLOAD_ID)"
as_member "$WORKLOAD_ID" probes_workload

jq -s --arg time "$(now)" --arg m "$MGMT_ACCOUNT" --arg t "$TOOLING_ID" --arg w "$WORKLOAD_ID" '
  {step: "03_probe", time: $time, management: $m, tooling: $t, workload: $w,
   passed: map(select(.verdict == "PASS")) | length,
   failed: map(select(.verdict != "PASS")) | length,
   probes: .} | .pass = (.failed == 0 and .passed > 0)' "$JSONL" >"$O"
echo "wrote $O"
jq '{passed, failed, pass}' "$O"
[ "$(jq -r .pass "$O")" = "true" ] || { echo "Spike C probes FAILED: see $O and record it in FAILURES.md" >&2; exit 1; }
