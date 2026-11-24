# Paid claim-reader run: runbook

Scope approved by the human: one smoke call, then one full pass over 30 tickets, then (separately
approved) up to four more passes for stability. Local cap $0.10 per invocation; the expected total
is about $0.02. All steps run in AWS CloudShell, us-east-1, from the repo root, signed in through
the IAM Identity Center access portal, **not root** (root cannot assume roles).

## 0. Preconditions (human)
- The Anthropic use-case form has been submitted, and the human has accepted the Haiku 5.5 model agreement.
- `aws bedrock get-foundation-model-availability --region us-east-1 --model-id anthropic.claude-haiku-5-5`
  shows `agreementAvailability.status` = `AVAILABLE`.
- Prices still $0.10 / $0.50 per 1M input / output tokens (Bedrock pricing page).

## 1. Scoped role (one IAM change, approved by the human)
```
I_APPROVE=create-bedrock-eval-role scripts/bedrock_eval_role.sh create
```
Creates `butterfly-bedrock-eval` (tag `butterfly=bedrock-eval`). Only the caller's own Identity
Center role can assume it. Its one permission is `bedrock:InvokeModel` on the
`us.anthropic.claude-haiku-5-5` profile and the exact model ARNs that profile routes to.

## 2. Smoke: one ticket, at most $0.0005
```
python scripts/eval_claims.py --only 01_delete_lambdas.json        # dry run
I_APPROVE=paid-bedrock-eval scripts/bedrock_eval_role.sh run --live \
  --only 01_delete_lambdas.json --out results/claims_smoke.json
```
Check `status` 0, `calls` 1, `uncertain_usd` 0, the token counts, and that the reply is shaped
correctly. Stop if anything is off.

## 3. Full pass: 30 tickets, at most $0.0158
```
I_APPROVE=paid-bedrock-eval scripts/bedrock_eval_role.sh run --live --out results/claims_eval_r1.json
```
Leave `--usd-cap` at its default ($0.10). Commit `results/claims_smoke.json` before this step so
the run records a clean commit (a `-dirty` suffix means uncommitted files were present). Each run
refuses to overwrite an existing output and records the commit it ran. Repeats use
`_r2` … `_r5`, only after the human approves them.

## 4. Clean up
```
I_APPROVE=delete-bedrock-eval-role scripts/bedrock_eval_role.sh delete
```
Reconcile with Cost Explorer (Bedrock, us-east-1) the next day. Commit the results files, and
append any misses or surprises to FAILURES.md.
