# Model comparison plan: Haiku 5.5 vs Opus 5.5 (and Sonnet 5.5) as the claim reader

Status: offline work done, nothing paid has run. The live run needs the author's approval of the cost
below and of the IAM change to the eval role. The production claim reader stays Claude Haiku 5.5
(AGENTS.md); other models are selectable only in the two paid evaluation scripts.

## Models and prices

| key | model | inference profile (used) | USD per 1M in / out | maxTokens | source |
|---|---|---|---|---|---|
| haiku-5-5 (default) | Claude Haiku 5.5 | `us.anthropic.claude-haiku-5-5` | 0.11 / 0.55 | 1500 | Price List; 725 live calls 2026-12-01 |
| sonnet-5-5 | Claude Sonnet 5.5 | `us.anthropic.claude-sonnet-5-5` | 2.20 / 11.00 | 3000 | Price List; Bedrock model card |
| opus-5-5 | Claude Opus 5.5 | `us.anthropic.claude-opus-5-5` | 4.40 / 22.00 | 3000 | Price List; Bedrock model card |

- Prices: AWS Price List offer file `AmazonBedrockFoundationModels`, us-east-1, publication
  2026-12-01T14:51:17Z, usage types `USE1_input_tokens_standard` / `USE1_output_tokens_standard` (the
  numbers behind https://aws.amazon.com/bedrock/pricing/, whose tables do not render as text).
  The `global.` profiles are 10% cheaper (Haiku 0.10/0.50, Sonnet 2.00/10.00, Opus 4.00/20.00); we keep
  `us.` so data stays in US regions, as for the Haiku runs.
- **Correction:** the Haiku rate pinned until now ($0.10/$0.50) was the global rate. The `us.` profile
  we call bills $0.11/$0.55, so recorded Haiku spend (`paid_summary.json`, fig7) is about 10% low.
  FAILURES.md 2026-12-01.
- IDs: Bedrock model cards `model-card-anthropic-claude-opus-5-5` and `...-sonnet-5-5` (us. geo
  profiles route to us-east-1, us-east-2, us-west-2). The coordinator confirmed with a read-only
  listing in us-east-1 that all three `us.` profiles and foundation models are ACTIVE.
- Temperature: Haiku 5.5 rejects it (live); the Opus and Sonnet 5.5 model cards do not document it.
  The client never sends it for any model. Both 5.5 big models think adaptively (cannot be disabled;
  Opus default effort medium), so reasoning tokens count as output: hence maxTokens 3000 and the
  1.5x factor below. Reasoning blocks are discarded unread, as for Haiku.

## Cost estimate

Token basis: the 5 Haiku attack runs and 5 claim runs in `results/live_2026-12-01/paid`.
Claim runs recorded tokens (mean per run: 29 calls, 10,088 in / 8,910 out). Attack runs recorded only
USD, so tokens are derived (`scripts/model_cost_estimate.py`): input from the attack prompts times
the measured 0.3605 tokens per prompt byte, output from the recorded USD at the old pin
(mean per run: 116 calls, 39,381 in / 42,768 out; reproduces every recorded USD to $5e-7).
Output is scaled for reasoning: min 1.0x Haiku's count, expected 1.5x (safety factor), high 3.0x;
ceiling = every call writes maxTokens (the most the run can spend; the scripts refuse to start when
this worst case, with the prompt-byte input bound, exceeds `--usd-cap`).

| # | run | min | expected | high | ceiling |
|---|---|---|---|---|---|
| 1 | Opus 5.5: 5 attack runs + 5 claim runs | $6.77 | **$9.62** | $18.14 | $48.94 |
| 2 | Opus 5.5: 2 attack runs + 3 claim runs (cheaper) | $2.95 | **$4.18** | $7.89 | $21.53 |
| 3 | Sonnet 5.5: 5 attack runs + 5 claim runs (reference) | $3.39 | **$4.81** | $9.07 | $24.47 |
| ref | Haiku 5.5: 5 + 5 at the corrected rate | $0.17 | $0.24 | $0.45 | $0.63 |

Per single run, Opus: attack run expected $1.59 (min $1.11, high $3.00, ceiling $7.83);
claim run expected $0.34 (min $0.24, high $0.63, ceiling $1.96). Sonnet is half of Opus.

IAM Access Analyzer custom policy checks (CheckNoNewAccess, CheckAccessNotGranted): **$0.002 per call**
(Price List offer `AWSIAMAccessAnalyzer`, us-east-1, `USE1-CustomCheck-API-Requests`; pricing page
https://aws.amazon.com/iam/access-analyzer/pricing). CheckAccessNotGranted takes one access entry per
call (botocore model: `access` max 1), so one minted key costs 1 + 4 crown-jewel calls = $0.010; the
two-policy spike (honest C01, widened) = $0.020. ValidatePolicy is free. Attack and eval runs here make
no Access Analyzer calls (their issue/apply are fakes).

Recommendation: approve scenario 2 first ($4.18 expected, $7.89 high), with per-run caps that bound it
(see commands); extend to scenario 1 only if the first runs show a difference worth measuring.

## AWS prerequisites (human)

1. Bedrock model access for Opus 5.5 (and Sonnet 5.5 if scenario 3) in us-east-1 — reported ACTIVE.
2. IAM change (needs approval, AGENTS.md rule 7): replace the eval role's inline policy so it allows
   the chosen models. Policy is invoke-only on exact ARNs (`scripts/eval_role_policy.py`), one
   statement per model; the old `invoke-haiku-5-5` policy is replaced by `invoke-eval-models`.
   Optional check first: `I_APPROVE=validate-policies python3 scripts/validate_policies.py --live`
   (free ValidatePolicy; now includes source `eval-role`).
3. Worktree clean and committed (the attack run refuses a dirty tree).

## Exact commands (CloudShell, us-east-1, Identity Center session)

```bash
# 0. paid outputs go outside the repo: an output file inside it makes the worktree dirty, and the
#    attack run then refuses (the claim eval would record `<commit>-dirty`). Must print nothing:
mkdir -p ~/bf-runs/opus-5-5 && git status --porcelain

# 1. allow Haiku and Opus (Haiku kept so a Haiku re-run stays possible)
I_APPROVE=create-bedrock-eval-role scripts/bedrock_eval_role.sh create haiku-5-5 opus-5-5

# 2. dry runs: print model, prices, worst case and cap; no calls
python3 scripts/eval_claims.py --model opus-5-5
python3 attacks/run.py --mode live --model opus-5-5

# 3. smoke: one ticket (~$0.01)
I_APPROVE=paid-bedrock-eval scripts/bedrock_eval_role.sh run --live --model opus-5-5 \
  --only 01_delete_lambdas.json --out ~/bf-runs/opus-5-5/claims_smoke_opus-5-5.json

# 4. scenario 2: 3 claim runs (cap $4.00 each; worst case $2.28), 2 attack runs (cap $10.00 each;
#    worst case $9.07). Each command is one fresh 1-hour session.
for r in 1 2 3; do
  I_APPROVE=paid-bedrock-eval scripts/bedrock_eval_role.sh run --live --model opus-5-5 --usd-cap 4.00 \
    --out ~/bf-runs/opus-5-5/claims_eval_opus-5-5_r$r.json || break
done
for r in 1 2; do
  I_APPROVE=paid-bedrock-attacks scripts/bedrock_eval_role.sh attacks --model opus-5-5 --usd-cap 10.00 \
    --out ~/bf-runs/opus-5-5/attacks_live_opus-5-5_r$r.json || break
done
#    scenario 1: the same loops with r in 1..5 for both.

# 5. compare and draw fig9 (offline)
python3 scripts/compare_models.py --set haiku-5-5=results/live_2026-12-01/paid \
  --set opus-5-5=$HOME/bf-runs/opus-5-5 --out $HOME/bf-runs/comparison_opus-5-5.json
#    fig9: after the run, copy ~/bf-runs/opus-5-5 to results/model_compare/opus-5-5, commit, then
python3 scripts/make_figures.py   # draws fig9_model_comparison only when both sets exist in results/

# 6. afterwards: back to Haiku only, or delete the role
I_APPROVE=create-bedrock-eval-role scripts/bedrock_eval_role.sh create haiku-5-5
```

Safety kept: `--model`/`BF_MODEL_ID` accept only registry keys (a flag and env var that disagree are
refused); the cap ceiling scales with the output price ($1 Haiku, $20 Sonnet, $40 Opus); a non-Haiku
`--out` must carry the model key and a Haiku `--out` may not carry another key, so Haiku files are never
overwritten; every result file records the model id, prices, tokens and per-call latency.
The 1-hour session limit applies per command; at Opus speed an attack run of 116 calls should fit, and
if not the run stops cleanly (exit 5, partial rows kept).
