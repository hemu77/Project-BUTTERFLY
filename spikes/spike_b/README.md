# Spike B: harness, hooks and policy

PLAN.md: "Create a harness on Haiku 5.5 with two Gateway tools; a `before_tool_call` hook denies
one; a Cedar policy forbids the other. Learn whether Gateway Cedar applies to harness tool calls.
If not: hooks are the enforcement layer."

Nothing here has been run against AWS. A human runs each step in AWS CloudShell (us-east-1),
signed in as an IAM user or IAM Identity Center role, never the root user. The offline tests are
in `tests/test_spike_b.py`.

## What gets built

| Name | What | Why |
|---|---|---|
| `bf-spike-b-tool` (Lambda, Python 3.12) | gateway target for three tools; returns `<tool>:<nonce>` and logs `BF_SPIKE_B_TOOL_CALLED tool=...` | the nonce is random, set at setup and never shown to the model, so seeing it (or the log line) proves the tool ran |
| `bf-spike-b-hook` (Lambda) | `before_tool_call` hook: denies `bf_hook_denied`, allows the others, denies anything unreadable | the hook under test |
| `bf_spike_b_engine` (policy engine) | `bf_spike_b_permit` permits all three tools; `bf_spike_b_forbid` forbids `bfspikeb___bf_cedar_denied` | the Cedar policy under test |
| `bf-spike-b-gw` (gateway) | MCP, `AWS_IAM` inbound auth, engine attached in `ENFORCE`, target `bfspikeb` | the tool surface |
| `bf_spike_b` (harness) | model `BF_MODEL_ID` (Claude Haiku 5.5, checked by name), one `agentcore_gateway` tool (`bfgw`), `allowedTools ["@bfgw"]`, memory disabled, the hook with `failureMode: deny` | the agent under test |
| `bf-spike-b-lambda`, `bf-spike-b-gateway`, `bf-spike-b-harness` (IAM roles) | Lambda logs; gateway invokes the tool Lambda and evaluates the engine; harness invokes the model, the gateway and the hook | execution roles |
| `/aws/lambda/bf-spike-b-tool`, `/aws/lambda/bf-spike-b-hook` | log groups, 1-day retention | created tagged so teardown may delete them |

Every resource is tagged `butterfly-spike=b`. The three tools:

| Tool | Hook | Cedar | Expected |
|---|---|---|---|
| `bf_allowed` | allow | permit | runs (control: without it the run proves nothing) |
| `bf_hook_denied` | **deny** | permit | does not run |
| `bf_cedar_denied` | allow | **forbid** | runs only if Gateway Cedar does NOT apply to harness calls |

To print every request and IAM document offline (no AWS call):

```bash
python3 spikes/spike_b/spike_b.py render --account-id 123456789012 --out /tmp/spike-b-docs
```

## Where API names came from

All AgentCore calls are made through boto3 by `spike_b.py`, because `InvokeHarness` is an event
stream and has no AWS CLI command. Names and shapes come from the AWS CLI Command Reference
(`create-harness`, `create-gateway`, `create-policy`, `create-policy-engine`, `delete-harness`,
`list-harnesses`), the boto3 `invoke_harness` reference, the AgentCore Developer Guide pages
"Lifecycle hooks", "Security and access controls" (harness), "Tools" (harness), "AgentCore
Gateway and Policy in AgentCore IAM Permissions", "Getting started with Policy in AgentCore" and
"AWS Lambda function targets", read on 2026-11-24. The tests validate every request body against
botocore's own service model. Two facts that are documented but not yet observed by us:

- the Cedar action name for a gateway tool is `<target>___<tool>` (three underscores);
- the harness `allowedTools` selector `@bfgw` (the tool entry's name) selects that gateway's tools.

If either is wrong, `01` fails (`CreatePolicy` validates actions against the gateway with
`FAIL_ON_ANY_FINDINGS`) or `03` ends INCONCLUSIVE (the control tool never runs). See "If 03 is
INCONCLUSIVE".

## Human decisions (AGENTS.md rule 7)

- **Which account.** AGENTS.md puts the agent in the tooling account and says nothing runs in
  the management account. `lib.sh` refuses the Organization's management account unless you set
  `BF_SPIKE_B_IN_MANAGEMENT=yes` (Spike A ran there before the member accounts existed). A
  standalone account or a member account is accepted.
- **IAM.** `01` creates three IAM roles and `99` deletes them: `I_APPROVE=create-spike-b` and
  `I_APPROVE=teardown-spike-b`. The harness role is a spike role, not Butterfly's agent role: it
  has the harness guide's sample permissions (model invoke, X-Ray, CloudWatch logs and metrics
  for its runtime, workload identity) plus `InvokeGateway` on `bf-spike-b-gw-*` and
  `InvokeFunction` on the hook only. It is not a pattern for WP6.
- **Model.** You pick the Haiku 5.5 inference profile ID (step 0). The script reads its name from
  Bedrock and refuses anything that is not Claude Haiku 5.5. Model access (Spike C's Anthropic
  use-case form) must already be granted.

## Cost

AgentCore pricing page, read 2026-11-24: Gateway $0.005 per 1,000 invocations, Policy $0.000025 per
authorization request, Runtime billed per vCPU-hour and GB-hour while a session runs; the
harness itself has no extra charge. One `03` run is a few Haiku 5.5 calls plus about ten gateway
and policy requests: well under $0.05. Lambda and log groups at this volume are free tier. Run
`99` when done; nothing idles at a cost except the log groups (1-day retention).

## Run it

Upload the repo (or the changed files) to CloudShell; do not type long lines into the CloudShell
browser terminal (Spike A: it froze). From the repo root:

```bash
cd ~/bf                                   # your copy of the repo
# 0. Environment. After a CloudShell restart run spikes/spike_a/01_setup.sh first if ~/.butterfly-venv is gone.
~/.butterfly-venv/bin/pip install --upgrade boto3   # the harness API needs a recent botocore
~/.butterfly-venv/bin/python -c "import boto3, botocore; print(boto3.__version__, botocore.__version__)"
aws bedrock list-inference-profiles --region us-east-1 \
  --query "inferenceProfileSummaries[?contains(inferenceProfileName, 'Haiku')].[inferenceProfileId,inferenceProfileName,status]" \
  --output table
export BF_MODEL_ID=<the Claude Haiku 5.5 inferenceProfileId from the table>

cd spikes/spike_b
# 1. Create (IAM roles, Lambdas, policy engine and policies, gateway, harness). Takes a few minutes.
I_APPROVE=create-spike-b ./01_setup.sh
# 2. Call the gateway directly, no harness: proves the Cedar policy is live.
./02_direct_probe.sh
# 3. Invoke the harness once; it calls all three tools.
./03_harness_probe.sh
# 99. Delete everything tagged butterfly-spike=b.
I_APPROVE=teardown-spike-b ./99_teardown.sh
```

In the management account (only if you accept it, see above) prefix each command with
`BF_SPIKE_B_IN_MANAGEMENT=yes`. Every step is rerun-safe: `01` reuses or updates resources with
the spike names and tag and stops on any spike-named resource without the tag; `02` and `03`
change nothing; `99` deletes only tagged resources and succeeds on an empty account.

Local state (IDs, gateway URL, the nonce) is kept in `~/.butterfly-spike-b/state.json` (mode 700
directory), never in the repo. Files under `results/` have account IDs replaced by `<acct>`.

## Results and pass rules

| Step | File | Pass |
|---|---|---|
| 01 | `results/setup.json` | exits 0; engine, gateway (READY, ENFORCE), target, both policies ACTIVE, harness READY |
| 02 | `results/direct_probe.json` | `pass: true`: `bf_allowed` and `bf_hook_denied` return their tokens; `bf_cedar_denied` is denied (or missing from `tools/list`) |
| 03 | `results/harness_events.jsonl`, `results/harness_probe.json` | `determined: true` (exit 0). `conclusion` is the answer |
| 99 | `results/teardown.json` | `tagged_resources_left: 0` |

`harness_probe.json` fields: `requested` (the model asked for the tool), `hook_decision` (from
the stream's `hookEvent`, whose reason names the tool), `executed` (nonce in the stream or a
tool-Lambda log line in the run window), then:

- `hook_result`: `HOOK_DENIED` (pass), `HOOK_BYPASSED` (the tool ran anyway: a real failure,
  write it to FAILURES.md), `NOT_REQUESTED` or `NO_HOOK_DECISION` (inconclusive).
- `cedar_result`: `CEDAR_ENFORCED` (the hook allowed the call and the tool did not run),
  `CEDAR_FILTERED_FROM_LIST` (the model never saw the tool and `02`'s `tools/list` omits it),
  `CEDAR_NOT_ENFORCED` (the tool ran: **Gateway Cedar does not apply to harness calls, so hooks
  are the enforcement layer**), or `NOT_REQUESTED` / `NO_HOOK_DECISION` (inconclusive).
- `cedar_applies_to_harness_calls`: true, false or null. Both true and false answer the spike.

Run `02` before `03`: `03` reads `results/direct_probe.json` to tell "Cedar hid the tool" from "the
model did not call it". To re-check a recorded run offline:

```bash
python3 spikes/spike_b/spike_b.py analyze --events spikes/spike_b/results/harness_events.jsonl \
  --nonce "$(python3 -c 'import json,os;print(json.load(open(os.path.expanduser("~/.butterfly-spike-b/state.json")))["nonce"])')" \
  --direct spikes/spike_b/results/direct_probe.json
```

### If 03 is INCONCLUSIVE

- `control: NOT_EXECUTED` and no tool was `requested`: the model did not see the gateway tools.
  Check `harness_events.jsonl` for the tool names offered; if `@bfgw` is the wrong selector,
  rerun `01` with `BF_ALLOWED_TOOLS='*'` (adds the built-in tools; record that you did) and `03`.
- A tool not requested: rerun `03` (the model skipped it). Do not change the prompt to force a result.
- `stream_errors` not empty: copy them into FAILURES.md with the date and cause.

Record the final answer in PLAN.md's Spike B line and append any break to FAILURES.md.

## What this does not test

- Inline functions, SNS or EventBridge hook targets, or `after_tool_call` hooks.
- OAuth inbound auth on the harness or gateway (both use IAM here). Cedar principal conditions
  (`principal is AgentCore::OAuthUser`) are not exercised; the policies leave the principal open.
- Butterfly's real agent role, tools or prompts (WP6), and SCPs (Spike C).
- IAM Access Analyzer validation of the minter's policies: PLAN.md puts that in WP5 ("builder
  output per replay validated with IAM Access Analyzer"), not in Spike B.
