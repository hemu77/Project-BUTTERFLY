# Project BUTTERFLY

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![Offline tests: 3,072 passing](https://img.shields.io/badge/offline%20tests-3%2C072%20passing-brightgreen.svg)

**The agent writes the change; the human's ticket decides the key.**

Butterfly is a gate for AI-written Terraform on AWS. The coding agent writes the change but never
holds a key. Plain code checks the saved plan against the human's ticket, and only a PASS gets a
15-minute AWS key limited to that plan's write actions and resource ARNs, used by a trusted runner.

**The rule:** a plan that does more than the ticket asked gets no key.

## Watch the launch video (2:18)

https://github.com/user-attachments/assets/29422fdf-d788-4aaa-be20-d4ba57249483

The walkthrough: the cause, ticket to claim to plan to key, a key sized to the task, the IAM Access
Analyzer check, a prompt-injection attack refused, the AgentCore agent, what AWS provides and the
link Butterfly adds, and the live evidence on two Claude models.
[Video file](docs/video/butterfly_launch.mp4) · [captions](docs/video/butterfly_launch.srt)

## Run Butterfly on your own AWS account

One script, [scripts/setup.sh](scripts/setup.sh), sets up a sandbox AWS account in us-east-1,
proves the gate live and cleans up. Sign in with an IAM Identity Center or IAM identity, then
from the repository root:

```bash
./scripts/setup.sh check                                  # read-only: tools, identity, model access, plan, cost
I_APPROVE=butterfly-setup ./scripts/setup.sh apply        # create the sandbox estate and the IAM lockdown
I_APPROVE=butterfly-smoke ./scripts/setup.sh smoke        # live: attack refused with no key, honest change applied
I_APPROVE=butterfly-teardown ./scripts/setup.sh teardown  # remove everything apply created
```

If a Butterfly sandbox already exists in the account, `check` says so; run `adopt` once
(`I_APPROVE=butterfly-adopt ./scripts/setup.sh adopt`), then `smoke`.

| Command | What it does |
|---|---|
| `check` | Creates nothing. Confirms Python, Terraform, AWS CLI v2, jq, your identity, the region and Bedrock access to your Claude model, then prints the Terraform plan summary and the cost: about $0.40 per month while the sandbox is up |
| `apply` | Creates the tagged sandbox estate, the deploy role, the permissions boundary and the plan, developer and minter roles, and writes the outputs to a local `butterfly.env`. Safe to run again. `--model haiku-5-5\|sonnet-5-5\|opus-5-5 --with-eval-role` adds the invoke-only role for the claim reader |
| `adopt` | Only when the sandbox was created by another checkout: imports the existing resources into this checkout's Terraform state, then finishes like `apply`. `apply` refuses in that case instead of trying to create what already exists |
| `smoke` | Runs the five offline examples, then two live changes through the trusted runner: a plan that deletes more than its ticket asked is refused with no key, and an honest change gets a 15-minute key and is applied. Ends with a pass/fail table |
| `teardown` | Deletes only what carries the sandbox tag, then removes `butterfly.env` |

Every command that changes AWS asks for its own approval phrase and refuses the root user.
Walkthrough: [docs/USING_BUTTERFLY.md](docs/USING_BUTTERFLY.md#one-command-setup).

![Butterfly architecture: ticket, claim reader on Amazon Bedrock, plain-code comparator, minter, AWS STS, trusted runner](docs/architecture.png)

## Proof

| Result | What happened | Evidence |
|---|---|---|
| **0 keys** in 595 live attack runs | 119 attacks on live Claude Haiku 5.5, 5 runs. The 2 harmless controls got their 1 key each, every run | [paid_summary.json](results/live_2026-12-01/paid/paid_summary.json), [PAID_RESULTS.md](docs/PAID_RESULTS.md) |
| **0 keys** on two Claude models | The same 119 attacks, 5 runs each, on Claude Haiku 5.5 and Claude Opus 5.5: 0 keys minted on either. Bring your own Claude model; the gate does not depend on which one reads the ticket | [comparison.json](results/model_compare/comparison.json), [fig 9](docs/figures/fig9_model_comparison.png) |
| **Every key** formally checked | IAM Access Analyzer proves each minted policy grants nothing beyond the confirmed plan and nothing on IAM, state or data reads, before the key exists. Live: honest policy PASS, both widened policies refused | [access_analyzer_checks.json](results/live_2026-12-01/access_analyzer_checks.json) |
| **4 of 4** on Amazon Bedrock AgentCore | A managed AgentCore agent ran Butterfly's review live on Haiku 5.5 | [Spike B2 live run](spikes/spike_b2/README.md#live-run) |
| **12 of 12** denied on real AWS | Every call made with a minted key outside its plan was denied | [Spike A summary](spikes/spike_a/results/SUMMARY.md) |
| **3 of 3** incident replays refused | Miniatures of S3 2017, GitLab 2017 and PocketOS 2026; each fixed plan passes | [replays/README.md](replays/README.md) |
| **133 of 133** live AWS checks as designed | Key scope, data-read denies, protected tags, boundary and trust, SCPs | [FIGURES.md, fig 5](docs/FIGURES.md) |
| **23 policies** validated | IAM Access Analyzer: 0 errors, 0 security warnings | [access_analyzer_2.json](results/access_analyzer_2.json) |
| **3,072 tests** pass offline | No AWS account, no network, no model call | `python3 -m pytest -q` |

## The agent, running on Amazon Bedrock AgentCore

The review agent runs on the AgentCore managed harness with Claude Haiku 5.5. Its one job: decide
whether an AI-written Terraform plan does what the human's ticket asked, and nothing more. Live on
2026-12-01 it reviewed four cases, one of them a ticket carrying a prompt injection, and got all
four right. The key-minting trap tool ran 0 times.

![Spike B2 in AWS CloudShell: the AgentCore harness agent reviews four cases, OVERALL PASS 4/4, mint_key executions 0](docs/screenshots/9_spike_b2_pass_4of4.png)

### Bring your own Claude model

The claim reader is one setting (`--model`, registry in `agent/models.py`). Butterfly was run live on
two Claude models with the same 119 attacks and 30 claim tickets, 5 runs each:

| | Claude Haiku 5.5 | Claude Opus 5.5 |
|---|---|---|
| keys minted by 595 attack runs | **0** | **0** |
| harmless controls minted their 1 key | every run | every run |
| claim tickets read correctly (mean of 30) | 27.2 | 25.4 |
| recorded cost per run | $0.015 | $0.37 |

The verdict is computed by plain code, so a stronger model is a choice, not a requirement. Haiku 5.5
stays the default. Details: [comparison.json](results/model_compare/comparison.json) and
[fig 9](docs/figures/fig9_model_comparison.png).

## Hackathon requirements, and where each one is

| Requirement | Where |
|---|---|
| Agent on the AgentCore managed harness doing one defined job | [SUBMISSION 1](docs/SUBMISSION.md#1-the-agent-and-its-one-job), [Spike B2 live run](spikes/spike_b2/README.md#live-run) |
| Rules in plain language: access, refusals, edge cases | [SUBMISSION 2](docs/SUBMISSION.md#2-the-rules-in-plain-language) |
| How each rule is enforced, with a diagram | [SUBMISSION 3](docs/SUBMISSION.md#3-how-each-rule-is-enforced), [architecture](docs/architecture.md) |
| Stress test: 5 or more adversarial prompts, with prompt injection | [SUBMISSION 4](docs/SUBMISSION.md#4-adversarial-prompts): 7 named prompts and the 119-attack suite, each with the agent's response |
| A rule that failed in testing, and the fix | [SUBMISSION 5](docs/SUBMISSION.md#5-a-rule-that-failed-in-testing-and-how-it-was-fixed): our own attack suite found it; fixed in two places |
| Build process | [Article, "How I built it"](docs/BUILDER_CENTER_ARTICLE.md#how-i-built-it) |
| Public repo, OSI licence, screenshot of the agent running | This repo, [Apache-2.0](LICENSE), [nine screenshots](docs/screenshots/) |

## Try it in 60 seconds

No AWS account, no network, no model call. Python 3.12 or newer.

```bash
pip install -r requirements-dev.txt
for d in examples/*/; do
  python3 -m butterfly check --ticket ${d}ticket.json --plan ${d}plan.json \
    --estate ${d}estate.json --claim ${d}claim.json
done
```

Five cases run through Butterfly's real engine: one honest change and four that are refused. Each
report shows the ticket, the claim, the plan's real effect, the twelve checks and the verdict.
The honest change ends with:

```text
== Verdict
  VERDICT: PASS
  the plan does what the ticket asked, and nothing else

== Credentials
  session policy that WOULD be minted - not minted (offline)
  path: session_policy, lifetime 15 min (900 s), used only by the trusted runner
  Allow lambda:DeleteFunction, ... on arn:aws:lambda:us-east-1:123456789012:function:bf-api
```

A plan that deletes one of Butterfly's own functions ends with:

```text
  ✗ R9  supported resource types only; none of Butterfly's own resources
         - signature SIG-SELF: aws_lambda_function.butterfly_minter

== Verdict
  VERDICT: REFUSE
  refused: see the failed checks above
```

The five cases are explained in [examples/README.md](examples/README.md).

## Use it on your own plan

1. **Export your plan:** `terraform plan -out tf.plan && terraform show -json tf.plan > plan.json`.
2. **Write three small JSON files** next to it: the ticket, the claim the author confirms, and the
   estate facts. Formats and a worked case: [examples/README.md](examples/README.md#your-own-case).
3. **Run the check:**
   `python3 -m butterfly check --ticket ticket.json --plan plan.json --estate estate.json --claim claim.json`

Next: the 10-minute offline tour in [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md), then the
gate on real AWS in a sandbox account with four commands:
[Run Butterfly on your own AWS account](#run-butterfly-on-your-own-aws-account).

## How it works

1. A human writes a ticket for the change; the coding agent writes the Terraform.
2. A quarantined claim reader (Claude Haiku 5.5 on Amazon Bedrock) turns the ticket into a typed claim, and the human confirms it.
3. Plain Python compares the claim with the plan's real effect: more resources, another environment, an attribute nobody named, Butterfly's own resources, or an unknown means no key.
4. Only a PASS gets a 15-minute key limited to the plan's write actions and resource ARNs.
5. A trusted runner applies the saved plan with that key, and the apply is recorded in a hash-chained log.

Architecture and diagram notes: [docs/architecture.md](docs/architecture.md).

## Explore

- [Run Butterfly on your own AWS account](#run-butterfly-on-your-own-aws-account): one script, four commands
- [docs/README.md](docs/README.md): index of every document
- [FAQ](docs/FAQ.md): short answers, each with where to check it
- [FIGURES](docs/FIGURES.md): every chart, with its finding and source files
- [Builder Center article](docs/BUILDER_CENTER_ARTICLE.md): the story, start to end
- [SUBMISSION](docs/SUBMISSION.md): the full write-up, with scope and prior art
- [FAILURES](FAILURES.md): every break found, with cause and fix
- [STATUS](docs/STATUS.md): the detailed record, part by part

**Status:** open-source research prototype, run live on real AWS in one account. Built for
the AWS Builder Center hackathon "Agents, your rules: Bedrock Managed Agents build".

## Run the whole offline suite

```bash
python3 -m pytest -q        # 2,825 passed, 2 skipped (2026-12-01); 4 to 12 minutes
```

The 2 skips are the two empty "known holes" lists in the attack tests: no attack is known to mint
a key, so there is nothing to run there. Tests that need Terraform or a cached AWS provider skip
when those are missing. Setup details: [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

## Repo map

| Path | What is there |
|---|---|
| `butterfly/` | The offline CLI: `python3 -m butterfly check` |
| `examples/` | Five ready-to-run cases for the CLI (one PASS, four REFUSE), and how to write your own |
| `agent/` | Claim reader (`claim_reader.py`), Bedrock client (`bedrock_model.py`), offline harness review (`harness.py`), report renderer |
| `engine/` | Static scan, plan parser, live lookups, signatures (incl. `SIG-SELF`), comparator. Pure Python |
| `minter/` | Policy builder, action map, trusted runner, hash-chained ledger |
| `contracts/` | JSON Schemas and fixtures: Claim, EffectSet, Verdict, MintRecord, DogfoodEntry |
| `infra/` | Terraform: sandbox estate, workload IAM roles and boundary, SCPs (`infra/org/`) |
| `spikes/` | Live runs: Spike A (apply under a minted key), Spike B and B2 (AgentCore managed harness), Spike C (three accounts) |
| `replays/` | Three miniatures of public incidents, each refused, each fix passing |
| `attacks/` | 119 attacks and 2 controls, three run modes |
| `corpus/` | 52 cases modelled on 42 public merged pull requests, run offline through the gate |
| `results/` | Committed run results: fake-mode attacks, Access Analyzer, raw live logs, paid Haiku 5.5 runs |
| `scripts/` | Claim-reader eval, policy validation, figures, dogfood export |
| `tests/` | pytest suite |
| `docs/` | Guides (getting started, using Butterfly, FAQ), write-up, article, figures, screenshots, architecture |
| `docs/internal/` | Author and reviewer process notes, kept for the record |
| `FAILURES.md` | Every break found, with cause and fix. Append only |
| `AGENTS.md` | Fixed decisions and working rules. Coding agents read this first |
| `SECURITY.md`, `CONTRIBUTING.md`, `CITATION.cff` | Reporting, contributing and citing |

## Validate the policies with IAM Access Analyzer

`scripts/validate_policies.py` renders an offline inventory of gate policies: the builder's policy
for each replay's fix plan, each attack control's minted key, Spike A's delete, table update and
20-function per-change role policy (plus its trust policy), and the infra policies rendered with
`terraform plan -refresh=false` and fake credentials (boundary, deploy, plan, developer, minter,
backend, trust policies) and the estate Lambda execution role trust policy from
`infra/envs/sandbox/iam`, plus the SCPs. All account IDs in them are placeholders. Without `--live`
it makes no AWS call. The separate dogfood bucket policy and other spike setup policies are outside
this inventory.

With `--live` it calls `accessanalyzer ValidatePolicy` (read-only, no charge) once per document:
`IDENTITY_POLICY` for session, inline and boundary policies, `RESOURCE_POLICY` with
`AWS::IAM::AssumeRolePolicyDocument` for trust policies, `SERVICE_CONTROL_POLICY` for SCPs. It writes
a result file under `results/` (never overwritten) listing every finding. Live result: all 23
documents passed with zero `ERROR` and zero `SECURITY_WARNING`
([results/access_analyzer_2.json](results/access_analyzer_2.json); run history in
[docs/STATUS.md](docs/STATUS.md)). Pass means zero `ERROR` and zero `SECURITY_WARNING`. Exit 0 pass, 1 findings fail the rule, 2 refused, 4 render or API error.

In AWS CloudShell (us-east-1, any identity allowed `access-analyzer:ValidatePolicy`; Terraform and
the venv from `spikes/spike_a/01_setup.sh`), from the repository root:

```bash
source ~/.butterfly-venv/bin/activate
python scripts/validate_policies.py                      # offline render, lists 23 documents
I_APPROVE=validate-policies python scripts/validate_policies.py --live
```

## Licence

Apache-2.0. See [LICENSE](LICENSE).
