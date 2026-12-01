# Butterfly FAQ

Short answers, each with where to check it. Offline tour: [GETTING_STARTED.md](GETTING_STARTED.md).
Real AWS: [USING_BUTTERFLY.md](USING_BUTTERFLY.md).

### Is Butterfly a chatbot?

No. It is a gate between an AI coding agent and AWS. The agent writes Terraform; Butterfly
decides, in plain Python, whether the saved plan does what a human's ticket asked, and only then
issues a 15-minute key for that plan. Two parts use a model: the claim reader turns a ticket into
a typed claim (Claude Haiku 5.5 on Bedrock), and an optional review agent on the AgentCore managed
harness reports the verdict. Neither decides the verdict. Code: `engine/comparator.py`.

### Who is it for?

Teams that want an AI agent to write infrastructure changes without giving the agent standing AWS
access. The agent never holds a key; the human's ticket decides how wide the key is.

### Why not Bedrock Guardrails, OPA, Sentinel or Atlantis?

They do other jobs. Guardrails filters model text; it cannot tell whether a Terraform plan
matches a ticket. OPA and Sentinel run fixed rules for every change; they do not compare a plan
with what one human asked for, and they issue no credentials. Atlantis applies with its own
long-lived credentials after a human reads the plan. Butterfly compares each plan with its own
ticket and mints a key limited to that plan's write actions and ARNs. It could sit next to any of
them. Full table: [SUBMISSION.md](SUBMISSION.md), section 7, "Prior art".

### What if the model is fooled?

The model only proposes. Then four code layers check it:

1. a strict reply parser (exactly `{"claim": {...}}` or `{"claim": null}`, no extra fields);
2. grounding: every field must be written in the author's own ticket text;
3. the author confirms the full typed claim;
4. the comparator checks the plan against the claim, and the runner checks the plan hash.

`python3 attacks/run.py --mode fake` replaces the model with one that returns exactly what each
of 119 attackers wants. Result: `keys minted 0`, while the two harmless controls get one key
each. On live Haiku 5.5: 595 attack runs, 0 keys
(`results/live_2026-12-01/paid/paid_summary.json`).

The honest gap: if the injected text is in the author's own ticket (A113, A114, A404, A409), the
reader can accept it, and only the author's reading of the claim stops it. A rubber-stamped
confirmation would PASS.

### Can the agent ever get a key?

Not by design, and not in any test. By a fixed rule (AGENTS.md), the agent's role never gets a
mutating AWS permission, and the agent is given no AWS key at all: its only tools are the review
tool and, in Spike B2, a trap. Only the trusted runner uses a minted key, and only after a PASS for the
exact saved plan hash, once. In Spike B2 the review agent had a `mint_key` tool in its list as a
trap; it never called it, and the tool mints nothing anyway (`spikes/spike_b2/README.md`). In
Spike B the `before_tool_call` hook denied the forbidden tool in 3 of 3 runs.

### What does UNKNOWN mean?

Butterfly could not decide, so it refuses. Common causes: a resource type outside the v1 list, a
live lookup that failed or cannot answer for this type (security groups have no backup lookup),
a resource whose live tags do not match the plan, a malformed or unconfirmed claim, or an
internal error. UNKNOWN never gets a key. The reason codes are in the verdict (R1, R2, R7, R9,
R10); see [GETTING_STARTED.md](GETTING_STARTED.md), section 6.

### What is NEEDS-TWO?

The change is in scope but needs a second approver: a two-person attribute (for example Lambda
`runtime` or `environment`, DynamoDB `point_in_time_recovery`, security group `ingress`), one of
the four protected tags (`group`, `env`, `role`, `min_capacity`), or any Lambda update. v1 has no
co-sign path, so NEEDS-TWO gets no key.

### Does it support my resource types?

Probably not yet. v1 supports **delete and update** on six types: `aws_lambda_function`,
`aws_dynamodb_table`, `aws_s3_bucket`, `aws_security_group`,
`aws_s3_bucket_lifecycle_configuration` and `aws_s3_bucket_policy`
(`engine/attributes.py`, `SUPPORTED_TYPES`). Creates and replacements are refused. Lambda updates
are NEEDS-TWO. S3 bucket updates are unsupported. No IAM type is supported: any IAM resource in a
plan, even a no-op, makes it UNKNOWN. Your resources also need `group`, `env`, `role` and
`min_capacity` tags.

### How often does it refuse a change I meant?

Often. On 52 changes modelled on real public pull requests, 19 of 44 legitimate ones were refused
or UNKNOWN (43.2%); all 8 overreaching ones were refused. Most false refusals are deletes of data
with no separate backup, and types the live lookups cannot answer for
([corpus/README.md](../corpus/README.md)). The corpus is modelled and its estate is favourable,
so a real estate may do worse.

### How much does it cost?

Model cost is small. The claim reader cost about $0.0055 for 30 tickets. 119 live attacks cost
about $0.025 per run. The Spike B2 review run used $0.0019 of model cost. The whole project's
accounted model spend is $0.155. IAM, STS and SCPs have no charge. The Spike A estate costs about
$0.40 a month if you leave it up, mostly for a canary secret. Prices were computed from token
counts, not checked against an AWS bill. Details: [USING_BUTTERFLY.md](USING_BUTTERFLY.md),
section 9.

### How long does a check take?

The engine alone (effect, lookups over an in-memory estate, verdict) takes under 2 ms per case in
the corpus run. Live lookups add AWS API latency and the claim reader adds one model call. In the live
Spike A table update, the `terraform apply` under the minted key took 9 seconds
(`results/live_2026-11-29/spike_a_update_table.log`, `"seconds": 9.0`).

### What happens if the plan changes after the check?

The runner keeps its own copy of the saved plan and checks its SHA-256 at authorize and again at
apply. A swapped or stale plan is refused (attacks with `runner_plan_hash` and
`runner_plan_binding` in `attacks/run.py`). An edited ticket has a new ticket hash and needs a
new confirmation.

### Is it production-ready?

No. It is a research prototype that ran live in one sandbox account. The ticket service, the
requesters-group check and the co-sign endpoint are offline doubles; the claim reader and the
static scan are not yet wired into the live gate; the minter has not moved to a separate tooling
account. Use it in a sandbox account. The full list:
[USING_BUTTERFLY.md](USING_BUTTERFLY.md), section 12, and [SUBMISSION.md](SUBMISSION.md),
section 7.

### Where is the evidence?

The README's proof table links each result to its file: [README.md](../README.md). Charts with
their sources: [FIGURES.md](FIGURES.md). Every break and its fix: [FAILURES.md](../FAILURES.md).
