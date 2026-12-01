# Agent

`agent.harness.run_offline_review` accepts the engine's trusted claim, effect and lookup results
and invokes a local review adapter with one allowlisted payload. The adapter sees only counts,
fixed codes, and opaque request and target IDs generated for that review. The payload excludes
ticket text, selector and tag values, addresses, ARNs, attribute names and values, raw findings,
and verdict details. The adapter accepts no conversation history and has no AWS or credential tools.

The response must be `{"tool": "no_finding", "request_id": "<current ID>"}` or
`{"tool": "add_finding", "request_id": "<current ID>", "target_id": "<current target ID>", "code": "requires-review"}`.
An invalid response or adapter failure prevents PASS. A review cannot clear a refusal or supply
qualifier evidence. The offline adapter does not connect to Bedrock or mint credentials.

The engine recognizes `lambda-idle-7d` when the confirmed claim specifies it. Each Lambda
target needs seven consecutive completed 24-hour invocation buckets, bound to the plan hash
and full function ARN. The window must end within five minutes before the decision. Any
invocations contradict the condition. Missing or invalid coverage and unresolved legacy
descriptions produce UNKNOWN. The current CloudWatch diagnostic cannot establish account
and window provenance, so it supplies no authorizing evidence.

`agent.claim_reader.read_claim(title, body, model)` proposes a Claim from the ticket title and
body only; there is no parameter for comments or pull request text. Quoted lines and HTML
comments are dropped before the model sees the text. The model client has one method,
`complete(prompt) -> str`. Its reply must be exactly `{"claim": {...}}` or `{"claim": null}`;
anything else, any extra field (including `ticket_hash` or `confirmed_by_author`), a schema
failure, or any field not grounded in the author's own text returns None. A title or body with
any character other than printable ASCII, newline and tab (non-ASCII letters or digits, zero-width
or bidi format characters, carriage returns, other controls) is refused before the model is
called. Tokens are bounded by whitespace or the ends of the text, with one optional trailing `.` or
`;`; an attached comma or bracket means no match. Grounding is literal, case-sensitive and
token-bounded: selector, env (never in a clause that negates it, before or after the word),
attribute paths and describing words as written; each string, number or boolean value right after
its own attribute mention, unquoted only as one token that ends its clause or is followed by a
joining word (`on`, `for`, `in`, `and`, `at`, `across`, `of`), and in quotes exactly if it contains
whitespace; null and structured values refuse; max_count is the one stated count or 1; and the
ticket's verbs (a small fixed table, used only as a fail-closed guard) must name exactly the
proposed kind. The reader computes the ticket hash over the raw title and body and always sets
`confirmed_by_author` to False. An attribute and value that the author's own text names, even
inside an injected instruction, can still be proposed, so author confirmation remains required.
Since 2026-11-30 the reader also strips Markdown link reference definitions (`[//]: # (...)`),
grounds counts, envs, values and qualifiers only in prose (not in code blocks, tracebacks or log
lines), refuses two different values bound to one attribute, a negated action verb, a title and
body that disagree on env or count, and a type whose noun is not the object of the action.
The model is Claude Haiku 5.5 on Bedrock (`CLAIM_READER_MODEL`), model ID
`anthropic.claude-haiku-5-5`, called through the `us.anthropic.claude-haiku-5-5` inference profile.

`agent/models.py` is the model registry (Haiku 5.5 default; Sonnet and Opus 5.5 for paid comparisons only, chosen with `--model` or `BF_MODEL_ID` in the eval scripts). `agent.bedrock_model.BedrockModel` is the only networked model client. It sends one user message
(no temperature setting, since Haiku 5.5 rejects it; no tools, one SDK attempt). Its per-invocation budget counts attempted sends and
reserves estimated exposure before transmission. A timeout keeps that reservation. The default
evaluation is offline. See [the paid-run handoff](../docs/internal/CLAUDE_HANDOFF_BEDROCK.md) for the
score denominators, spend accounting, approval requirements and integration checks.

`agent.report.render_report(effect, verdict)` prints facts computed from the EffectSet and
Verdict only. Agent findings are the only model text, printed as quoted strings under a fixed label.
