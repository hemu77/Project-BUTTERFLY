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
