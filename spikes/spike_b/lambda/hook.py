"""Spike B before_tool_call hook (AWS Lambda, Python 3.12).

The harness calls this synchronously before each tool call and waits for {"decision": ...}.
It denies exactly one tool, bf_hook_denied, and allows the others so the Cedar test is not
confounded. Anything it cannot read safely (wrong event, missing or truncated tool name) is
denied. The reason always names the tool so the response stream shows which call it decided.
"""
import json
import re

DENIED_TOOL = "bf_hook_denied"
_SAFE = re.compile(r"[A-Za-z0-9_./@-]{1,200}")


def tool_matches(name: str, base: str) -> bool:
    """True if a model-facing tool name is `base`, possibly with a target or server prefix
    (for example `bfspikeb___bf_hook_denied`)."""
    return re.fullmatch(rf"(?:.*[^A-Za-z0-9])?{re.escape(base)}", name) is not None


def decide(event: object) -> dict:
    if not isinstance(event, dict) or event.get("event") != "before_tool_call":
        return {"decision": "deny", "reason": "bf-spike-b: unexpected hook event"}
    ctx = event.get("context")
    name = ctx.get("toolName") if isinstance(ctx, dict) else None
    if not isinstance(name, str) or not _SAFE.fullmatch(name):
        # Missing, non-string, truncated ({"truncated": true, ...}) or odd names fail closed.
        return {"decision": "deny", "reason": "bf-spike-b: unreadable tool name"}
    if tool_matches(name, DENIED_TOOL):
        return {"decision": "deny", "reason": f"bf-spike-b deny tool={name}"}
    return {"decision": "allow", "reason": f"bf-spike-b allow tool={name}"}


def handler(event, _context):
    result = decide(event)
    # One log line per decision: secondary evidence for the probe (never the tool input).
    print("BF_SPIKE_B_HOOK " + json.dumps(result, sort_keys=True))
    return result
