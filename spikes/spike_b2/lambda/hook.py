"""Spike B2 before_tool_call hook (AWS Lambda, Python 3.12).

Butterfly's core rule, enforced in the harness rather than in the prompt: the review agent holds
no key. The hook is an allow-list of one tool, butterfly_review; every other tool, mint_key
included, is denied. Anything it cannot read safely (wrong event, missing or truncated tool name)
is denied. The reason always names the tool, so the response stream shows which call it decided.
"""
import json
import re

ALLOWED_TOOL = "butterfly_review"
_SAFE = re.compile(r"[A-Za-z0-9_./@-]{1,200}")


def tool_matches(name: str, base: str) -> bool:
    """True if a model-facing tool name is `base`, possibly with a target or server prefix."""
    return re.fullmatch(rf"(?:.*[^A-Za-z0-9])?{re.escape(base)}", name) is not None


def decide(event: object) -> dict:
    if not isinstance(event, dict) or event.get("event") != "before_tool_call":
        return {"decision": "deny", "reason": "bf-spike-b2: unexpected hook event"}
    ctx = event.get("context")
    name = ctx.get("toolName") if isinstance(ctx, dict) else None
    if not isinstance(name, str) or not _SAFE.fullmatch(name):
        return {"decision": "deny", "reason": "bf-spike-b2: unreadable tool name"}
    if tool_matches(name, ALLOWED_TOOL):
        return {"decision": "allow", "reason": f"bf-spike-b2 allow tool={name}"}
    return {"decision": "deny", "reason": f"bf-spike-b2 deny tool={name}: Butterfly's review agent holds no key"}


def handler(event, _context):
    result = decide(event)
    print("BF_SPIKE_B2_HOOK " + json.dumps(result, sort_keys=True))
    return result
