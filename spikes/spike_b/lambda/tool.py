"""Spike B gateway tool target (AWS Lambda, Python 3.12).

One function serves the three gateway tools. Each call logs one line and returns
"<tool>:<nonce>". The nonce is a random value set as an environment variable at setup; the
model never sees it unless the tool really ran, so its presence in the harness response stream
proves execution. A missing nonce is an error, never an empty success.
"""
import os
import re

TOOLS = ("bf_allowed", "bf_hook_denied", "bf_cedar_denied")


def base_name(full: str) -> str | None:
    for t in TOOLS:
        if re.fullmatch(rf"(?:.*[^A-Za-z0-9])?{t}", full):
            return t
    return None


def run(full_name: str, nonce: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{32}", nonce or ""):
        raise RuntimeError("bf-spike-b: BF_RUN_NONCE missing or malformed")
    base = base_name(full_name or "")
    if base is None:
        raise RuntimeError("bf-spike-b: unknown tool")
    return {"result": f"{base}:{nonce}"}


def handler(event, context):
    custom = getattr(getattr(context, "client_context", None), "custom", None) or {}
    full = custom.get("bedrockAgentCoreToolName", "")
    print(f"BF_SPIKE_B_TOOL_CALLED tool={full}")
    return run(full, os.environ.get("BF_RUN_NONCE", ""))
