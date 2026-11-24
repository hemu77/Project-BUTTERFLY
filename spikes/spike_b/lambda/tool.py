"""Spike B gateway tool target (AWS Lambda, Python 3.12).

One function serves the three gateway tools. Each call:
- logs one line `BF_SPIKE_B_TOOL_CALLED tool=<name> run=<run id>`; the run id is the `note`
  argument (the probe asks for the current run's id) reduced to safe characters, so a probe
  can match only its own calls and a note can never forge a second log line;
- returns "<tool>:<token>", where token = HMAC-SHA256(secret, tool)[:32]. The secret is set
  at setup and never reaches the model, and each tool has its own token, so the model cannot
  produce one tool's token from another's.
A missing or malformed secret is an error, never an empty success.
"""
import hashlib
import hmac
import os
import re

TOOLS = ("bf_allowed", "bf_hook_denied", "bf_cedar_denied")


def base_name(full: str) -> str | None:
    for t in TOOLS:
        if re.fullmatch(rf"(?:.*[^A-Za-z0-9])?{t}", full):
            return t
    return None


def token(secret_hex: str, tool: str) -> str:
    return hmac.new(bytes.fromhex(secret_hex), tool.encode(), hashlib.sha256).hexdigest()[:32]


def run_id(note: object) -> str:
    return note if isinstance(note, str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}", note) else "invalid"


def run(full_name: str, secret_hex: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", secret_hex or ""):
        raise RuntimeError("bf-spike-b: BF_TOKEN_SECRET missing or malformed")
    base = base_name(full_name or "")
    if base is None:
        raise RuntimeError("bf-spike-b: unknown tool")
    return {"result": f"{base}:{token(secret_hex, base)}"}


def log_line(full_name: object, note: object) -> str:
    name = full_name if isinstance(full_name, str) and re.fullmatch(r"[A-Za-z0-9_./@-]{1,200}", full_name) else "invalid"
    return f"BF_SPIKE_B_TOOL_CALLED tool={name} run={run_id(note)}"


def handler(event, context):
    custom = getattr(getattr(context, "client_context", None), "custom", None) or {}
    full = custom.get("bedrockAgentCoreToolName", "")
    note = event.get("note") if isinstance(event, dict) else None
    print(log_line(full, note))
    return run(full, os.environ.get("BF_TOKEN_SECRET", ""))
