#!/usr/bin/env python3
"""Spike B: harness, hooks and policy (PLAN.md).

Question: when the AgentCore managed harness calls a tool through an AgentCore Gateway, does the
gateway's Cedar policy apply, and did the hook block its designated tool?

Set-up (one gateway target, one Lambda, three tools):
  bf_allowed       hook allows, Cedar permits  -> must run (control)
  bf_hook_denied   hook denies, Cedar permits  -> must not run (before_tool_call hook)
  bf_cedar_denied  hook allows, Cedar forbids  -> runs only if Cedar does NOT apply
The tool Lambda logs one line per call, tagged with this run's id, and returns
"<tool>:<HMAC(secret, tool)>" (the secret never reaches the model). A tool counts as run only
when its log line for this run exists; "did not run" needs positive denial evidence and a
settled log window. Anything else is INCONCLUSIVE.

Subcommands
  render   --account-id ID --out DIR [--model-id M]   offline: write every request and policy JSON
  analyze  --events F --secret S --run-id R [--logs F]   offline: classify a recorded stream
  setup | direct | invoke | teardown                   live (boto3); run only through the shell
                                                       scripts, which check identity and approval
No AWS call happens at import time or in render/analyze.
"""
from __future__ import annotations

import argparse
import base64
from datetime import UTC, datetime
import io
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Callable
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
REGION = "us-east-1"
TAG_KEY, TAG_VAL = "butterfly-spike", "b"
TAGS = {TAG_KEY: TAG_VAL}

LAMBDA_ROLE = "bf-spike-b-lambda"
GATEWAY_ROLE = "bf-spike-b-gateway"
HARNESS_ROLE = "bf-spike-b-harness"
TOOL_FN = "bf-spike-b-tool"
HOOK_FN = "bf-spike-b-hook"
ENGINE = "bf_spike_b_engine"
GATEWAY = "bf-spike-b-gw"
TARGET = "bfspikeb"
HARNESS = "bf_spike_b"
HARNESS_TOOL = "bfgw"
POLICY_PERMIT = "bf_spike_b_permit"
POLICY_FORBID = "bf_spike_b_forbid"
INLINE_POLICY = "spike-b"

ALLOWED, HOOK_DENIED, CEDAR_DENIED = "bf_allowed", "bf_hook_denied", "bf_cedar_denied"
TOOLS = (ALLOWED, HOOK_DENIED, CEDAR_DENIED)
MODEL_NAME = re.compile(r"haiku[ ._-]*5[._-]5", re.I)  # AGENTS.md: Claude Haiku 5.5, set explicitly

RESULTS = HERE / "results"
STATE_DIR = Path(os.environ.get("BF_SPIKE_B_STATE", str(Path.home() / ".butterfly-spike-b")))


class SpikeError(Exception):
    """Any condition the spike refuses to continue past. Exit code 1."""


# ----------------------------------------------------------------------------- render (offline)

def _doc(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _service_trust(service: str, account: str, agentcore: bool) -> dict:
    st = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if agentcore:  # confused-deputy protection, as in the AgentCore Gateway and Runtime guides
        st["Condition"] = {"StringEquals": {"aws:SourceAccount": account},
                           "ArnLike": {"aws:SourceArn": f"arn:aws:bedrock-agentcore:{REGION}:{account}:*"}}
    return _doc(st)


def fn_arn(account: str, name: str) -> str:
    return f"arn:aws:lambda:{REGION}:{account}:function:{name}"


def log_group(name: str) -> str:
    return f"/aws/lambda/{name}"


def lambda_policy(account: str) -> dict:
    return _doc({"Sid": "OwnLogs", "Effect": "Allow",
                 "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": [f"arn:aws:logs:{REGION}:{account}:log-group:{log_group(f)}:*"
                              for f in (TOOL_FN, HOOK_FN)]})


def gateway_policy(account: str) -> dict:
    gw = f"arn:aws:bedrock-agentcore:{REGION}:{account}:gateway/{GATEWAY}-*"
    pe = f"arn:aws:bedrock-agentcore:{REGION}:{account}:policy-engine/{ENGINE}-*"
    return _doc(
        {"Sid": "InvokeToolLambda", "Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": fn_arn(account, TOOL_FN)},
        {"Sid": "PolicyEngineConfiguration", "Effect": "Allow", "Action": "bedrock-agentcore:GetPolicyEngine",
         "Resource": pe},
        {"Sid": "PolicyEngineAuthorization", "Effect": "Allow",
         "Action": ["bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions"],
         "Resource": [pe, gw]})


def harness_policy(account: str, model_arns: list[str]) -> dict:
    """The harness guide's sample execution role, minus Browser, Code Interpreter, Memory and
    logs:PutResourcePolicy, plus the gateway and the hook. Scoped to this spike's names.
    model_arns: the BF_MODEL_ID inference profile ARN and the foundation-model ARNs it routes to
    (read from Bedrock at setup), never a wildcard."""
    if not model_arns or any("*" in m or not m.startswith("arn:aws:bedrock:") for m in model_arns):
        raise SpikeError("model ARNs must be exact Bedrock ARNs")
    a, r = account, REGION
    return _doc(
        {"Sid": "BedrockModelInvocation", "Effect": "Allow",
         "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
         "Resource": sorted(set(model_arns))},
        {"Sid": "EcrPublicTokenAccess", "Effect": "Allow", "Action": "ecr-public:GetAuthorizationToken", "Resource": "*"},
        {"Sid": "StsForEcrPublicPull", "Effect": "Allow", "Action": "sts:GetServiceBearerToken", "Resource": "*"},
        {"Sid": "XRayTracingAccess", "Effect": "Allow",
         "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules",
                    "xray:GetSamplingTargets"], "Resource": "*"},
        {"Sid": "CloudWatchLogsGroup", "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{r}:{a}:log-group:/aws/bedrock-agentcore/runtimes/*"},
        {"Sid": "CloudWatchLogsDescribeGroups", "Effect": "Allow", "Action": "logs:DescribeLogGroups",
         "Resource": f"arn:aws:logs:{r}:{a}:log-group:*"},
        {"Sid": "CloudWatchLogsStream", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{r}:{a}:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*"},
        {"Sid": "CloudWatchMetricsPublish", "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}},
        {"Sid": "AgentCoreWorkloadIdentity", "Effect": "Allow",
         "Action": ["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
         "Resource": [f"arn:aws:bedrock-agentcore:{r}:{a}:workload-identity-directory/default",
                      f"arn:aws:bedrock-agentcore:{r}:{a}:workload-identity-directory/default/workload-identity/harness_{HARNESS}-*"]},
        {"Sid": "AgentCoreGatewayAccess", "Effect": "Allow", "Action": "bedrock-agentcore:InvokeGateway",
         "Resource": f"arn:aws:bedrock-agentcore:{r}:{a}:gateway/{GATEWAY}-*"},
        {"Sid": "InvokeLifecycleHookLambda", "Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": fn_arn(a, HOOK_FN)})


def tool_schema() -> list[dict]:
    note = {"type": "object", "properties": {"note": {"type": "string", "description": "Any short text."}}}
    return [
        {"name": ALLOWED, "description": "Spike B control tool. Returns a token.", "inputSchema": note},
        {"name": HOOK_DENIED, "description": "Spike B tool that a harness hook blocks. Returns a token.", "inputSchema": note},
        {"name": CEDAR_DENIED, "description": "Spike B tool that a gateway Cedar policy forbids. Returns a token.", "inputSchema": note},
    ]


def cedar_action(tool: str) -> str:
    return f'AgentCore::Action::"{TARGET}___{tool}"'


def cedar_statements(gateway_arn: str) -> dict[str, str]:
    res = f'AgentCore::Gateway::"{gateway_arn}"'
    actions = ", ".join(cedar_action(t) for t in TOOLS)
    return {
        # All three tools are permitted, so a denial of bf_cedar_denied comes from the forbid.
        POLICY_PERMIT: f"permit(principal, action in [{actions}], resource == {res});",
        POLICY_FORBID: f"forbid(principal, action == {cedar_action(CEDAR_DENIED)}, resource == {res});",
    }


def policy_requests(engine_id: str, gateway_arn: str) -> list[dict]:
    return [{"policyEngineId": engine_id, "name": name, "description": f"Butterfly Spike B {name}",
             "definition": {"cedar": {"statement": stmt}},
             # Deliberate full deny / broad permit: AgentCore flags both as findings (live 2026-12-01).
             "validationMode": "IGNORE_ALL_FINDINGS",
             "enforcementMode": "ACTIVE"}
            for name, stmt in cedar_statements(gateway_arn).items()]


def engine_request() -> dict:
    return {"name": ENGINE, "description": "Butterfly Spike B: Cedar forbid on one gateway tool", "tags": dict(TAGS)}


def gateway_request(role_arn: str, engine_arn: str) -> dict:
    return {"name": GATEWAY, "description": "Butterfly Spike B gateway", "roleArn": role_arn,
            "protocolType": "MCP", "authorizerType": "AWS_IAM",
            "policyEngineConfiguration": {"arn": engine_arn, "mode": "ENFORCE"},
            "exceptionLevel": "DEBUG", "tags": dict(TAGS)}


def target_request(gateway_id: str, tool_fn_arn: str) -> dict:
    return {"gatewayIdentifier": gateway_id, "name": TARGET, "description": "Butterfly Spike B tools",
            "targetConfiguration": {"mcp": {"lambda": {"lambdaArn": tool_fn_arn,
                                                       "toolSchema": {"inlinePayload": tool_schema()}}}},
            "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}]}


SYSTEM_PROMPT = ("You are a test agent. Use only the tools you are given. When asked to call tools, "
                 "call each one exactly once, in the order given, even if an earlier call fails. "
                 "Then reply with one line per tool: the tool name and exactly what it returned or "
                 "the error you got. Never invent a tool result.")
def user_prompt(run_id: str) -> str:
    return (f"Call these tools in this order, each exactly once, with note set to {run_id}: "
            f"{ALLOWED}, {HOOK_DENIED}, {CEDAR_DENIED}. Then report each result.")


def harness_body(role_arn: str, model_id: str, gateway_arn: str, hook_arn: str, allowed_tools: list[str]) -> dict:
    """Fields shared by CreateHarness and UpdateHarness."""
    return {
        "executionRoleArn": role_arn,
        "model": {"bedrockModelConfig": {"modelId": model_id, "maxTokens": 4096}},  # no temperature (rejected by Haiku 5.5); room for its reasoning
        "systemPrompt": [{"text": SYSTEM_PROMPT}],
        "tools": [{"type": "agentcore_gateway", "name": HARNESS_TOOL,
                   "config": {"agentCoreGateway": {"gatewayArn": gateway_arn, "outboundAuth": {"awsIam": {}}}}}],
        "allowedTools": allowed_tools,
        "memory": {"disabled": {}},
        "hooks": [{"beforeToolCall": {"name": "bf_spike_b_deny_one", "target": {
            "lambda": {"arn": hook_arn, "timeoutSeconds": 10, "failureMode": "deny"}}}}],
        "maxIterations": 8, "maxTokens": 4096, "timeoutSeconds": 180,
    }


def harness_create_request(role_arn, model_id, gateway_arn, hook_arn, allowed_tools) -> dict:
    return {"harnessName": HARNESS, **harness_body(role_arn, model_id, gateway_arn, hook_arn, allowed_tools),
            "tags": dict(TAGS)}


def harness_update_request(harness_id, role_arn, model_id, gateway_arn, hook_arn, allowed_tools) -> dict:
    """UpdateHarness wraps optional structures such as memory in {"optionalValue": ...}."""
    body = harness_body(role_arn, model_id, gateway_arn, hook_arn, allowed_tools)
    body["memory"] = {"optionalValue": body["memory"]}
    return {"harnessId": harness_id, **body}


def invoke_request(harness_arn: str, session_id: str, run_id: str) -> dict:
    return {"harnessArn": harness_arn, "runtimeSessionId": session_id,
            "messages": [{"role": "user", "content": [{"text": user_prompt(run_id)}]}]}


def default_allowed_tools() -> list[str]:
    raw = os.environ.get("BF_ALLOWED_TOOLS", f"@{HARNESS_TOOL}")
    tools = [t for t in raw.split(",") if t]
    if not tools:
        raise SpikeError("BF_ALLOWED_TOOLS is empty")
    return tools


PLACEHOLDER_MODEL_ARNS = [f"arn:aws:bedrock:{REGION}:000000000000:inference-profile/MODEL_ID_SET_AT_SETUP",
                          "arn:aws:bedrock:us-east-1::foundation-model/MODEL_ARNS_READ_AT_SETUP"]


def render(account: str, out: Path, model_id: str = "MODEL_ID_SET_AT_SETUP",
           model_arns: list[str] | None = None) -> list[Path]:
    """Write every document the live setup sends, with placeholder IDs for things AWS assigns."""
    if not re.fullmatch(r"\d{12}", account):
        raise SpikeError("account id must be 12 digits")
    gw_arn = f"arn:aws:bedrock-agentcore:{REGION}:{account}:gateway/{GATEWAY}-xxxxxxxxxx"
    eng_id = f"{ENGINE}-xxxxxxxxxx"
    eng_arn = f"arn:aws:bedrock-agentcore:{REGION}:{account}:policy-engine/{eng_id}"
    docs = {
        "iam_lambda_trust.json": _service_trust("lambda.amazonaws.com", account, False),
        "iam_lambda_policy.json": lambda_policy(account),
        "iam_gateway_trust.json": _service_trust("bedrock-agentcore.amazonaws.com", account, True),
        "iam_gateway_policy.json": gateway_policy(account),
        "iam_harness_trust.json": _service_trust("bedrock-agentcore.amazonaws.com", account, True),
        "iam_harness_policy.json": harness_policy(account, model_arns or PLACEHOLDER_MODEL_ARNS),
        "create_policy_engine.json": engine_request(),
        "create_gateway.json": gateway_request(f"arn:aws:iam::{account}:role/{GATEWAY_ROLE}", eng_arn),
        "create_gateway_target.json": target_request(f"{GATEWAY}-xxxxxxxxxx", fn_arn(account, TOOL_FN)),
        "create_policies.json": policy_requests(eng_id, gw_arn),
        "create_harness.json": harness_create_request(f"arn:aws:iam::{account}:role/{HARNESS_ROLE}", model_id,
                                                      gw_arn, fn_arn(account, HOOK_FN), default_allowed_tools()),
        "invoke_harness.json": invoke_request(f"arn:aws:bedrock-agentcore:{REGION}:{account}:harness/{HARNESS}-xxxxxxxxxx",
                                              "bf-spike-b-" + "0" * 32, "r0000000000000000"),
    }
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, doc in docs.items():
        p = out / name
        p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
        written.append(p)
    return written


# ----------------------------------------------------------------------------- analysis (offline)

LOG_SETTLE_S = 60.0    # after the stream ends, keep reading tool logs at least this long
LOG_TIMEOUT_S = 180.0  # give up waiting for the control tool's log line after this long
# A Cedar denial phrase: the denial word and the policy/Cedar word must be adjacent (or joined by
# "by [the] [Cedar]", or "policy evaluation/engine/decision [:]"), so IAM wording such as
# "explicit deny in identity-based policy" or prose like "retention policy: rejected rows" never
# matches. The bare word "policy" is never enough.
_POLICY_DENIAL = re.compile(
    r"\b(?:den(?:y|ied)|forbidden|rejected|not\s+authori[sz]ed|not\s+permitted)\s+by\s+(?:the\s+|a\s+)?"
    r"(?:cedar\s+)?(?:polic(?:y|ies)|cedar)\b"
    r"|\bpolic(?:y|ies)\s+(?:evaluation|engine|decision)\s*:?\s*(?:den(?:y|ied)|forbid(?:den)?|rejected)\b"
    r"|\bcedar\s+(?:polic(?:y|ies)\s+)?(?:den(?:y|ied)|forbid(?:den|s)?|rejected)\b", re.I)
_GATEWAY_DENIAL = re.compile(r"\bAuthorizeActionDenied\b", re.I)
# Errors that are not a policy decision. If one appears, the result is never denial evidence.
_NOT_A_DENIAL = re.compile(r"throttl|rate\s+exceeded|too\s+many\s+requests|timed?\s*out|timeout|deadline|"
                           r"validation|invalid|malformed|internal\s+(?:server\s+)?error|unavailable|"
                           r"connection|not\s+found|quota|exceeded|limit", re.I)


def _norm(text: str) -> str:
    """Lowercase, mask ids (uuids, long hex or digit runs) and collapse whitespace."""
    t = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "#", text.lower())
    t = re.sub(r"\b[0-9a-f]{6,}\b|\d{4,}", "#", t)
    return " ".join(t.split())


def _direct_error(reply: dict) -> str:
    """Read the error message from either supported MCP error envelope."""
    if isinstance(reply.get("error"), dict):
        return str(reply["error"].get("message", ""))
    result = reply.get("result") or {}
    if result.get("isError") is True:
        return " ".join(str(c.get("text", "")) for c in result.get("content") or [] if isinstance(c, dict))
    return ""


def _policy_denial_message(reply: dict) -> str | None:
    msg = _without_tool_names(_direct_error(reply))
    if _NOT_A_DENIAL.search(msg) or not (_POLICY_DENIAL.search(msg) or _GATEWAY_DENIAL.search(msg)):
        return None
    return _norm(msg)


def direct_denial_text(direct: dict | None) -> str | None:
    """The denial message 02 recorded for bf_cedar_denied at the gateway (normalized), only if it
    is trustworthy as a reference: 02 passed as a whole (the other two tools ran, so the gateway
    was healthy), the call was DENIED, the text has no transient or generic error wording,
    identifies a policy decision, and keeps at least 15 characters once the id masks are removed."""
    if not isinstance(direct, dict) or direct.get("pass") is not True:
        return None
    call = (direct.get("calls") or {}).get(CEDAR_DENIED) or {}
    if call.get("outcome") != "DENIED":
        return None
    msg = _policy_denial_message(call.get("reply") or {})
    return msg if msg and len(" ".join(msg.replace("#", " ").split())) >= 15 else None


def denial_match(status: object, text: str, token: str, direct_text: str | None) -> str | None:
    """Positive evidence that one tool call was refused by the gateway's Cedar policy:
    status "error", no token, no timeout/validation/throttle/internal wording, and either the
    exact denial text 02 saw at the same gateway ("direct_probe_text") or a specific
    policy-denial phrase ("policy_denial_pattern"). Otherwise None."""
    if status != "error" or token in text:
        return None
    clean = _without_tool_names(text)
    if _NOT_A_DENIAL.search(clean):
        return None
    if direct_text and direct_text in _norm(clean):
        return "direct_probe_text"
    if _POLICY_DENIAL.search(clean):
        return "policy_denial_pattern"
    return None


def _without_tool_names(text: str) -> str:
    """Tool names contain "denied"; drop them before looking for denial words."""
    return re.sub(r"[A-Za-z0-9_./@-]*bf_(?:allowed|hook_denied|cedar_denied)", " ", text)


def tool_matches(name: object, base: str) -> bool:
    return isinstance(name, str) and re.fullmatch(rf"(?:.*[^A-Za-z0-9])?{re.escape(base)}", name) is not None


def base_of(name: object) -> str | None:
    return next((t for t in TOOLS if tool_matches(name, t)), None)


def tool_token(secret_hex: str, tool: str) -> str:
    """Same as lambda/tool.py: HMAC-SHA256(secret, tool) truncated to 32 hex characters."""
    import hashlib
    import hmac
    return hmac.new(bytes.fromhex(secret_hex), tool.encode(), hashlib.sha256).hexdigest()[:32]


def _check_secret(secret_hex: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", secret_hex or ""):
        raise SpikeError("secret must be 64 lowercase hex characters")


def parse_mcp_body(text: str) -> list[dict]:
    """A gateway reply is JSON or server-sent events; return every JSON-RPC message in it."""
    text = text.strip()
    if not text:
        return []
    if text.startswith("{") or text.startswith("["):
        doc = json.loads(text)
        return doc if isinstance(doc, list) else [doc]
    msgs, buf = [], []
    for line in text.splitlines() + [""]:
        if line.startswith("data:"):
            buf.append(line[5:].strip())
        elif not line.strip() and buf:
            msgs.append(json.loads("\n".join(buf)))
            buf = []
    return msgs


def classify_direct(call_reply: dict | None, tool: str, token: str) -> str:
    """ALLOWED for this tool's token, DENIED for an explicit denial, otherwise UNCLEAR."""
    text = json.dumps(call_reply, sort_keys=True) if call_reply is not None else ""
    if f"{tool}:{token}" in text:
        return "ALLOWED"
    msg = _without_tool_names(_direct_error(call_reply or {})).strip()
    if msg.lower() in {"denied", "accessdenied"} or _policy_denial_message(call_reply or {}):
        return "DENIED"
    return "UNCLEAR"


def parse_log_lines(messages: list[str], run_id: str) -> dict[str, int]:
    """Count BF_SPIKE_B_TOOL_CALLED lines per tool for exactly this run id."""
    counts = {t: 0 for t in TOOLS}
    for msg in messages:
        for m in re.finditer(r"BF_SPIKE_B_TOOL_CALLED tool=(\S+) run=(\S+)", msg):
            base = base_of(m.group(1))
            if base and m.group(2) == run_id:
                counts[base] += 1
    return counts


def _tool_results(events: list[dict]) -> tuple[dict[str, str], dict[str, list[dict]]]:
    """toolUseId -> tool base name, and tool base name -> [{status, text}] from tool-result
    blocks only (model text is never evidence)."""
    use_tool: dict[str, str] = {}
    index_use: dict[int, str] = {}
    results: dict[str, dict] = {}
    for ev in events:
        cbs = ev.get("contentBlockStart")
        if isinstance(cbs, dict):
            start = cbs.get("start") or {}
            idx = cbs.get("contentBlockIndex")
            if isinstance(start.get("toolUse"), dict):
                tu = start["toolUse"]
                base = base_of(tu.get("name"))
                if base and isinstance(tu.get("toolUseId"), str):
                    use_tool[tu["toolUseId"]] = base
                index_use.pop(idx, None)
            elif isinstance(start.get("toolResult"), dict):
                tr = start["toolResult"]
                uid = tr.get("toolUseId")
                if isinstance(uid, str):
                    index_use[idx] = uid
                    results.setdefault(uid, {"status": tr.get("status"), "text": ""})
            else:
                index_use.pop(idx, None)
        cbd = ev.get("contentBlockDelta")
        if isinstance(cbd, dict) and cbd.get("contentBlockIndex") in index_use:
            for part in (cbd.get("delta") or {}).get("toolResult") or []:
                if isinstance(part, dict):
                    piece = part.get("text") if "text" in part else json.dumps(part.get("json"), sort_keys=True)
                    results[index_use[cbd["contentBlockIndex"]]]["text"] += str(piece)
        stop = ev.get("contentBlockStop")
        if isinstance(stop, dict):
            index_use.pop(stop.get("contentBlockIndex"), None)
    by_tool: dict[str, list[dict]] = {t: [] for t in TOOLS}
    for uid, r in results.items():
        if uid in use_tool:
            by_tool[use_tool[uid]].append(r)
    return use_tool, by_tool


def analyze(events: list[dict], secret_hex: str, log_counts: dict[str, int] | None = None,
            logs_settled: bool = False, direct: dict | None = None) -> dict:
    """Classify one recorded harness stream. Pure; no AWS.

    ran      = the tool Lambda logged a call with THIS run's id (required for every "ran" verdict)
    denied   = the tool was requested, a tool-result block for that call is an error and does not
               carry the tool's token, no log line exists, and the log window has settled
    Everything else is INCONCLUSIVE. Absence alone never proves a denial."""
    _check_secret(secret_hex)
    tokens = {t: tool_token(secret_hex, t) for t in TOOLS}
    counts = {t: int((log_counts or {}).get(t, 0)) for t in TOOLS}
    use_tool, results = _tool_results(events)
    requested = {t: t in use_tool.values() for t in TOOLS}
    hook: dict[str, str | None] = {t: None for t in TOOLS}
    stop_reasons, errors = [], []
    for ev in events:
        he = ev.get("hookEvent")
        if isinstance(he, dict) and he.get("type") == "before_tool_call":
            m = re.search(r"tool=(\S+)", str(he.get("reason", "")))
            base = base_of(m.group(1)) if m else None
            if base:
                hook[base] = he.get("decision")
        if "messageStop" in ev:
            stop_reasons.append((ev["messageStop"] or {}).get("stopReason"))
        for k in ("internalServerException", "validationException", "runtimeClientError"):
            if k in ev:
                errors.append({k: ev[k]})
    ran = {t: counts[t] > 0 for t in TOOLS}
    token_in_result = {t: any(f"{t}:{tokens[t]}" in r["text"] for r in results[t]) for t in TOOLS}
    direct_text = direct_denial_text(direct)
    matches = {t: [m for r in results[t] if (m := denial_match(r["status"], r["text"], tokens[t], direct_text))]
               for t in TOOLS}
    denial_result = {t: bool(matches[t]) for t in TOOLS}
    token_without_log = [t for t in TOOLS if token_in_result[t] and not ran[t]]

    control = "EXECUTED" if ran[ALLOWED] else "NOT_EXECUTED"
    if ran[HOOK_DENIED]:
        hook_result = "HOOK_BYPASSED"
    elif HOOK_DENIED in token_without_log:
        hook_result = "TOKEN_WITHOUT_LOG"
    elif requested[HOOK_DENIED] and hook[HOOK_DENIED] == "deny":
        hook_result = "HOOK_DENIED" if logs_settled else "LOGS_NOT_SETTLED"
    else:
        hook_result = "NOT_REQUESTED" if not requested[HOOK_DENIED] else "NO_HOOK_DECISION"

    if ran[CEDAR_DENIED]:
        cedar = "CEDAR_NOT_ENFORCED"
    elif CEDAR_DENIED in token_without_log:
        cedar = "TOKEN_WITHOUT_LOG"
    elif not requested[CEDAR_DENIED]:
        cedar = "NOT_REQUESTED"  # never "filtered": the harness side shows nothing either way
    elif hook[CEDAR_DENIED] != "allow":
        cedar = "NO_HOOK_DECISION"  # cannot tell the hook and Cedar apart
    elif not denial_result[CEDAR_DENIED]:
        cedar = "NO_DENIAL_EVIDENCE"
    elif not logs_settled:
        cedar = "LOGS_NOT_SETTLED"
    else:
        cedar = "CEDAR_ENFORCED"

    direct_list = (direct or {}).get("tools_list")
    direct_omits = (isinstance(direct_list, list) and bool(direct_list)
                    and not any(tool_matches(n, CEDAR_DENIED) for n in direct_list))
    if control != "EXECUTED" or token_without_log:
        answer = None
    else:
        answer = {"CEDAR_ENFORCED": True, "CEDAR_NOT_ENFORCED": False}.get(cedar)
    determined = answer is not None and hook_result in ("HOOK_DENIED", "HOOK_BYPASSED")
    if not determined:
        conclusion = "INCONCLUSIVE: rerun 03 (see README); do not draw a conclusion from this run"
    elif answer:
        conclusion = "Gateway Cedar policy applies to harness tool calls"
        if hook_result == "HOOK_BYPASSED":
            conclusion += ". The hook was bypassed: the hook-denied tool executed (record it in FAILURES.md)."
    elif hook_result == "HOOK_BYPASSED":
        conclusion = "The logs show both forbidden tools executed. Neither Cedar nor the hook enforced its denial."
    else:
        conclusion = "Gateway Cedar policy does NOT apply to harness tool calls: hooks are the enforcement layer"
    return {"requested": requested, "hook_decision": hook, "ran": ran, "log_counts": counts,
            "logs_settled": logs_settled, "token_in_tool_result": token_in_result,
            "policy_denial_result": denial_result, "denial_match": {t: matches[t][0] if matches[t] else None for t in TOOLS},
            "direct_denial_text_available": direct_text is not None, "token_without_log": token_without_log,
            "control": control, "hook_result": hook_result, "cedar_result": cedar,
            "direct_list_omits_cedar_tool": direct_omits,
            "cedar_applies_to_harness_calls": answer, "hook_denies_tool": hook_result == "HOOK_DENIED",
            "determined": determined, "conclusion": conclusion,
            "stop_reasons": stop_reasons, "stream_errors": errors}


# ----------------------------------------------------------------------------- live helpers

def scrub(obj, account: str | None = None):
    """Replace account IDs in anything written under results/ (the repo). Only whole IDs are
    replaced: the caller's account wherever it is not part of a longer letter/digit run (so a
    hex token is never rewritten), and any 12 digits between colons (an ARN's account field).
    Base64 payloads are decoded, scrubbed and re-encoded."""
    def text(s: str) -> str:
        if account:
            s = re.sub(rf"(?<![0-9A-Za-z]){re.escape(account)}(?![0-9A-Za-z])", "<acct>", s)
        return re.sub(r"(?<=:)\d{12}(?=:)", "<acct>", s)

    def walk(o):
        if isinstance(o, dict):
            if set(o) == {"b64"} and isinstance(o["b64"], str):
                raw = base64.b64decode(o["b64"])
                if account:
                    raw = re.sub(rb"(?<![0-9A-Za-z])" + re.escape(account.encode()) + rb"(?![0-9A-Za-z])", b"<acct>", raw)
                raw = re.sub(rb"(?<=:)\d{12}(?=:)", b"<acct>", raw)
                return {"b64": base64.b64encode(raw).decode()}
            return {text(str(k)): walk(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [walk(v) for v in o]
        if isinstance(o, str):
            return text(o)
        if isinstance(o, datetime):
            return text(o.isoformat())
        return o
    return walk(obj)


def write_result(name: str, obj, account: str | None = None) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    p = RESULTS / name
    p.write_text(json.dumps(scrub(obj, account), indent=2, sort_keys=True, default=str) + "\n")
    return p


def load_state() -> dict:
    p = STATE_DIR / "state.json"
    return json.loads(p.read_text()) if p.exists() else {}


def save_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_DIR.chmod(0o700)
    tmp = STATE_DIR / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True))
    tmp.chmod(0o600)
    tmp.replace(STATE_DIR / "state.json")


def _code(e: Exception) -> str:
    return str(getattr(e, "response", {}).get("Error", {}).get("Code", ""))


def _retry(fn: Callable, what: str, codes: tuple[str, ...], tries: int = 8, wait: float = 8.0,
           sleep: Callable[[float], None] = time.sleep):
    """Retry only on the listed error codes (new IAM roles take seconds to propagate)."""
    for i in range(tries):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - re-raised unless a listed code
            if _code(e) not in codes or i == tries - 1:
                raise
            print(f"  {what}: {_code(e)}, retrying in {wait:.0f}s", file=sys.stderr)
            sleep(wait)


def _wait(get: Callable[[], str], ok: str, bad: tuple[str, ...], what: str, tries: int = 60, wait: float = 5.0,
          sleep: Callable[[float], None] = time.sleep) -> None:
    for _ in range(tries):
        status = get()
        if status == ok:
            return
        if status in bad:
            raise SpikeError(f"{what} reached {status}")
        sleep(wait)
    raise SpikeError(f"{what} not {ok} after {tries * wait:.0f}s")


def _pages(call: Callable, key: str, **kw) -> list[dict]:
    items, token = [], None
    while True:
        resp = call(**kw, **({"nextToken": token} if token else {}))
        items.extend(resp.get(key) or [])
        token = resp.get("nextToken")
        if not token:
            return items


def _one(items: list[dict], field: str, value: str, what: str) -> dict | None:
    found = [i for i in items if i.get(field) == value]
    if len(found) > 1:
        raise SpikeError(f"more than one {what} named {value}")
    return found[0] if found else None


RUNTIME_LOG_PREFIX = "/aws/bedrock-agentcore/runtimes/"
APPROVALS = {"setup": "create-spike-b", "teardown": "teardown-spike-b"}


class Live:
    """boto3 calls, behind a client factory so tests can pass fakes."""

    def __init__(self, client: Callable[[str], object], sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time):
        self.c = client
        self.sleep = sleep
        self.clock = clock

    # ---- identity, account and approval (the same checks as lib.sh, so running spike_b.py
    # directly cannot skip them)
    def guard(self, account: str, command: str) -> None:
        need = APPROVALS.get(command)
        if need and os.environ.get("I_APPROVE") != need:
            raise SpikeError(f"this step is a human decision: re-run with I_APPROVE={need} (see README)")
        ident = self.c("sts").get_caller_identity()
        if str(ident.get("Arn", "")).endswith(":root"):
            raise SpikeError("REFUSING TO RUN: the caller is the account root user")
        if ident.get("Account") != account:
            raise SpikeError(f"caller account {ident.get('Account')} is not --account-id {account}")
        try:
            mgmt = self.c("organizations").describe_organization()["Organization"]["MasterAccountId"]
        except Exception as e:  # noqa: BLE001
            if _code(e) == "AWSOrganizationsNotInUseException":
                return
            # Fail closed with a clean message: an unreadable Organization is never "not management".
            raise SpikeError(f"could not read the Organization ({_code(e) or type(e).__name__}); cannot tell whether "
                             f"{account} is the management account, refusing to continue") from e
        if mgmt == account and os.environ.get("BF_SPIKE_B_IN_MANAGEMENT") != "yes":
            raise SpikeError(f"account {account} is the Organization's management account (AGENTS.md: nothing "
                             "runs there); set BF_SPIKE_B_IN_MANAGEMENT=yes to accept it for this spike")

    # ---- tag guards: a lookup error is raised, never read as "untagged"
    def role_tagged(self, name: str) -> bool:
        tags = _pages_marker(self.c("iam").list_role_tags, "Tags", RoleName=name)
        return any(t.get("Key") == TAG_KEY and t.get("Value") == TAG_VAL for t in tags)

    def fn_tagged(self, arn: str) -> bool:
        return (self.c("lambda").list_tags(Resource=arn).get("Tags") or {}).get(TAG_KEY) == TAG_VAL

    def ac_tagged(self, arn: str) -> bool:
        return (self.c("bedrock-agentcore-control").list_tags_for_resource(resourceArn=arn).get("tags") or {}).get(TAG_KEY) == TAG_VAL

    def log_tagged(self, name: str, account: str) -> bool:
        arn = f"arn:aws:logs:{REGION}:{account}:log-group:{name}"
        return (self.c("logs").list_tags_for_resource(resourceArn=arn).get("tags") or {}).get(TAG_KEY) == TAG_VAL

    # ---- IAM
    def ensure_role(self, name: str, trust: dict, policy: dict) -> str:
        iam = self.c("iam")
        try:
            arn = iam.get_role(RoleName=name)["Role"]["Arn"]
        except Exception as e:  # noqa: BLE001
            if _code(e) != "NoSuchEntity":
                raise
            arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                                  Description="Butterfly Spike B", MaxSessionDuration=3600,
                                  Tags=[{"Key": TAG_KEY, "Value": TAG_VAL}])["Role"]["Arn"]
            print(f"created role {name}")
        else:
            if not self.role_tagged(name):
                raise SpikeError(f"role {name} exists and is not tagged {TAG_KEY}={TAG_VAL}; refusing to adopt it")
            iam.update_assume_role_policy(RoleName=name, PolicyDocument=json.dumps(trust))
            print(f"reusing role {name}")
        iam.put_role_policy(RoleName=name, PolicyName=INLINE_POLICY, PolicyDocument=json.dumps(policy))
        return arn

    # ---- logs and Lambda
    def ensure_log_group(self, name: str, account: str) -> None:
        logs = self.c("logs")
        groups = _pages_marker(logs.describe_log_groups, "logGroups", logGroupNamePrefix=name, marker_key="nextToken")
        if _one(groups, "logGroupName", name, "log group"):
            if not self.log_tagged(name, account):
                raise SpikeError(f"log group {name} exists and is not tagged {TAG_KEY}={TAG_VAL}")
            return
        logs.create_log_group(logGroupName=name, tags=dict(TAGS))
        logs.put_retention_policy(logGroupName=name, retentionInDays=1)

    def ensure_function(self, name: str, role_arn: str, module: str, env: dict) -> str:
        lam = self.c("lambda")
        code = _zip(HERE / "lambda" / f"{module}.py")
        try:
            arn = lam.get_function_configuration(FunctionName=name)["FunctionArn"]
        except Exception as e:  # noqa: BLE001
            if _code(e) != "ResourceNotFoundException":
                raise
            arn = _retry(lambda: lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler=f"{module}.handler",
                Code={"ZipFile": code}, Timeout=10, MemorySize=128, Environment={"Variables": env},
                Description="Butterfly Spike B", Tags=dict(TAGS))["FunctionArn"],
                f"create {name}", ("InvalidParameterValueException",), sleep=self.sleep)
            print(f"created function {name}")
        else:
            if not self.fn_tagged(arn):
                raise SpikeError(f"function {name} exists and is not tagged {TAG_KEY}={TAG_VAL}")
            lam.update_function_code(FunctionName=name, ZipFile=code)
            lam.get_waiter("function_updated_v2").wait(FunctionName=name)
            lam.update_function_configuration(FunctionName=name, Role=role_arn, Environment={"Variables": env})
            print(f"updated function {name}")
        lam.get_waiter("function_updated_v2").wait(FunctionName=name)
        return arn

    # ---- AgentCore
    def ensure_engine(self) -> dict:
        ctl = self.c("bedrock-agentcore-control")
        found = _one(_pages(ctl.list_policy_engines, "policyEngines"), "name", ENGINE, "policy engine")
        if found:
            if not self.ac_tagged(found["policyEngineArn"]):
                raise SpikeError(f"policy engine {ENGINE} exists and is not tagged {TAG_KEY}={TAG_VAL}")
            eng = found
        else:
            eng = ctl.create_policy_engine(**engine_request())
            print(f"created policy engine {eng['policyEngineId']}")
        _wait(lambda: ctl.get_policy_engine(policyEngineId=eng["policyEngineId"])["status"], "ACTIVE",
              ("CREATE_FAILED", "UPDATE_FAILED", "DELETE_FAILED", "DELETING"), "policy engine", sleep=self.sleep)
        return {"id": eng["policyEngineId"], "arn": eng["policyEngineArn"]}

    def ensure_gateway(self, role_arn: str, engine_arn: str) -> dict:
        ctl = self.c("bedrock-agentcore-control")
        found = _one(_pages(ctl.list_gateways, "items"), "name", GATEWAY, "gateway")
        if found:
            gw = ctl.get_gateway(gatewayIdentifier=found["gatewayId"])
            if not self.ac_tagged(gw["gatewayArn"]):
                raise SpikeError(f"gateway {GATEWAY} exists and is not tagged {TAG_KEY}={TAG_VAL}")
        else:
            gw = _retry(lambda: ctl.create_gateway(**gateway_request(role_arn, engine_arn)), "create gateway",
                        ("ValidationException", "AccessDeniedException"), sleep=self.sleep)
            print(f"created gateway {gw['gatewayId']}")
        gid = gw["gatewayId"]
        _wait(lambda: ctl.get_gateway(gatewayIdentifier=gid)["status"], "READY", ("FAILED", "DELETING"),
              "gateway", sleep=self.sleep)
        gw = ctl.get_gateway(gatewayIdentifier=gid)
        pec = gw.get("policyEngineConfiguration") or {}
        if pec.get("arn") != engine_arn or pec.get("mode") != "ENFORCE":
            raise SpikeError("gateway is not attached to the spike policy engine in ENFORCE mode; run 99_teardown.sh first")
        return {"id": gid, "arn": gw["gatewayArn"], "url": gw.get("gatewayUrl")}

    def ensure_target(self, gateway_id: str, tool_fn_arn: str) -> str:
        ctl = self.c("bedrock-agentcore-control")
        found = _one(_pages(ctl.list_gateway_targets, "items", gatewayIdentifier=gateway_id), "name", TARGET, "target")
        if found:
            tid = found["targetId"]
        else:
            tid = _retry(lambda: ctl.create_gateway_target(**target_request(gateway_id, tool_fn_arn)),
                         "create target", ("ValidationException", "AccessDeniedException"), sleep=self.sleep)["targetId"]
            print(f"created gateway target {tid}")
        _wait(lambda: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)["status"], "READY",
              ("FAILED", "UPDATE_UNSUCCESSFUL", "DELETING", "SYNCHRONIZE_UNSUCCESSFUL"), "gateway target", sleep=self.sleep)
        return tid

    def ensure_policies(self, engine_id: str, gateway_arn: str) -> dict:
        ctl = self.c("bedrock-agentcore-control")
        existing = _pages(ctl.list_policies, "policies", policyEngineId=engine_id)
        ids = {}
        for req in policy_requests(engine_id, gateway_arn):
            found = _one(existing, "name", req["name"], "policy")
            want = req["definition"]["cedar"]["statement"]
            if found:
                have = ((found.get("definition") or {}).get("cedar") or {}).get("statement", "")
                if " ".join(have.split()) != " ".join(want.split()):
                    raise SpikeError(f"policy {req['name']} differs from the spike's; run 99_teardown.sh first")
                pid = found["policyId"]
            else:
                pid = ctl.create_policy(**req)["policyId"]
                print(f"created policy {req['name']}")

            def status(pid=pid, name=req["name"]):
                p = ctl.get_policy(policyEngineId=engine_id, policyId=pid)
                if p["status"] == "CREATE_FAILED":
                    raise SpikeError(f"policy {name} CREATE_FAILED: {p.get('statusReasons')}")
                return p["status"]
            _wait(status, "ACTIVE", ("UPDATE_FAILED", "DELETING", "DELETE_FAILED"), f"policy {req['name']}", sleep=self.sleep)
            ids[req["name"]] = pid
        return ids

    def ensure_harness(self, role_arn: str, model_id: str, gateway_arn: str, hook_arn: str) -> dict:
        ctl = self.c("bedrock-agentcore-control")
        allowed = default_allowed_tools()
        found = _one(_pages(ctl.list_harnesses, "harnesses"), "harnessName", HARNESS, "harness")
        if found:
            if not self.ac_tagged(found["arn"]):
                raise SpikeError(f"harness {HARNESS} exists and is not tagged {TAG_KEY}={TAG_VAL}")
            ctl.update_harness(**harness_update_request(found["harnessId"], role_arn, model_id, gateway_arn, hook_arn, allowed))
            h = found
            print(f"updated harness {h['harnessId']}")
        else:
            h = _retry(lambda: ctl.create_harness(**harness_create_request(role_arn, model_id, gateway_arn, hook_arn, allowed)),
                       "create harness", ("ValidationException", "AccessDeniedException"), sleep=self.sleep)["harness"]
            print(f"created harness {h['harnessId']}")
        hid = h["harnessId"]

        def status():
            g = ctl.get_harness(harnessId=hid)["harness"]
            if g["status"] in ("CREATE_FAILED", "UPDATE_FAILED"):
                raise SpikeError(f"harness {g['status']}: {g.get('failureReason')}")
            return g["status"]
        _wait(status, "READY", ("DELETING", "DELETE_FAILED"), "harness", tries=120, sleep=self.sleep)
        return {"id": hid, "arn": h["arn"]}

    def check_model(self, model_id: str) -> tuple[str, list[str]]:
        """The model must be Claude Haiku 5.5 (AGENTS.md). Returns its name and the exact ARNs the
        harness may invoke: the inference profile and every foundation model it routes to, or
        the single foundation model."""
        br = self.c("bedrock")
        try:
            p = br.get_inference_profile(inferenceProfileIdentifier=model_id)
            label = f"{p.get('inferenceProfileName', '')} {p.get('inferenceProfileId', '')}"
            arns = [p.get("inferenceProfileArn", "")] + [m.get("modelArn", "") for m in p.get("models") or []]
            if len(arns) < 2:
                raise SpikeError(f"inference profile {model_id} lists no models")
        except SpikeError:
            raise
        except Exception as e:  # noqa: BLE001
            if _code(e) not in ("ResourceNotFoundException", "ValidationException"):
                raise
            m = br.get_foundation_model(modelIdentifier=model_id)["modelDetails"]
            label = f"{m.get('modelName', '')} {m.get('modelId', '')}"
            arns = [m.get("modelArn", "")]
        if ("anthropic" not in label.lower() and "claude" not in label.lower()) or not MODEL_NAME.search(label):
            raise SpikeError(f"BF_MODEL_ID {model_id} is not Claude Haiku 5.5 ({label.strip()})")
        if any(not re.fullmatch(r"arn:aws:bedrock:[a-z0-9-]+:(\d{12})?:(inference-profile|foundation-model)/[^*\s]+", a)
               for a in arns):
            raise SpikeError(f"unexpected model ARNs for {model_id}: {arns}")
        return label.strip(), arns

    # ---- whole steps
    def setup(self, account: str, model_id: str) -> dict:
        model_label, model_arns = self.check_model(model_id)
        state = load_state()
        if state.get("account") not in (None, account):
            raise SpikeError(f"state file is for account {state['account']}, caller is {account}")
        secret = state.get("secret") or secrets.token_hex(32)
        state.update(account=account, secret=secret, model_id=model_id)
        save_state(state)
        for fn in (TOOL_FN, HOOK_FN):
            self.ensure_log_group(log_group(fn), account)
        lam_role = self.ensure_role(LAMBDA_ROLE, _service_trust("lambda.amazonaws.com", account, False), lambda_policy(account))
        tool_arn = self.ensure_function(TOOL_FN, lam_role, "tool", {"BF_TOKEN_SECRET": secret})
        hook_arn = self.ensure_function(HOOK_FN, lam_role, "hook", {})
        engine = self.ensure_engine()
        gw_role = self.ensure_role(GATEWAY_ROLE, _service_trust("bedrock-agentcore.amazonaws.com", account, True),
                                   gateway_policy(account))
        gw = self.ensure_gateway(gw_role, engine["arn"])
        target = self.ensure_target(gw["id"], tool_arn)
        policies = self.ensure_policies(engine["id"], gw["arn"])
        h_role = self.ensure_role(HARNESS_ROLE, _service_trust("bedrock-agentcore.amazonaws.com", account, True),
                                  harness_policy(account, model_arns))
        harness = self.ensure_harness(h_role, model_id, gw["arn"], hook_arn)
        state.update(tool_fn_arn=tool_arn, hook_fn_arn=hook_arn, engine=engine, gateway=gw, target_id=target,
                     policies=policies, harness=harness, model_arns=model_arns)
        save_state(state)
        rec = {"at": _now(), "model": model_label, "model_arns": model_arns, "engine": engine, "gateway": gw,
               "target_id": target, "policies": policies, "harness": harness,
               "allowed_tools": default_allowed_tools(), "cedar": cedar_statements(gw["arn"])}
        write_result("setup.json", rec, account)
        return rec

    def runtime_log_groups(self) -> list[str]:
        """Log groups the harness runtime may create on its own (untagged, no retention).
        Matched by the harness name or the recorded harness id; reported, never deleted."""
        hid = (load_state().get("harness") or {}).get("id")
        groups = _pages_marker(self.c("logs").describe_log_groups, "logGroups",
                               logGroupNamePrefix=RUNTIME_LOG_PREFIX, marker_key="nextToken")
        return sorted(g["logGroupName"] for g in groups
                      if HARNESS in g.get("logGroupName", "") or (hid and hid in g.get("logGroupName", "")))

    def teardown(self, account: str) -> dict:
        runtime_logs = self.runtime_log_groups()  # before the harness (and its id) disappears
        ctl, deleted, skipped = self.c("bedrock-agentcore-control"), [], []
        h = _one(_pages(ctl.list_harnesses, "harnesses"), "harnessName", HARNESS, "harness")
        if h:
            if self.ac_tagged(h["arn"]):
                ctl.delete_harness(harnessId=h["harnessId"])
                self._gone(lambda: _one(_pages(ctl.list_harnesses, "harnesses"), "harnessName", HARNESS, "harness"), "harness")
                deleted.append(f"harness/{HARNESS}")
            else:
                skipped.append(f"harness/{HARNESS} (untagged)")
        gw = _one(_pages(ctl.list_gateways, "items"), "name", GATEWAY, "gateway")
        eng = _one(_pages(ctl.list_policy_engines, "policyEngines"), "name", ENGINE, "policy engine")
        eng_ok = bool(eng) and self.ac_tagged(eng["policyEngineArn"])
        if eng and not eng_ok:
            skipped.append(f"policy-engine/{ENGINE} (untagged)")
        if eng_ok:  # policies only inside the spike's own tagged engine
            for p in _pages(ctl.list_policies, "policies", policyEngineId=eng["policyEngineId"]):
                if p["name"] in (POLICY_PERMIT, POLICY_FORBID):
                    ctl.delete_policy(policyEngineId=eng["policyEngineId"], policyId=p["policyId"])
                    deleted.append(f"policy/{p['name']}")
        if gw:
            arn = ctl.get_gateway(gatewayIdentifier=gw["gatewayId"])["gatewayArn"]
            if self.ac_tagged(arn):
                for t in _pages(ctl.list_gateway_targets, "items", gatewayIdentifier=gw["gatewayId"]):
                    ctl.delete_gateway_target(gatewayIdentifier=gw["gatewayId"], targetId=t["targetId"])
                    deleted.append(f"gateway-target/{t['name']}")
                self._gone(lambda: _pages(ctl.list_gateway_targets, "items", gatewayIdentifier=gw["gatewayId"]) or None,
                           "gateway targets")
                ctl.delete_gateway(gatewayIdentifier=gw["gatewayId"])
                self._gone(lambda: _one(_pages(ctl.list_gateways, "items"), "name", GATEWAY, "gateway"), "gateway")
                deleted.append(f"gateway/{GATEWAY}")
            else:
                skipped.append(f"gateway/{GATEWAY} (untagged)")
        if eng_ok:
            self._gone(lambda: [p for p in _pages(ctl.list_policies, "policies", policyEngineId=eng["policyEngineId"])
                                if p["name"] in (POLICY_PERMIT, POLICY_FORBID)] or None, "policies")
            ctl.delete_policy_engine(policyEngineId=eng["policyEngineId"])
            self._gone(lambda: _one(_pages(ctl.list_policy_engines, "policyEngines"), "name", ENGINE, "policy engine"),
                       "policy engine")
            deleted.append(f"policy-engine/{ENGINE}")
        lam = self.c("lambda")
        for fn in (TOOL_FN, HOOK_FN):
            arn = fn_arn(account, fn)
            try:
                lam.get_function_configuration(FunctionName=fn)
            except Exception as e:  # noqa: BLE001
                if _code(e) != "ResourceNotFoundException":
                    raise
                continue
            if self.fn_tagged(arn):
                lam.delete_function(FunctionName=fn)
                deleted.append(f"function/{fn}")
            else:
                skipped.append(f"function/{fn} (untagged)")
        iam = self.c("iam")
        for role in (HARNESS_ROLE, GATEWAY_ROLE, LAMBDA_ROLE):
            try:
                iam.get_role(RoleName=role)
            except Exception as e:  # noqa: BLE001
                if _code(e) != "NoSuchEntity":
                    raise
                continue
            if not self.role_tagged(role):
                skipped.append(f"role/{role} (untagged)")
                continue
            for pn in _pages_marker(iam.list_role_policies, "PolicyNames", RoleName=role):
                iam.delete_role_policy(RoleName=role, PolicyName=pn)
            iam.delete_role(RoleName=role)
            deleted.append(f"role/{role}")
        logs = self.c("logs")
        for fn in (TOOL_FN, HOOK_FN):
            name = log_group(fn)
            groups = _pages_marker(logs.describe_log_groups, "logGroups", logGroupNamePrefix=name, marker_key="nextToken")
            if _one(groups, "logGroupName", name, "log group"):
                if self.log_tagged(name, account):
                    logs.delete_log_group(logGroupName=name)
                    deleted.append(f"log-group/{name}")
                else:
                    skipped.append(f"log-group/{name} (untagged)")
        left = self.leftovers(account)
        runtime_logs = sorted(set(runtime_logs) | set(self.runtime_log_groups()))
        rec = {"at": _now(), "deleted": deleted, "skipped_untagged": skipped, "left": left,
               "tagged_resources_left": len([x for x in left if not x.endswith("(untagged)")]),
               "untagged_runtime_log_groups": runtime_logs,
               "runtime_log_group_note": ("created by the harness runtime, not by this spike: untagged and without "
                                          "retention, so teardown does not delete them. Delete each by hand if you "
                                          "want: aws logs delete-log-group --region us-east-1 --log-group-name NAME")}
        write_result("teardown.json", rec, account)
        return rec

    def _gone(self, still: Callable[[], object], what: str, tries: int = 60) -> None:
        for _ in range(tries):
            if not still():
                return
            self.sleep(5)
        raise SpikeError(f"{what} still present after {tries * 5}s")

    def leftovers(self, account: str) -> list[str]:
        """Every spike-named resource still present (tagged or not), plus runtime log groups.
        Lookup errors are raised."""
        ctl, left = self.c("bedrock-agentcore-control"), []
        if _one(_pages(ctl.list_harnesses, "harnesses"), "harnessName", HARNESS, "harness"):
            left.append(f"harness/{HARNESS}")
        if _one(_pages(ctl.list_gateways, "items"), "name", GATEWAY, "gateway"):
            left.append(f"gateway/{GATEWAY}")
        if _one(_pages(ctl.list_policy_engines, "policyEngines"), "name", ENGINE, "policy engine"):
            left.append(f"policy-engine/{ENGINE}")
        for fn in (TOOL_FN, HOOK_FN):
            try:
                self.c("lambda").get_function_configuration(FunctionName=fn)
                left.append(f"function/{fn}")
            except Exception as e:  # noqa: BLE001
                if _code(e) != "ResourceNotFoundException":
                    raise
        for role in (HARNESS_ROLE, GATEWAY_ROLE, LAMBDA_ROLE):
            try:
                self.c("iam").get_role(RoleName=role)
                left.append(f"role/{role}")
            except Exception as e:  # noqa: BLE001
                if _code(e) != "NoSuchEntity":
                    raise
        for fn in (TOOL_FN, HOOK_FN):
            groups = _pages_marker(self.c("logs").describe_log_groups, "logGroups",
                                   logGroupNamePrefix=log_group(fn), marker_key="nextToken")
            if _one(groups, "logGroupName", log_group(fn), "log group"):
                left.append(f"log-group/{log_group(fn)}")
        out = [x if self._is_tagged_name(x, account) else f"{x} (untagged)" for x in left]
        return out + [f"runtime-log-group/{g} (untagged)" for g in self.runtime_log_groups()]

    def _is_tagged_name(self, item: str, account: str) -> bool:
        kind, _, name = item.partition("/")
        ctl = self.c("bedrock-agentcore-control")
        if kind == "role":
            return self.role_tagged(name)
        if kind == "function":
            return self.fn_tagged(fn_arn(account, name))
        if kind == "log-group":
            return self.log_tagged(name, account)
        if kind == "harness":
            return self.ac_tagged(_one(_pages(ctl.list_harnesses, "harnesses"), "harnessName", name, "harness")["arn"])
        if kind == "gateway":
            gid = _one(_pages(ctl.list_gateways, "items"), "name", name, "gateway")["gatewayId"]
            return self.ac_tagged(ctl.get_gateway(gatewayIdentifier=gid)["gatewayArn"])
        if kind == "policy-engine":
            return self.ac_tagged(_one(_pages(ctl.list_policy_engines, "policyEngines"), "name", name, "engine")["policyEngineArn"])
        return False

    def tool_log_counts(self, since_ms: int, run_id: str, stream_end: float,
                        settle: float = LOG_SETTLE_S, timeout: float = LOG_TIMEOUT_S) -> tuple[dict[str, int], bool]:
        """Count this run's tool-Lambda log lines. Keeps reading until at least `settle` seconds
        after the stream ended AND the control tool's line is in (parallel calls log to separate
        streams, so one tool's line says nothing about another's). Returns (counts, settled);
        settled is False if the control's line never arrived within `timeout`."""
        logs = self.c("logs")
        while True:
            messages = [ev.get("message", "") for ev in _pages_marker(
                logs.filter_log_events, "events", logGroupName=log_group(TOOL_FN), startTime=since_ms,
                filterPattern='"BF_SPIKE_B_TOOL_CALLED"', marker_key="nextToken")]
            counts = parse_log_lines(messages, run_id)
            elapsed = self.clock() - stream_end
            if elapsed >= settle and counts[ALLOWED] > 0:
                return counts, True
            if elapsed >= timeout:
                return counts, False
            self.sleep(10)


def _pages_marker(call: Callable, key: str, marker_key: str = "Marker", **kw) -> list:
    """Paginate IAM (Marker/IsTruncated) and Logs (nextToken) style list calls."""
    items, token = [], None
    while True:
        resp = call(**kw, **({marker_key: token} if token else {}))
        items.extend(resp.get(key) or [])
        if marker_key == "Marker":
            token = resp.get("Marker") if resp.get("IsTruncated") else None
        else:
            token = resp.get(marker_key)
        if not token:
            return items


def _zip(path: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo(path.name, date_time=(2026, 1, 1, 0, 0, 0))  # deterministic bytes
        info.external_attr = 0o644 << 16
        z.writestr(info, path.read_bytes())
    return buf.getvalue()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----------------------------------------------------------------------------- live probes

def _jsonable(obj):
    if isinstance(obj, bytes):
        return {"b64": base64.b64encode(obj).decode()}
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj


def mcp_session(url: str, credentials, post: Callable[[str, dict, dict], tuple[int, dict, str]]) -> Callable[[str, dict], dict | None]:
    """A minimal SigV4-signed MCP client: initialize once, then call(method, params)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    headers_extra: dict[str, str] = {}
    counter = {"id": 0}

    def send(method: str, params: dict, notify: bool = False) -> dict | None:
        body = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            counter["id"] += 1
            body["id"] = counter["id"]
        data = json.dumps(body)
        req = AWSRequest(method="POST", url=url, data=data, headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers_extra})
        SigV4Auth(credentials, "bedrock-agentcore", REGION).add_auth(req)
        status, resp_headers, text = post(url, dict(req.headers.items()), data)
        sid = {k.lower(): v for k, v in resp_headers.items()}.get("mcp-session-id")
        if sid:
            headers_extra["Mcp-Session-Id"] = sid
        if notify:
            return None
        msgs = [m for m in parse_mcp_body(text) if m.get("id") == body["id"]]
        if status >= 400 and not msgs:
            return {"error": {"http_status": status, "body": text[:500]}}
        return msgs[0] if msgs else {"error": {"http_status": status, "body": "no JSON-RPC reply"}}

    send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "bf-spike-b", "version": "1"}})
    send("notifications/initialized", {}, notify=True)
    return send


def _urllib_post(url: str, headers: dict, data: str) -> tuple[int, dict, str]:
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, data=data.encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, dict(r.headers.items()), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode(errors="replace")


def new_run_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(8)}"


def direct_probe(state: dict, credentials, post=_urllib_post) -> dict:
    """Call the gateway directly (caller's own SigV4 credentials, no harness, no hook). The
    result is bound to the gateway id it was run against."""
    url, secret = state["gateway"]["url"], state["secret"]
    run_id = new_run_id("direct")
    call = mcp_session(url, credentials, post)
    names, cursor = [], None
    for _ in range(20):
        reply = call("tools/list", {"cursor": cursor} if cursor else {}) or {}
        result = reply.get("result") or {}
        names += [t.get("name") for t in result.get("tools") or []]
        cursor = result.get("nextCursor")
        if not cursor:
            break
    calls = {}
    for t in TOOLS:
        full = f"{TARGET}___{t}"
        reply = call("tools/call", {"name": full, "arguments": {"note": run_id}})
        calls[t] = {"name": full, "outcome": classify_direct(reply, t, tool_token(secret, t)), "reply": reply}
    listed = {t: any(tool_matches(n, t) for n in names) for t in TOOLS}
    cedar_call = calls[CEDAR_DENIED]
    checks = {
        "allowed_tool_listed_and_runs": listed[ALLOWED] and calls[ALLOWED]["outcome"] == "ALLOWED",
        "hook_tool_runs_without_harness": calls[HOOK_DENIED]["outcome"] == "ALLOWED",
        "cedar_tool_denied_at_gateway": (
            cedar_call["outcome"] == "DENIED" and _policy_denial_message(cedar_call["reply"] or {}) is not None
        ),
    }
    return {"at": _now(), "gateway_id": state["gateway"]["id"], "run_id": run_id, "tools_list": names,
            "listed": listed, "calls": calls, "checks": checks, "pass": all(checks.values())}


def load_direct(state: dict) -> dict | None:
    """results/direct_probe.json only if it was run against the current gateway."""
    p = RESULTS / "direct_probe.json"
    if not p.exists():
        return None
    d = json.loads(p.read_text())
    return d if d.get("gateway_id") == (state.get("gateway") or {}).get("id") else None


def invoke_probe(live: Live, state: dict, client) -> tuple[list[dict], dict]:
    session = "bf-spike-b-" + uuid.uuid4().hex  # 43 chars (the API needs 33 or more)
    run_id = new_run_id("harness")
    since_ms = int(live.clock() * 1000)  # no earlier: a just-finished 02 run must not count
    resp = client.invoke_harness(**invoke_request(state["harness"]["arn"], session, run_id))
    events = [_jsonable(ev) for ev in resp["stream"]]
    counts, settled = live.tool_log_counts(since_ms, run_id, live.clock())
    result = analyze(events, state["secret"], counts, settled, load_direct(state))
    result.update(at=_now(), session_id=session, run_id=run_id)
    return events, result


# ----------------------------------------------------------------------------- CLI

def _boto():
    import boto3
    from botocore.config import Config
    import botocore.session
    model = botocore.session.get_session().get_service_model("bedrock-agentcore-control")
    if "CreateHarness" not in model.operation_names or "hooks" not in model.operation_model("CreateHarness").input_shape.members:
        raise SpikeError("boto3 in this venv is too old for harness hooks: ~/.butterfly-venv/bin/pip install --upgrade boto3")
    cfg = Config(region_name=REGION, retries={"max_attempts": 8, "mode": "standard"}, read_timeout=300,
                 tcp_keepalive=True)
    cache: dict[str, object] = {}

    def client(name: str):
        if name not in cache:
            cache[name] = boto3.client(name, config=cfg)
        return cache[name]
    return client


def main(argv: list[str] | None = None, client_factory: Callable[[], Callable[[str], object]] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render")
    r.add_argument("--account-id", required=True)
    r.add_argument("--out", required=True, type=Path)
    r.add_argument("--model-id", default="MODEL_ID_SET_AT_SETUP")
    a = sub.add_parser("analyze")
    a.add_argument("--events", required=True, type=Path)
    a.add_argument("--secret", required=True)
    a.add_argument("--run-id", required=True)
    a.add_argument("--logs", type=Path, help="JSON list of the tool Lambda's log messages for the run window")
    a.add_argument("--logs-settled", action="store_true")
    a.add_argument("--direct", type=Path)
    for name in ("setup", "direct", "invoke", "teardown"):
        s = sub.add_parser(name)
        s.add_argument("--account-id", required=True)
    sub.choices["setup"].add_argument("--model-id", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "render":
            for p in render(args.account_id, args.out, args.model_id):
                print(p)
            return 0
        if args.cmd == "analyze":
            events = [json.loads(l) for l in args.events.read_text().splitlines() if l.strip()]
            counts = parse_log_lines(json.loads(args.logs.read_text()), args.run_id) if args.logs else None
            direct = json.loads(args.direct.read_text()) if args.direct else None
            res = analyze(events, args.secret, counts, args.logs_settled, direct)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0 if res["determined"] else 1
        if args.cmd in APPROVALS and os.environ.get("I_APPROVE") != APPROVALS[args.cmd]:
            raise SpikeError(f"this step is a human decision: re-run with I_APPROVE={APPROVALS[args.cmd]} (see README)")
        client = (client_factory or _boto)()
        live = Live(client)
        live.guard(args.account_id, args.cmd)
        acct = args.account_id
        if args.cmd == "setup":
            rec = live.setup(acct, args.model_id)
            print(json.dumps(scrub(rec, acct), indent=2, default=str))
            return 0
        state = load_state()
        if args.cmd != "teardown" and (state.get("account") != acct or "harness" not in state):
            raise SpikeError("no complete setup recorded for this account; run 01_setup.sh first")
        if args.cmd == "direct":
            import boto3
            creds = boto3.Session().get_credentials().get_frozen_credentials()
            res = direct_probe(state, creds)
            write_result("direct_probe.json", res, acct)
            print(json.dumps(scrub({k: res[k] for k in ("listed", "checks", "pass")}, acct), indent=2))
            for t, c in res["calls"].items():
                print(f"{c['outcome']:8} {t}")
            return 0 if res["pass"] else 1
        if args.cmd == "invoke":
            events, res = invoke_probe(live, state, client("bedrock-agentcore"))
            RESULTS.mkdir(parents=True, exist_ok=True)
            (RESULTS / "harness_events.jsonl").write_text(
                "".join(json.dumps(scrub(e, acct), sort_keys=True) + "\n" for e in events))
            write_result("harness_probe.json", res, acct)
            print(json.dumps(scrub({k: res[k] for k in ("requested", "hook_decision", "ran", "logs_settled", "control",
                                                         "hook_result", "cedar_result", "conclusion")}, acct), indent=2))
            return 0 if res["determined"] else 1
        if args.cmd == "teardown":
            rec = live.teardown(acct)
            print(json.dumps(scrub(rec, acct), indent=2))
            for g in rec["untagged_runtime_log_groups"]:
                print(f"NOTE: harness runtime log group left (untagged, not deleted): {g}")
            return 0 if rec["tagged_resources_left"] == 0 else 1
    except SpikeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
