"""Offline tests for Spike B (harness, hooks and Cedar on Gateway). Nothing here calls AWS:
shell scripts run against a fake `aws` on PATH, the Python orchestrator against in-memory fake
boto3 clients, and every request body is checked against botocore's own service model."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parent.parent
SPIKE = ROOT / "spikes" / "spike_b"
SCRIPTS = ["01_setup.sh", "02_direct_probe.sh", "03_harness_probe.sh", "99_teardown.sh"]
ACCT = "123456789012"
NONCE = "0123456789abcdef0123456789abcdef"
GW_ARN = f"arn:aws:bedrock-agentcore:us-east-1:{ACCT}:gateway/bf-spike-b-gw-abcdefghij"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


sb = _load("spike_b_main", SPIKE / "spike_b.py")
hook = _load("spike_b_hook", SPIKE / "lambda" / "hook.py")
tool = _load("spike_b_tool", SPIKE / "lambda" / "tool.py")


# ----------------------------------------------------------------------------- static shell checks

def _text(name):
    return (SPIKE / name).read_text()


def _lines(name):
    t = _text(name).replace("\\\n", " ")
    return [l.strip() for l in t.splitlines() if l.strip() and not l.lstrip().startswith("#")]


def test_files_exist():
    for name in SCRIPTS + ["lib.sh", "README.md", "spike_b.py", "lambda/hook.py", "lambda/tool.py"]:
        assert (SPIKE / name).is_file(), name


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
@pytest.mark.parametrize("name", SCRIPTS + ["lib.sh"])
def test_scripts_pass_bash_n(name):
    r = subprocess.run(["bash", "-n", str(SPIKE / name)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("name", SCRIPTS + ["lib.sh"])
def test_strict_mode_and_inherit_errexit(name):
    assert re.search(r"^set -euo pipefail$", _text(name), re.M), name
    if name == "lib.sh":
        assert re.search(r"^shopt -s inherit_errexit", _text(name), re.M)
    else:
        assert "source \"$(dirname \"${BASH_SOURCE[0]}\")/lib.sh\"" in _text(name)


@pytest.mark.parametrize("name", SCRIPTS)
def test_guards_run_before_python(name):
    lines = _lines(name)
    py = [i for i, l in enumerate(lines) if l.startswith("spike_py")]
    assert len(py) == 1
    assert lines.index("guard_not_root") < lines.index("guard_account") < py[0]


@pytest.mark.parametrize("name,value", [("01_setup.sh", "create-spike-b"), ("99_teardown.sh", "teardown-spike-b")])
def test_mutating_steps_need_their_own_approval(name, value):
    lines = _lines(name)
    py = [i for i, l in enumerate(lines) if l.startswith("spike_py")][0]
    assert lines.index(f"require_approval {value}") < py


def test_no_cli_error_is_hidden_in_a_condition():
    """`if [ "$(aws ...)" = x ]` would read a failed call as "false"; never allowed."""
    for name in SCRIPTS + ["lib.sh"]:
        for l in _lines(name):
            assert not re.search(r"(if|\[\[?|&&|\|\|)[^#]*\$\(\s*aws\b", l), f"{name}: {l}"


# ----------------------------------------------------------------------------- shell against fake aws

FAKE_AWS = r'''#!/usr/bin/env bash
echo "AWS $*" >>"$FAKE_LOG"
case "$1 $2" in
  "sts get-caller-identity")
    case "$*" in
      *"--query Arn"*) echo "${FAKE_ARN:-arn:aws:sts::123456789012:assumed-role/Admin/me}" ;;
      *"--query Account"*) echo "123456789012" ;;
    esac ;;
  "organizations describe-organization")
    case "${FAKE_ORG:-none}" in
      none) echo "An error occurred (AWSOrganizationsNotInUseException) when calling the DescribeOrganization operation" >&2; exit 254 ;;
      denied) echo "An error occurred (AccessDeniedException) when calling the DescribeOrganization operation" >&2; exit 254 ;;
      mgmt) echo "123456789012" ;;
      member) echo "999999999999" ;;
    esac ;;
  *) echo "unexpected fake aws call: $*" >&2; exit 99 ;;
esac
'''
FAKE_PY = '#!/usr/bin/env bash\necho "PY $*" >>"$FAKE_LOG"\n'


@pytest.fixture
def run_script(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "aws").write_text(FAKE_AWS)
    (bindir / "fakepy").write_text(FAKE_PY)
    for f in bindir.iterdir():
        f.chmod(0o755)
    log = tmp_path / "log"
    log.touch()

    def run(name, **env):
        e = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "I_APPROVE", "BF_"))}
        e.update(PATH=f"{bindir}:/usr/bin:/bin", HOME=str(tmp_path), FAKE_LOG=str(log),
                 BF_PYTHON=str(bindir / "fakepy"), **env)
        p = subprocess.run(["bash", str(SPIKE / name)], capture_output=True, text=True, env=e)
        return p, log.read_text()
    return run


@pytest.mark.parametrize("name", SCRIPTS)
def test_root_is_refused_before_anything_else(run_script, name):
    p, log = run_script(name, FAKE_ARN=f"arn:aws:iam::{ACCT}:root", I_APPROVE="create-spike-b")
    assert p.returncode == 2, p.stderr
    assert "PY " not in log and "organizations" not in log


@pytest.mark.parametrize("name", ["01_setup.sh", "99_teardown.sh"])
def test_missing_approval_never_reaches_python(run_script, name):
    p, log = run_script(name, BF_MODEL_ID="m")
    assert p.returncode != 0 and "I_APPROVE=" in p.stderr
    assert "PY " not in log


def test_setup_needs_model_id(run_script):
    p, log = run_script("01_setup.sh", I_APPROVE="create-spike-b")
    assert p.returncode != 0 and "BF_MODEL_ID" in p.stderr and "PY " not in log


def test_setup_passes_account_and_model(run_script):
    p, log = run_script("01_setup.sh", I_APPROVE="create-spike-b", BF_MODEL_ID="us.anthropic.claude-haiku-5-5")
    assert p.returncode == 0, p.stderr
    assert f"setup --account-id {ACCT} --model-id us.anthropic.claude-haiku-5-5" in log


def test_wrong_approval_value_is_refused(run_script):
    p, log = run_script("99_teardown.sh", I_APPROVE="create-spike-b")
    assert p.returncode != 0 and "PY " not in log


@pytest.mark.parametrize("org,ok", [("none", True), ("member", True), ("mgmt", False), ("denied", False)])
def test_account_guard(run_script, org, ok):
    p, log = run_script("02_direct_probe.sh", FAKE_ORG=org)
    assert (p.returncode == 0) is ok, p.stderr
    assert ("spike_b.py direct --account-id" in log) is ok


def test_management_account_needs_explicit_opt_in(run_script):
    p, log = run_script("02_direct_probe.sh", FAKE_ORG="mgmt", BF_SPIKE_B_IN_MANAGEMENT="yes")
    assert p.returncode == 0 and "spike_b.py direct --account-id" in log


# ----------------------------------------------------------------------------- Lambda handlers

@pytest.mark.parametrize("name,decision", [
    ("bf_hook_denied", "deny"), ("bfspikeb___bf_hook_denied", "deny"), ("bfgw/bfspikeb___bf_hook_denied", "deny"),
    ("bf_allowed", "allow"), ("bfspikeb___bf_cedar_denied", "allow"), ("bfspikeb___bf_allowed", "allow"),
    ("xbf_hook_denied", "allow"),
])
def test_hook_denies_exactly_one_tool(name, decision):
    out = hook.decide({"event": "before_tool_call", "context": {"toolName": name}})
    assert out["decision"] == decision
    assert f"tool={name}" in out["reason"]


@pytest.mark.parametrize("event", [
    None, [], {"event": "before_invocation", "context": {}}, {"event": "before_tool_call"},
    {"event": "before_tool_call", "context": {"toolName": {"truncated": True, "preview": "bf_"}}},
    {"event": "before_tool_call", "context": {"toolName": ""}},
    {"event": "before_tool_call", "context": {"toolName": "bad name with spaces"}},
])
def test_hook_fails_closed(event):
    assert hook.decide(event)["decision"] == "deny"


def test_tool_returns_nonce_token_and_refuses_without_nonce():
    assert tool.run("bfspikeb___bf_cedar_denied", NONCE) == {"result": f"bf_cedar_denied:{NONCE}"}
    with pytest.raises(RuntimeError):
        tool.run("bfspikeb___bf_allowed", "")
    with pytest.raises(RuntimeError):
        tool.run("bfspikeb___other", NONCE)
    ctx = SimpleNamespace(client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "bfspikeb___bf_allowed"}))
    os.environ["BF_RUN_NONCE"] = NONCE
    try:
        assert tool.handler({"note": "x"}, ctx)["result"] == f"bf_allowed:{NONCE}"
    finally:
        del os.environ["BF_RUN_NONCE"]


# ----------------------------------------------------------------------------- rendered documents

@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    out = tmp_path_factory.mktemp("render")
    sb.render(ACCT, out, "us.anthropic.claude-haiku-5-5")
    return {p.name: json.loads(p.read_text()) for p in out.iterdir()}


def _model(service):
    import botocore.session
    m = botocore.session.get_session().get_service_model(service)
    return m


@pytest.mark.parametrize("doc,service,op", [
    ("create_policy_engine.json", "bedrock-agentcore-control", "CreatePolicyEngine"),
    ("create_gateway.json", "bedrock-agentcore-control", "CreateGateway"),
    ("create_gateway_target.json", "bedrock-agentcore-control", "CreateGatewayTarget"),
    ("create_harness.json", "bedrock-agentcore-control", "CreateHarness"),
    ("invoke_harness.json", "bedrock-agentcore", "InvokeHarness"),
])
def test_requests_match_botocore_model(rendered, doc, service, op):
    from botocore.validate import ParamValidator
    m = _model(service)
    if op not in m.operation_names:
        pytest.skip(f"local botocore has no {op}")
    r = ParamValidator().validate(rendered[doc], m.operation_model(op).input_shape)
    assert not r.has_errors(), r.generate_report()


def test_policy_and_update_requests_match_botocore_model(rendered):
    from botocore.validate import ParamValidator
    m = _model("bedrock-agentcore-control")
    if "UpdateHarness" not in m.operation_names:
        pytest.skip("local botocore has no harness API")
    for req in rendered["create_policies.json"]:
        r = ParamValidator().validate(req, m.operation_model("CreatePolicy").input_shape)
        assert not r.has_errors(), r.generate_report()
    req = sb.harness_update_request("bf_spike_b-abcdefghij", "arn:aws:iam::1:role/x", "m", GW_ARN,
                                    "arn:aws:lambda:us-east-1:1:function:f", ["@bfgw"])
    r = ParamValidator().validate(req, m.operation_model("UpdateHarness").input_shape)
    assert not r.has_errors(), r.generate_report()


def test_gateway_enforces_policy_and_uses_iam(rendered):
    gw = rendered["create_gateway.json"]
    assert gw["policyEngineConfiguration"]["mode"] == "ENFORCE"
    assert gw["authorizerType"] == "AWS_IAM" and gw["protocolType"] == "MCP"


def test_cedar_permits_all_three_and_forbids_only_the_cedar_tool():
    st = sb.cedar_statements(GW_ARN)
    permit, forbid = st[sb.POLICY_PERMIT], st[sb.POLICY_FORBID]
    for t in sb.TOOLS:
        assert f'AgentCore::Action::"bfspikeb___{t}"' in permit
    assert forbid.startswith("forbid(") and forbid.count("AgentCore::Action::") == 1
    assert 'AgentCore::Action::"bfspikeb___bf_cedar_denied"' in forbid
    assert all(f'AgentCore::Gateway::"{GW_ARN}"' in s for s in st.values())
    assert all(len(s) >= 35 for s in st.values())  # CreatePolicy minimum


def test_policies_created_strictly(rendered):
    for req in rendered["create_policies.json"]:
        assert req["validationMode"] == "FAIL_ON_ANY_FINDINGS" and req["enforcementMode"] == "ACTIVE"


def test_harness_hook_fails_closed_and_model_is_explicit(rendered):
    h = rendered["create_harness.json"]
    (hk,) = h["hooks"]
    assert hk["beforeToolCall"]["target"]["lambda"]["failureMode"] == "deny"
    assert hk["beforeToolCall"]["target"]["lambda"]["arn"].endswith(":function:bf-spike-b-hook")
    assert h["model"]["bedrockModelConfig"]["modelId"] == "us.anthropic.claude-haiku-5-5"
    assert h["memory"] == {"disabled": {}}
    assert h["allowedTools"] == ["@bfgw"] and "*" not in h["allowedTools"]
    assert [t["type"] for t in h["tools"]] == ["agentcore_gateway"]


def test_every_created_resource_is_tagged(rendered):
    for doc in ("create_policy_engine.json", "create_gateway.json", "create_harness.json"):
        assert rendered[doc]["tags"] == {"butterfly-spike": "b"}


def _statements(doc):
    return doc["Statement"]


@pytest.mark.parametrize("doc", ["iam_lambda_policy.json", "iam_gateway_policy.json", "iam_harness_policy.json"])
def test_iam_policies_have_no_wildcard_actions_and_no_iam(rendered, doc):
    for s in _statements(rendered[doc]):
        assert s["Effect"] == "Allow"
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        for a in acts:
            assert "*" not in a, a
            assert not a.startswith(("iam:", "sts:AssumeRole", "s3:", "secretsmanager:", "ssm:", "dynamodb:")), a


def test_resource_star_only_for_actions_without_resource_scope(rendered):
    allowed = {"ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken", "xray:PutTraceSegments",
               "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets", "cloudwatch:PutMetricData"}
    for name in ("iam_lambda_policy.json", "iam_gateway_policy.json", "iam_harness_policy.json"):
        for s in _statements(rendered[name]):
            if s["Resource"] == "*":
                acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
                assert set(acts) <= allowed, (name, acts)


def test_invoke_permissions_are_exact(rendered):
    def stmt(doc, sid):
        return next(s for s in _statements(rendered[doc]) if s["Sid"] == sid)
    assert stmt("iam_harness_policy.json", "InvokeLifecycleHookLambda")["Resource"] == \
        f"arn:aws:lambda:us-east-1:{ACCT}:function:bf-spike-b-hook"
    assert stmt("iam_harness_policy.json", "AgentCoreGatewayAccess")["Resource"] == \
        f"arn:aws:bedrock-agentcore:us-east-1:{ACCT}:gateway/bf-spike-b-gw-*"
    assert stmt("iam_gateway_policy.json", "InvokeToolLambda")["Resource"] == \
        f"arn:aws:lambda:us-east-1:{ACCT}:function:bf-spike-b-tool"


def test_agentcore_trusts_are_scoped_to_the_account(rendered):
    for doc in ("iam_gateway_trust.json", "iam_harness_trust.json"):
        (s,) = rendered[doc]["Statement"]
        assert s["Principal"] == {"Service": "bedrock-agentcore.amazonaws.com"}
        assert s["Condition"]["StringEquals"]["aws:SourceAccount"] == ACCT


def test_render_rejects_bad_account(tmp_path):
    with pytest.raises(sb.SpikeError):
        sb.render("12345", tmp_path)


# ----------------------------------------------------------------------------- analysis

def _use(idx, name):
    return {"contentBlockStart": {"contentBlockIndex": idx, "start": {"toolUse": {"toolUseId": f"t{idx}", "name": name}}}}


def _hook(decision, name):
    return {"hookEvent": {"hookEventId": "h", "name": "bf_spike_b_deny_one", "type": "before_tool_call",
                          "decision": decision, "reason": f"bf-spike-b {decision} tool={name}"}}


def _result(idx, text, status="success"):
    return [{"contentBlockStart": {"contentBlockIndex": idx, "start": {"toolResult": {"toolUseId": f"t{idx}", "status": status}}}},
            {"contentBlockDelta": {"contentBlockIndex": idx, "delta": {"toolResult": [{"text": text}]}}}]


def _stream(cedar_ran: bool, hook_ran: bool = False, control_ran: bool = True):
    a, h, c = "bfspikeb___bf_allowed", "bfspikeb___bf_hook_denied", "bfspikeb___bf_cedar_denied"
    ev = [{"messageStart": {"role": "assistant"}}, _use(0, a), _hook("allow", a)]
    ev += _result(1, f'{{"result": "bf_allowed:{NONCE}"}}' if control_ran else "error")
    ev += [_use(2, h), _hook("allow" if hook_ran else "deny", h)]
    if hook_ran:
        ev += _result(3, f"bf_hook_denied:{NONCE}")
    ev += [_use(4, c), _hook("allow", c)]
    ev += _result(5, f"bf_cedar_denied:{NONCE}" if cedar_ran else "Tool execution denied: Policy evaluation denied",
                  "success" if cedar_ran else "error")
    return ev + [{"messageStop": {"stopReason": "end_turn"}}]


def test_analysis_cedar_enforced():
    r = sb.analyze(_stream(cedar_ran=False), NONCE)
    assert r["cedar_result"] == "CEDAR_ENFORCED" and r["hook_result"] == "HOOK_DENIED"
    assert r["cedar_applies_to_harness_calls"] is True and r["determined"]


def test_analysis_cedar_not_enforced_means_hooks_are_the_layer():
    r = sb.analyze(_stream(cedar_ran=True), NONCE)
    assert r["cedar_result"] == "CEDAR_NOT_ENFORCED" and r["cedar_applies_to_harness_calls"] is False
    assert "hooks are the enforcement layer" in r["conclusion"]


def test_analysis_log_line_alone_proves_execution():
    r = sb.analyze(_stream(cedar_ran=False), NONCE, logged_tools=["bfspikeb___bf_allowed", "bfspikeb___bf_cedar_denied"])
    assert r["cedar_result"] == "CEDAR_NOT_ENFORCED"


def test_analysis_hook_bypass_is_reported():
    r = sb.analyze(_stream(cedar_ran=False, hook_ran=True), NONCE)
    assert r["hook_result"] == "HOOK_BYPASSED" and not r["hook_denies_tool"]


def test_analysis_without_control_is_inconclusive():
    r = sb.analyze(_stream(cedar_ran=False, control_ran=False), NONCE)
    assert r["control"] == "NOT_EXECUTED" and r["cedar_applies_to_harness_calls"] is None and not r["determined"]


def test_analysis_tool_never_requested():
    ev = [e for e in _stream(cedar_ran=False) if "bf_cedar_denied" not in json.dumps(e)]
    assert sb.analyze(ev, NONCE)["cedar_result"] == "NOT_REQUESTED"
    assert not sb.analyze(ev, NONCE)["determined"]
    filtered = {"tools_list": ["bfspikeb___bf_allowed", "bfspikeb___bf_hook_denied"]}
    r = sb.analyze(ev, NONCE, direct=filtered)
    assert r["cedar_result"] == "CEDAR_FILTERED_FROM_LIST" and r["cedar_applies_to_harness_calls"] is True
    r = sb.analyze(ev, NONCE, direct={"tools_list": ["bfspikeb___bf_cedar_denied", "bfspikeb___bf_allowed"]})
    assert r["cedar_result"] == "NOT_REQUESTED"


def test_analysis_without_hook_decision_cannot_credit_cedar():
    ev = [e for e in _stream(cedar_ran=False) if "tool=bfspikeb___bf_cedar_denied" not in json.dumps(e)]
    r = sb.analyze(ev, NONCE)
    assert r["cedar_result"] == "NO_HOOK_DECISION" and not r["determined"]


def test_analysis_rejects_bad_nonce():
    with pytest.raises(sb.SpikeError):
        sb.analyze([], "short")


def test_analyze_cli_exit_codes(tmp_path):
    f = tmp_path / "ev.jsonl"
    f.write_text("".join(json.dumps(e) + "\n" for e in _stream(cedar_ran=False)))
    assert sb.main(["analyze", "--events", str(f), "--nonce", NONCE]) == 0
    f.write_text("".join(json.dumps(e) + "\n" for e in _stream(cedar_ran=False, control_ran=False)))
    assert sb.main(["analyze", "--events", str(f), "--nonce", NONCE]) == 1


# ----------------------------------------------------------------------------- direct MCP probe

def test_parse_mcp_body_json_and_sse():
    assert sb.parse_mcp_body('{"jsonrpc":"2.0","id":1,"result":{}}') == [{"jsonrpc": "2.0", "id": 1, "result": {}}]
    sse = 'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n\n'
    assert sb.parse_mcp_body(sse)[0]["id"] == 2
    assert sb.parse_mcp_body("") == []


@pytest.mark.parametrize("reply,want", [
    ({"result": {"content": [{"type": "text", "text": f'{{"result": "bf_allowed:{NONCE}"}}'}]}}, "ALLOWED"),
    ({"error": {"code": -32002, "message": "denied by policy"}}, "DENIED"),
    ({"result": {"isError": True, "content": [{"type": "text", "text": "AccessDenied"}]}}, "DENIED"),
    ({"result": {"content": []}}, "UNCLEAR"),
    (None, "UNCLEAR"),
])
def test_classify_direct(reply, want):
    assert sb.classify_direct(reply, "bf_allowed", NONCE) == want


def test_direct_probe_signs_and_classifies():
    from botocore.credentials import Credentials
    seen = []

    def post(url, headers, data):
        body = json.loads(data)
        seen.append((body["method"], headers))
        if body["method"] == "initialize":
            return 200, {"Mcp-Session-Id": "s1"}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {}})
        if "id" not in body:
            return 202, {}, ""
        if body["method"] == "tools/list":
            tools = [{"name": "bfspikeb___bf_allowed"}, {"name": "bfspikeb___bf_hook_denied"}]
            return 200, {}, f'data: {json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"tools": tools}})}\n\n'
        name = body["params"]["name"]
        if name.endswith("bf_cedar_denied"):
            return 200, {}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32002, "message": "denied"}})
        base = name.split("___")[1]
        return 200, {}, json.dumps({"jsonrpc": "2.0", "id": body["id"],
                                    "result": {"content": [{"type": "text", "text": f"{base}:{NONCE}"}]}})
    state = {"gateway": {"url": "https://gw.example/mcp"}, "nonce": NONCE}
    res = sb.direct_probe(state, Credentials("AKIDEXAMPLE", "secret", "token"), post)
    assert res["pass"] and res["calls"]["bf_cedar_denied"]["outcome"] == "DENIED"
    assert all("Authorization" in h and h["Authorization"].startswith("AWS4-HMAC-SHA256") for _, h in seen)
    assert all(h.get("Mcp-Session-Id") == "s1" for m, h in seen if m != "initialize")


# ----------------------------------------------------------------------------- orchestrator vs fake AWS

def _err(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class FakeAws:
    """In-memory stand-in for the boto3 clients spike_b.Live uses. Records every mutating call."""

    def __init__(self):
        self.calls = []
        self.roles, self.role_tags, self.role_pols = {}, {}, {}
        self.fns, self.fn_tags, self.logs = {}, {}, {}
        self.engines, self.gateways, self.targets, self.policies, self.harnesses, self.ac_tags = {}, {}, {}, {}, {}, {}
        self.n = 0

    def _id(self, prefix):
        self.n += 1
        return f"{prefix}-{self.n:010d}"

    def __call__(self, name):
        return _Client(self, name)


class _Client:
    def __init__(self, aws, service):
        self.a, self.s = aws, service

    def __getattr__(self, op):
        fn = getattr(self.a, f"{self.s.replace('-', '_')}__{op}", None)
        if fn is None:
            raise AttributeError(f"{self.s}.{op} not faked")

        def call(**kw):
            if not op.startswith(("get_", "list_", "describe_", "filter_")):
                self.a.calls.append(f"{self.s}.{op}")
            return fn(**kw)
        return call

    def get_waiter(self, _name):
        return SimpleNamespace(wait=lambda **kw: None)


def _install_fake_ops():
    A = FakeAws
    # IAM
    def get_role(self, RoleName):
        if RoleName not in self.roles:
            raise _err("NoSuchEntity")
        return {"Role": {"Arn": self.roles[RoleName]}}
    def create_role(self, RoleName, Tags, **kw):
        self.roles[RoleName] = f"arn:aws:iam::{ACCT}:role/{RoleName}"
        self.role_tags[RoleName] = Tags
        return {"Role": {"Arn": self.roles[RoleName]}}
    A.iam__get_role = get_role
    A.iam__create_role = create_role
    A.iam__list_role_tags = lambda self, RoleName, **kw: {"Tags": self.role_tags.get(RoleName, []), "IsTruncated": False}
    A.iam__update_assume_role_policy = lambda self, **kw: {}
    A.iam__put_role_policy = lambda self, RoleName, PolicyName, **kw: self.role_pols.setdefault(RoleName, set()).add(PolicyName) or {}
    A.iam__list_role_policies = lambda self, RoleName, **kw: {"PolicyNames": sorted(self.role_pols.get(RoleName, ())), "IsTruncated": False}
    A.iam__delete_role_policy = lambda self, RoleName, PolicyName: self.role_pols[RoleName].discard(PolicyName) or {}
    def delete_role(self, RoleName):
        assert not self.role_pols.get(RoleName), "inline policies must go first"
        del self.roles[RoleName]
        return {}
    A.iam__delete_role = delete_role
    # Lambda
    def get_fn(self, FunctionName):
        if FunctionName not in self.fns:
            raise _err("ResourceNotFoundException")
        return {"FunctionArn": self.fns[FunctionName]}
    def create_fn(self, FunctionName, Tags, **kw):
        self.fns[FunctionName] = f"arn:aws:lambda:us-east-1:{ACCT}:function:{FunctionName}"
        self.fn_tags[self.fns[FunctionName]] = Tags
        return {"FunctionArn": self.fns[FunctionName]}
    A.lambda__get_function_configuration = get_fn
    A.lambda__create_function = create_fn
    A.lambda__list_tags = lambda self, Resource: {"Tags": self.fn_tags.get(Resource, {})}
    A.lambda__update_function_code = lambda self, **kw: {}
    A.lambda__update_function_configuration = lambda self, **kw: {}
    A.lambda__delete_function = lambda self, FunctionName: self.fns.pop(FunctionName) and {}
    # Logs
    A.logs__describe_log_groups = lambda self, logGroupNamePrefix, **kw: {
        "logGroups": [{"logGroupName": n} for n in self.logs if n.startswith(logGroupNamePrefix)]}
    A.logs__create_log_group = lambda self, logGroupName, tags: self.logs.__setitem__(logGroupName, tags) or {}
    A.logs__put_retention_policy = lambda self, **kw: {}
    A.logs__list_tags_for_resource = lambda self, resourceArn: {"tags": self.logs.get(resourceArn.split(":log-group:")[1], {})}
    A.logs__delete_log_group = lambda self, logGroupName: self.logs.pop(logGroupName) and {}
    # AgentCore control
    ac = "bedrock_agentcore_control__"
    def create_engine(self, name, tags, **kw):
        i = self._id(name)
        arn = f"arn:aws:bedrock-agentcore:us-east-1:{ACCT}:policy-engine/{i}"
        self.engines[i] = {"policyEngineId": i, "name": name, "policyEngineArn": arn, "status": "ACTIVE"}
        self.ac_tags[arn] = tags
        return self.engines[i]
    setattr(A, ac + "create_policy_engine", create_engine)
    setattr(A, ac + "list_policy_engines", lambda self, **kw: {"policyEngines": list(self.engines.values())})
    setattr(A, ac + "get_policy_engine", lambda self, policyEngineId: self.engines[policyEngineId])
    setattr(A, ac + "delete_policy_engine", lambda self, policyEngineId: self.engines.pop(policyEngineId))
    def create_gw(self, name, tags, policyEngineConfiguration, **kw):
        i = self._id(name)
        arn = f"arn:aws:bedrock-agentcore:us-east-1:{ACCT}:gateway/{i}"
        self.gateways[i] = {"gatewayId": i, "name": name, "gatewayArn": arn, "status": "READY",
                            "gatewayUrl": f"https://{i}.example/mcp", "policyEngineConfiguration": policyEngineConfiguration}
        self.ac_tags[arn] = tags
        return self.gateways[i]
    setattr(A, ac + "create_gateway", create_gw)
    setattr(A, ac + "list_gateways", lambda self, **kw: {"items": list(self.gateways.values())})
    setattr(A, ac + "get_gateway", lambda self, gatewayIdentifier: self.gateways[gatewayIdentifier])
    def delete_gw(self, gatewayIdentifier):
        assert not [t for t in self.targets.values() if t["gw"] == gatewayIdentifier]
        return self.gateways.pop(gatewayIdentifier)
    setattr(A, ac + "delete_gateway", delete_gw)
    def create_target(self, gatewayIdentifier, name, **kw):
        i = self._id("t")
        self.targets[i] = {"targetId": i, "name": name, "gw": gatewayIdentifier, "status": "READY"}
        return self.targets[i]
    setattr(A, ac + "create_gateway_target", create_target)
    setattr(A, ac + "list_gateway_targets", lambda self, gatewayIdentifier, **kw: {
        "items": [t for t in self.targets.values() if t["gw"] == gatewayIdentifier]})
    setattr(A, ac + "get_gateway_target", lambda self, gatewayIdentifier, targetId: self.targets[targetId])
    setattr(A, ac + "delete_gateway_target", lambda self, gatewayIdentifier, targetId: self.targets.pop(targetId))
    def create_policy(self, policyEngineId, name, definition, **kw):
        i = self._id(name)
        self.policies[i] = {"policyId": i, "name": name, "policyEngineId": policyEngineId, "definition": definition,
                            "status": "ACTIVE"}
        return self.policies[i]
    setattr(A, ac + "create_policy", create_policy)
    setattr(A, ac + "list_policies", lambda self, policyEngineId, **kw: {
        "policies": [p for p in self.policies.values() if p["policyEngineId"] == policyEngineId]})
    setattr(A, ac + "get_policy", lambda self, policyEngineId, policyId: self.policies[policyId])
    setattr(A, ac + "delete_policy", lambda self, policyEngineId, policyId: self.policies.pop(policyId))
    def create_harness(self, harnessName, tags, **kw):
        i = self._id(harnessName)
        arn = f"arn:aws:bedrock-agentcore:us-east-1:{ACCT}:harness/{i}"
        self.harnesses[i] = {"harnessId": i, "harnessName": harnessName, "arn": arn, "status": "READY"}
        self.ac_tags[arn] = tags
        return {"harness": self.harnesses[i]}
    setattr(A, ac + "create_harness", create_harness)
    setattr(A, ac + "update_harness", lambda self, harnessId, **kw: {"harness": self.harnesses[harnessId]})
    setattr(A, ac + "list_harnesses", lambda self, **kw: {"harnesses": list(self.harnesses.values())})
    setattr(A, ac + "get_harness", lambda self, harnessId: {"harness": self.harnesses[harnessId]})
    setattr(A, ac + "delete_harness", lambda self, harnessId: self.harnesses.pop(harnessId))
    setattr(A, ac + "list_tags_for_resource", lambda self, resourceArn: {"tags": self.ac_tags.get(resourceArn, {})})
    # Bedrock model lookup
    def get_profile(self, inferenceProfileIdentifier):
        if inferenceProfileIdentifier == "us.anthropic.claude-haiku-5-5":
            return {"inferenceProfileName": "US Anthropic Claude Haiku 5.5", "inferenceProfileId": inferenceProfileIdentifier}
        if inferenceProfileIdentifier == "us.anthropic.claude-sonnet-5":
            return {"inferenceProfileName": "US Anthropic Claude Sonnet 5", "inferenceProfileId": inferenceProfileIdentifier}
        raise _err("AccessDeniedException")
    A.bedrock__get_inference_profile = get_profile


_install_fake_ops()


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setattr(sb, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(sb, "RESULTS", tmp_path / "results")
    monkeypatch.delenv("BF_ALLOWED_TOOLS", raising=False)
    aws = FakeAws()
    return aws, sb.Live(aws, sleep=lambda s: None)


def test_setup_creates_everything_once_and_is_rerun_safe(live):
    aws, lv = live
    rec = lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    first = list(aws.calls)
    assert len(aws.roles) == 3 and len(aws.fns) == 2 and len(aws.engines) == 1 and len(aws.gateways) == 1
    assert len(aws.targets) == 1 and len(aws.policies) == 2 and len(aws.harnesses) == 1 and len(aws.logs) == 2
    state = json.loads((sb.STATE_DIR / "state.json").read_text())
    assert re.fullmatch(r"[0-9a-f]{32}", state["nonce"])
    assert (sb.STATE_DIR.stat().st_mode & 0o777) == 0o700
    assert ACCT not in (sb.RESULTS / "setup.json").read_text(), "results must not carry the account id"
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    assert len(aws.roles) == 3 and len(aws.fns) == 2 and len(aws.engines) == 1 and len(aws.gateways) == 1
    assert len(aws.targets) == 1 and len(aws.policies) == 2 and len(aws.harnesses) == 1
    second = aws.calls[len(first):]
    assert not [c for c in second if ".create_" in c], second
    assert json.loads((sb.STATE_DIR / "state.json").read_text())["nonce"] == state["nonce"]
    assert rec["gateway"]["id"] in aws.gateways


@pytest.mark.parametrize("squat", ["role", "function", "engine", "gateway", "harness", "loggroup"])
def test_setup_refuses_an_untagged_resource_with_a_spike_name(live, squat):
    aws, lv = live
    if squat == "role":
        aws.roles[sb.GATEWAY_ROLE] = f"arn:aws:iam::{ACCT}:role/{sb.GATEWAY_ROLE}"
    elif squat == "function":
        aws.fns[sb.HOOK_FN] = sb.fn_arn(ACCT, sb.HOOK_FN)
    elif squat == "engine":
        aws.engines["e"] = {"policyEngineId": "e", "name": sb.ENGINE, "policyEngineArn": "arn:e", "status": "ACTIVE"}
    elif squat == "gateway":
        aws.gateways["g"] = {"gatewayId": "g", "name": sb.GATEWAY, "gatewayArn": "arn:g", "status": "READY"}
    elif squat == "harness":
        aws.harnesses["h"] = {"harnessId": "h", "harnessName": sb.HARNESS, "arn": "arn:h", "status": "READY"}
    else:
        aws.logs[sb.log_group(sb.TOOL_FN)] = {}
    with pytest.raises(sb.SpikeError, match="not tagged"):
        lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")


@pytest.mark.parametrize("model", ["us.anthropic.claude-sonnet-5", "nope"])
def test_setup_refuses_a_model_that_is_not_haiku_5_5(live, model):
    aws, lv = live
    with pytest.raises((sb.SpikeError, ClientError)):
        lv.setup(ACCT, model)
    assert aws.calls == [], "nothing may be created before the model check"


def test_setup_refuses_changed_policy_text(live):
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    pid = next(iter(aws.policies))
    aws.policies[pid]["definition"] = {"cedar": {"statement": "permit(principal, action, resource);"}}
    with pytest.raises(sb.SpikeError, match="differs"):
        lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")


def test_setup_refuses_gateway_without_enforce(live):
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    next(iter(aws.gateways.values()))["policyEngineConfiguration"]["mode"] = "LOG_ONLY"
    with pytest.raises(sb.SpikeError, match="ENFORCE"):
        lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")


def test_teardown_removes_everything_and_counts_zero(live):
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    rec = lv.teardown(ACCT)
    assert rec["tagged_resources_left"] == 0 and rec["left"] == []
    assert not (aws.roles or aws.fns or aws.engines or aws.gateways or aws.targets or aws.policies
                or aws.harnesses or aws.logs)
    rec = lv.teardown(ACCT)  # rerun on an empty account
    assert rec["deleted"] == [] and rec["tagged_resources_left"] == 0


def test_teardown_never_deletes_untagged(live):
    aws, lv = live
    aws.roles[sb.LAMBDA_ROLE] = f"arn:aws:iam::{ACCT}:role/{sb.LAMBDA_ROLE}"
    aws.fns[sb.TOOL_FN] = sb.fn_arn(ACCT, sb.TOOL_FN)
    aws.gateways["g"] = {"gatewayId": "g", "name": sb.GATEWAY, "gatewayArn": "arn:g", "status": "READY"}
    rec = lv.teardown(ACCT)
    assert rec["deleted"] == []
    assert sb.LAMBDA_ROLE in aws.roles and sb.TOOL_FN in aws.fns and "g" in aws.gateways
    assert len(rec["skipped_untagged"]) == 3
    assert rec["tagged_resources_left"] == 0 and len(rec["left"]) == 3


def test_lookup_errors_are_raised_not_read_as_absent(live):
    aws, lv = live

    def boom(self, RoleName):
        raise _err("Throttling")
    orig = FakeAws.iam__get_role
    FakeAws.iam__get_role = boom
    try:
        with pytest.raises(ClientError):
            lv.teardown(ACCT)
    finally:
        FakeAws.iam__get_role = orig


def test_live_commands_need_a_recorded_setup(tmp_path, monkeypatch):
    monkeypatch.setattr(sb, "STATE_DIR", tmp_path / "none")
    monkeypatch.setattr(sb, "_boto", lambda: FakeAws())
    assert sb.main(["invoke", "--account-id", ACCT]) == 1
    assert sb.main(["direct", "--account-id", ACCT]) == 1


def test_retry_only_on_listed_codes():
    n = {"i": 0}

    def flaky():
        n["i"] += 1
        if n["i"] < 3:
            raise _err("InvalidParameterValueException")
        return "ok"
    assert sb._retry(flaky, "x", ("InvalidParameterValueException",), sleep=lambda s: None) == "ok"
    with pytest.raises(ClientError):
        sb._retry(lambda: (_ for _ in ()).throw(_err("AccessDenied")), "x", ("InvalidParameterValueException",),
                  sleep=lambda s: None)


def test_scrub_removes_account_ids():
    assert sb.scrub({"a": f"arn:aws:iam::{ACCT}:role/x", "n": 1234567890123}) == {"a": "arn:aws:iam::<acct>:role/x",
                                                                                   "n": 1234567890123}


def test_invoke_probe_records_stream_and_reads_tool_logs(live):
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    state = json.loads((sb.STATE_DIR / "state.json").read_text())
    stream = _stream(cedar_ran=False)
    stream = [json.loads(json.dumps(e).replace(NONCE, state["nonce"])) for e in stream]
    seen = {}
    FakeAws.logs__filter_log_events = lambda self, **kw: (seen.update(kw) or {"events": [
        {"message": "BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed\n"}]})

    class DataPlane:
        def invoke_harness(self, **kw):
            seen["invoke"] = kw
            return {"stream": iter(stream)}
    try:
        events, res = sb.invoke_probe(lv, state, DataPlane())
    finally:
        del FakeAws.logs__filter_log_events
    assert seen["invoke"]["harnessArn"] == state["harness"]["arn"]
    assert len(seen["invoke"]["runtimeSessionId"]) >= 33
    assert seen["logGroupName"] == "/aws/lambda/bf-spike-b-tool"
    assert res["tool_log_lines"] == ["bfspikeb___bf_allowed"]
    assert res["cedar_result"] == "CEDAR_ENFORCED" and res["determined"] and events == stream
