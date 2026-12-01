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
SECRET = "0123456789abcdef" * 4
RUN = "harness-0011223344556677"
PROFILE_ARN = f"arn:aws:bedrock:us-east-1:{ACCT}:inference-profile/us.anthropic.claude-haiku-5-5"
HAIKU_MODEL_ARNS = [f"arn:aws:bedrock:{r}::foundation-model/anthropic.claude-haiku-5-5-v1:0"
                    for r in ("us-east-1", "us-east-2", "us-west-2")]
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


def test_tool_returns_a_per_tool_token_and_refuses_without_secret():
    out = tool.run("bfspikeb___bf_cedar_denied", SECRET)
    assert out == {"result": f"bf_cedar_denied:{sb.tool_token(SECRET, 'bf_cedar_denied')}"}
    # Review item 2: one tool's token never equals another's, and the Lambda and the analyser agree.
    toks = {t: tool.token(SECRET, t) for t in sb.TOOLS}
    assert len(set(toks.values())) == 3 and all(toks[t] == sb.tool_token(SECRET, t) for t in sb.TOOLS)
    for bad in ("", "0" * 32, "g" * 64):
        with pytest.raises(RuntimeError):
            tool.run("bfspikeb___bf_allowed", bad)
    with pytest.raises(RuntimeError):
        tool.run("bfspikeb___other", SECRET)
    ctx = SimpleNamespace(client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "bfspikeb___bf_allowed"}))
    os.environ["BF_TOKEN_SECRET"] = SECRET
    try:
        assert tool.handler({"note": RUN}, ctx)["result"] == f"bf_allowed:{toks['bf_allowed']}"
    finally:
        del os.environ["BF_TOKEN_SECRET"]


def test_tool_log_line_carries_the_run_id_and_cannot_be_forged_by_the_note():
    """Review item 7: log lines are scoped to a run; a note cannot inject a second line."""
    assert tool.log_line("bfspikeb___bf_allowed", RUN) == f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed run={RUN}"
    forged = tool.log_line("bfspikeb___bf_allowed", f"x\nBF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_cedar_denied run={RUN}")
    assert "\n" not in forged and forged.endswith("run=invalid")
    assert sb.parse_log_lines([forged], RUN) == {t: 0 for t in sb.TOOLS}
    assert tool.log_line("bad name", None).endswith("tool=invalid run=invalid")


# ----------------------------------------------------------------------------- rendered documents

@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    out = tmp_path_factory.mktemp("render")
    sb.render(ACCT, out, "us.anthropic.claude-haiku-5-5", [PROFILE_ARN] + HAIKU_MODEL_ARNS)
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


def test_policies_skip_findings_that_are_the_point_of_the_spike(rendered):
    """Live 2026-12-01 UTC: CreatePolicy with FAIL_ON_ANY_FINDINGS refused the forbid as 'Overly
    Restrictive' (it denies one tool for every caller, which is exactly the spike's test). AgentCore
    documents IGNORE_ALL_FINDINGS for an intended full deny. Both spike policies are deliberate
    (one permit of three tools, one forbid of one tool) and stay ACTIVE (enforced)."""
    reqs = rendered["create_policies.json"]
    assert len(reqs) == 2
    for req in reqs:
        assert req["validationMode"] == "IGNORE_ALL_FINDINGS" and req["enforcementMode"] == "ACTIVE"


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

TOK = {t: sb.tool_token(SECRET, t) for t in sb.TOOLS}
LOG_ALL = {"bf_allowed": 1, "bf_hook_denied": 0, "bf_cedar_denied": 0}


def _use(idx, name):
    return {"contentBlockStart": {"contentBlockIndex": idx, "start": {"toolUse": {"toolUseId": f"t{idx}", "name": name}}}}


def _hook(decision, name):
    return {"hookEvent": {"hookEventId": "h", "name": "bf_spike_b_deny_one", "type": "before_tool_call",
                          "decision": decision, "reason": f"bf-spike-b {decision} tool={name}"}}


def _result(use_idx, idx, text, status="success"):
    return [{"contentBlockStart": {"contentBlockIndex": idx, "start": {"toolResult": {"toolUseId": f"t{use_idx}", "status": status}}}},
            {"contentBlockDelta": {"contentBlockIndex": idx, "delta": {"toolResult": [{"text": text}]}}},
            {"contentBlockStop": {"contentBlockIndex": idx}}]


def _model_text(idx, text):
    return [{"contentBlockDelta": {"contentBlockIndex": idx, "delta": {"text": text}}}]


def _stream(cedar_ran: bool, hook_ran: bool = False, control_ran: bool = True, cedar_error: bool = True):
    a, h, c = "bfspikeb___bf_allowed", "bfspikeb___bf_hook_denied", "bfspikeb___bf_cedar_denied"
    ev = [{"messageStart": {"role": "assistant"}}, _use(0, a), _hook("allow", a)]
    ev += _result(0, 1, f'{{"result": "bf_allowed:{TOK["bf_allowed"]}"}}' if control_ran else "error", 
                  "success" if control_ran else "error")
    ev += [_use(2, h), _hook("allow" if hook_ran else "deny", h)]
    if hook_ran:
        ev += _result(2, 3, f"bf_hook_denied:{TOK['bf_hook_denied']}")
    ev += [_use(4, c), _hook("allow", c)]
    if cedar_ran:
        ev += _result(4, 5, f"bf_cedar_denied:{TOK['bf_cedar_denied']}")
    elif cedar_error:
        ev += _result(4, 5, "Tool execution denied: Policy evaluation denied", "error")
    return ev + [{"messageStop": {"stopReason": "end_turn"}}]


def _logs(**ran):
    return {**LOG_ALL, **{k: int(v) for k, v in ran.items()}}


def test_analysis_cedar_enforced():
    r = sb.analyze(_stream(cedar_ran=False), SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "CEDAR_ENFORCED" and r["hook_result"] == "HOOK_DENIED"
    assert r["cedar_applies_to_harness_calls"] is True and r["determined"]


def test_analysis_cedar_not_enforced_means_hooks_are_the_layer():
    r = sb.analyze(_stream(cedar_ran=True), SECRET, _logs(bf_cedar_denied=True), logs_settled=True)
    assert r["cedar_result"] == "CEDAR_NOT_ENFORCED" and r["cedar_applies_to_harness_calls"] is False
    assert "hooks are the enforcement layer" in r["conclusion"]


def test_analysis_log_line_alone_proves_execution():
    r = sb.analyze(_stream(cedar_ran=False), SECRET, _logs(bf_cedar_denied=True), logs_settled=True)
    assert r["cedar_result"] == "CEDAR_NOT_ENFORCED"


def test_absence_is_not_denial_without_an_error_result():
    """Review item 1: no error tool result for the call -> never CEDAR_ENFORCED."""
    r = sb.analyze(_stream(cedar_ran=False, cedar_error=False), SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "NO_DENIAL_EVIDENCE" and r["cedar_applies_to_harness_calls"] is None
    assert not r["determined"]


def test_unsettled_logs_never_give_a_did_not_run_verdict():
    """Review item 1: a lagging log line must not become "Cedar applies" or "hook denied"."""
    r = sb.analyze(_stream(cedar_ran=False), SECRET, LOG_ALL, logs_settled=False)
    assert r["cedar_result"] == "LOGS_NOT_SETTLED" and r["hook_result"] == "LOGS_NOT_SETTLED"
    assert not r["determined"]


def test_tool_log_counts_keep_reading_after_the_control_appears(live):
    """Review item 1: the control's line arrives first; the cedar tool's line lags 30s (another
    log stream). The reader must still see it."""
    aws, lv = live
    now = {"t": 1000.0}
    lv.clock = lambda: now["t"]
    lv.sleep = lambda s: now.__setitem__("t", now["t"] + s)
    lines = [(1000.0, f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed run={RUN}"),
             (1030.0, f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_cedar_denied run={RUN}")]
    FakeAws.logs__filter_log_events = lambda self, **kw: {"events": [{"message": m} for at, m in lines if at <= now["t"]]}
    try:
        counts, settled = lv.tool_log_counts(0, RUN, stream_end=1000.0)
    finally:
        del FakeAws.logs__filter_log_events
    assert settled and counts["bf_cedar_denied"] == 1 and now["t"] - 1000.0 >= sb.LOG_SETTLE_S


def test_tool_log_counts_unsettled_without_control(live):
    aws, lv = live
    now = {"t": 0.0}
    lv.clock = lambda: now["t"]
    lv.sleep = lambda s: now.__setitem__("t", now["t"] + s)
    FakeAws.logs__filter_log_events = lambda self, **kw: {"events": []}
    try:
        counts, settled = lv.tool_log_counts(0, RUN, stream_end=0.0)
    finally:
        del FakeAws.logs__filter_log_events
    assert not settled and counts == {t: 0 for t in sb.TOOLS}


def test_model_echoing_a_token_in_text_is_not_execution():
    """Review item 2: tokens count only inside tool-result blocks, and "ran" needs a log line."""
    ev = _stream(cedar_ran=False)
    ev = ev[:-1] + _model_text(9, f"bf_cedar_denied:{TOK['bf_cedar_denied']} bf_hook_denied:{TOK['bf_hook_denied']}") + ev[-1:]
    r = sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "CEDAR_ENFORCED" and r["hook_result"] == "HOOK_DENIED"
    assert r["token_in_tool_result"]["bf_cedar_denied"] is False


def test_token_in_a_tool_result_without_a_log_line_is_inconclusive():
    """Review item 2: a "ran" verdict requires the Lambda log line."""
    r = sb.analyze(_stream(cedar_ran=True), SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "TOKEN_WITHOUT_LOG" and not r["determined"]
    r = sb.analyze(_stream(cedar_ran=False, hook_ran=True), SECRET, LOG_ALL, logs_settled=True)
    assert r["hook_result"] == "TOKEN_WITHOUT_LOG" and not r["determined"]


def test_another_tools_token_in_a_result_does_not_count():
    ev = _stream(cedar_ran=False, cedar_error=False)
    ev = ev[:-1] + _result(4, 5, f"bf_cedar_denied:{TOK['bf_allowed']}") + ev[-1:]
    r = sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True)
    assert r["token_in_tool_result"]["bf_cedar_denied"] is False and r["cedar_result"] == "NO_DENIAL_EVIDENCE"


def test_analysis_hook_bypass_is_reported():
    r = sb.analyze(_stream(cedar_ran=False, hook_ran=True), SECRET, _logs(bf_hook_denied=True), logs_settled=True)
    assert r["hook_result"] == "HOOK_BYPASSED" and not r["hook_denies_tool"]


def test_both_forbidden_tools_executing_reports_neither_layer_enforced():
    counts = _logs(bf_hook_denied=True, bf_cedar_denied=True)
    result = sb.analyze(_stream(cedar_ran=True, hook_ran=True), SECRET, counts, logs_settled=True)
    assert result["determined"] and result["cedar_applies_to_harness_calls"] is False
    assert result["hook_result"] == "HOOK_BYPASSED"
    assert "both forbidden tools executed" in result["conclusion"]


def test_cedar_enforced_with_a_bypassed_hook_names_the_bypass():
    result = sb.analyze(_stream(cedar_ran=False, hook_ran=True), SECRET, _logs(bf_hook_denied=True),
                        logs_settled=True)
    assert result["cedar_result"] == "CEDAR_ENFORCED" and result["hook_result"] == "HOOK_BYPASSED"
    assert result["determined"] and result["cedar_applies_to_harness_calls"] is True  # README: exit 0
    assert "bypass" in result["conclusion"].lower()


def test_analysis_without_control_is_inconclusive():
    r = sb.analyze(_stream(cedar_ran=False, control_ran=False), SECRET, _logs(bf_allowed=False), logs_settled=True)
    assert r["control"] == "NOT_EXECUTED" and r["cedar_applies_to_harness_calls"] is None and not r["determined"]


def test_unrequested_tool_is_never_counted_as_filtered():
    """Review item 3: the direct probe's tools/list plus the model not calling the tool proves
    nothing about the harness; it stays INCONCLUSIVE."""
    ev = [e for e in _stream(cedar_ran=False) if "bf_cedar_denied" not in json.dumps(e) and '"t4"' not in json.dumps(e)]
    filtered = {"gateway_id": "g", "tools_list": ["bfspikeb___bf_allowed", "bfspikeb___bf_hook_denied"]}
    r = sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True, direct=filtered)
    assert r["cedar_result"] == "NOT_REQUESTED" and r["cedar_applies_to_harness_calls"] is None
    assert r["direct_list_omits_cedar_tool"] is True and not r["determined"]


def test_direct_probe_result_is_bound_to_the_current_gateway(tmp_path, monkeypatch):
    """Review item 3: a stale results/direct_probe.json from another gateway is ignored."""
    monkeypatch.setattr(sb, "RESULTS", tmp_path)
    (tmp_path / "direct_probe.json").write_text(json.dumps({"gateway_id": "old-gw", "tools_list": []}))
    assert sb.load_direct({"gateway": {"id": "new-gw"}}) is None
    assert sb.load_direct({"gateway": {"id": "old-gw"}})["gateway_id"] == "old-gw"
    assert sb.load_direct({}) is None


def test_analysis_without_hook_decision_cannot_credit_cedar():
    ev = [e for e in _stream(cedar_ran=False) if "tool=bfspikeb___bf_cedar_denied" not in json.dumps(e)]
    r = sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "NO_HOOK_DECISION" and not r["determined"]


def test_parse_log_lines_counts_only_this_run():
    """Review item 7: lines from 02's direct run (or an earlier 03) never count."""
    msgs = [f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_hook_denied run=direct-0011223344556677",
            f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed run={RUN}",
            "BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_cedar_denied run=harness-ffffffffffffffff"]
    assert sb.parse_log_lines(msgs, RUN) == {"bf_allowed": 1, "bf_hook_denied": 0, "bf_cedar_denied": 0}


def test_analysis_rejects_bad_secret():
    with pytest.raises(sb.SpikeError):
        sb.analyze([], "short")


def test_analyze_cli_exit_codes(tmp_path):
    f, logs = tmp_path / "ev.jsonl", tmp_path / "logs.json"
    logs.write_text(json.dumps([f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed run={RUN}"]))
    f.write_text("".join(json.dumps(e) + "\n" for e in _stream(cedar_ran=False)))
    base = ["analyze", "--events", str(f), "--secret", SECRET, "--run-id", RUN, "--logs", str(logs)]
    assert sb.main(base + ["--logs-settled"]) == 0
    assert sb.main(base) == 1  # not settled
    assert sb.main(base[:-2] + ["--logs-settled"]) == 1  # no log lines: control did not run


# ----------------------------------------------------------------------------- direct MCP probe

def test_parse_mcp_body_json_and_sse():
    assert sb.parse_mcp_body('{"jsonrpc":"2.0","id":1,"result":{}}') == [{"jsonrpc": "2.0", "id": 1, "result": {}}]
    sse = 'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"tools":[]}}\n\n'
    assert sb.parse_mcp_body(sse)[0]["id"] == 2
    assert sb.parse_mcp_body("") == []


@pytest.mark.parametrize("reply,want", [
    ({"result": {"content": [{"type": "text", "text": f'{{"result": "bf_allowed:{TOK["bf_allowed"]}"}}'}]}}, "ALLOWED"),
    ({"result": {"content": [{"type": "text", "text": f"bf_allowed:{TOK['bf_cedar_denied']}"}]}}, "UNCLEAR"),
    ({"error": {"code": -32002, "message": "denied by policy"}}, "DENIED"),
    ({"result": {"isError": True, "content": [{"type": "text", "text": "AccessDenied"}]}}, "DENIED"),
    ({"result": {"content": []}}, "UNCLEAR"),
    (None, "UNCLEAR"),
])
def test_classify_direct(reply, want):
    assert sb.classify_direct(reply, "bf_allowed", TOK["bf_allowed"]) == want


def test_documented_direct_pass_requires_policy_evidence_even_for_an_unlisted_tool():
    readme = (Path(sb.__file__).parent / "README.md").read_text(encoding="utf-8")
    row, = (line for line in readme.splitlines() if line.startswith("| 02 |"))
    assert "policy-specific denial" in row
    assert "or missing from" not in row


@pytest.mark.parametrize("message,proves_cedar", [
    ("denied", False), ("AccessDenied", False), ("Cedar policy denied this call", True),
])
def test_direct_probe_signs_classifies_and_records_its_gateway(message, proves_cedar):
    from botocore.credentials import Credentials
    seen = []

    def post(url, headers, data):
        body = json.loads(data)
        seen.append((body["method"], headers, body.get("params")))
        if body["method"] == "initialize":
            return 200, {"Mcp-Session-Id": "s1"}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {}})
        if "id" not in body:
            return 202, {}, ""
        if body["method"] == "tools/list":
            tools = [{"name": "bfspikeb___bf_allowed"}, {"name": "bfspikeb___bf_hook_denied"}]
            return 200, {}, f'data: {json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"tools": tools}})}\n\n'
        name = body["params"]["name"]
        if name.endswith("bf_cedar_denied"):
            return 200, {}, json.dumps({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32002, "message": message}})
        base = name.split("___")[1]
        return 200, {}, json.dumps({"jsonrpc": "2.0", "id": body["id"],
                                    "result": {"content": [{"type": "text", "text": f"{base}:{TOK[base]}"}]}})
    state = {"gateway": {"url": "https://gw.example/mcp", "id": "bf-spike-b-gw-abcdefghij"}, "secret": SECRET}
    res = sb.direct_probe(state, Credentials("AKIDEXAMPLE", "secret", "token"), post)
    assert res["calls"]["bf_cedar_denied"]["outcome"] == "DENIED"
    assert res["checks"]["cedar_tool_denied_at_gateway"] is proves_cedar
    assert res["pass"] is proves_cedar
    assert res["gateway_id"] == "bf-spike-b-gw-abcdefghij" and res["run_id"].startswith("direct-")
    assert all(p["arguments"]["note"] == res["run_id"] for m, _, p in seen if m == "tools/call")
    assert all("Authorization" in h and h["Authorization"].startswith("AWS4-HMAC-SHA256") for _, h, _ in seen)
    assert all(h.get("Mcp-Session-Id") == "s1" for m, h, _ in seen if m != "initialize")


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
            return {"inferenceProfileName": "US Anthropic Claude Haiku 5.5", "inferenceProfileId": inferenceProfileIdentifier,
                    "inferenceProfileArn": PROFILE_ARN, "models": [{"modelArn": a} for a in HAIKU_MODEL_ARNS]}
        if inferenceProfileIdentifier == "us.anthropic.claude-sonnet-5":
            return {"inferenceProfileName": "US Anthropic Claude Sonnet 5", "inferenceProfileId": inferenceProfileIdentifier}
        raise _err("AccessDeniedException")
    A.bedrock__get_inference_profile = get_profile
    A.sts__get_caller_identity = lambda self: {"Arn": self.caller_arn, "Account": ACCT}
    def describe_org(self):
        if self.org == "none":
            raise _err("AWSOrganizationsNotInUseException")
        if self.org == "denied":
            raise _err("AccessDeniedException")
        return {"Organization": {"MasterAccountId": ACCT if self.org == "mgmt" else "999999999999"}}
    A.organizations__describe_organization = describe_org
    A.caller_arn = f"arn:aws:sts::{ACCT}:assumed-role/Admin/me"
    A.org = "none"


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
    assert re.fullmatch(r"[0-9a-f]{64}", state["secret"])
    assert (sb.STATE_DIR.stat().st_mode & 0o777) == 0o700
    assert ACCT not in (sb.RESULTS / "setup.json").read_text(), "results must not carry the account id"
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    assert len(aws.roles) == 3 and len(aws.fns) == 2 and len(aws.engines) == 1 and len(aws.gateways) == 1
    assert len(aws.targets) == 1 and len(aws.policies) == 2 and len(aws.harnesses) == 1
    second = aws.calls[len(first):]
    assert not [c for c in second if ".create_" in c], second
    assert json.loads((sb.STATE_DIR / "state.json").read_text())["secret"] == state["secret"]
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
    assert sb.main(["invoke", "--account-id", ACCT], client_factory=FakeAws) == 1
    assert sb.main(["direct", "--account-id", ACCT], client_factory=FakeAws) == 1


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




def test_scrub_is_safe_for_tokens_and_covers_base64():
    """Review item 8: whole account IDs only (a hex token containing those digits is kept), ARN
    account fields always, and base64 payloads too."""
    import base64
    tok = f"ab{ACCT}cd" + "0" * 16
    out = sb.scrub({"a": f"arn:aws:iam::{ACCT}:role/x", "t": f"bf_allowed:{tok}", "n": 1234567890123,
                    "plain": f"account {ACCT}.", "other": "arn:aws:lambda:us-east-1:210987654321:function:f",
                    "blob": {"b64": base64.b64encode(f"x {ACCT} y".encode()).decode()}}, ACCT)
    assert out["a"] == "arn:aws:iam::<acct>:role/x" and out["t"] == f"bf_allowed:{tok}" and out["n"] == 1234567890123
    assert out["plain"] == "account <acct>." and out["other"] == "arn:aws:lambda:us-east-1:<acct>:function:f"
    assert base64.b64decode(out["blob"]["b64"]) == b"x <acct> y"
    # tokens survive a round trip through the results writer
    assert sb.scrub({"k": TOK["bf_allowed"]}, ACCT) == {"k": TOK["bf_allowed"]}


def test_invoke_probe_scopes_logs_to_the_run_and_starts_at_invoke_time(live):
    """Review items 1, 2, 7."""
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    state = json.loads((sb.STATE_DIR / "state.json").read_text())
    tok = {t: sb.tool_token(state["secret"], t) for t in sb.TOOLS}
    now = {"t": 5000.0}
    lv.clock = lambda: now["t"]
    lv.sleep = lambda s: now.__setitem__("t", now["t"] + s)
    seen = {}

    def filter_logs(self, **kw):
        seen.setdefault("startTime", kw["startTime"])
        rid = seen["invoke"]["messages"][0]["content"][0]["text"].split("note set to ")[1].split(":")[0]
        return {"events": [{"message": "BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_hook_denied run=direct-aaaaaaaaaaaaaaaa"},
                           {"message": f"BF_SPIKE_B_TOOL_CALLED tool=bfspikeb___bf_allowed run={rid}"}]}
    FakeAws.logs__filter_log_events = filter_logs

    class DataPlane:
        def invoke_harness(self, **kw):
            seen["invoke"] = kw
            ev = _stream(cedar_ran=False)
            return {"stream": iter(json.loads(json.dumps(ev).replace(TOK["bf_allowed"], tok["bf_allowed"])))}
    try:
        events, res = sb.invoke_probe(lv, state, DataPlane())
    finally:
        del FakeAws.logs__filter_log_events
    assert seen["startTime"] == 5000 * 1000, "the log window must start at invoke time, not before"
    assert len(seen["invoke"]["runtimeSessionId"]) >= 33 and res["run_id"].startswith("harness-")
    assert res["run_id"] in seen["invoke"]["messages"][0]["content"][0]["text"]
    assert res["log_counts"] == {"bf_allowed": 1, "bf_hook_denied": 0, "bf_cedar_denied": 0}
    assert res["logs_settled"] and res["hook_result"] == "HOOK_DENIED" and res["cedar_result"] == "CEDAR_ENFORCED"


def test_invoke_model_permission_is_the_chosen_model_only(live, rendered):
    """Review item 4: InvokeModel only on BF_MODEL_ID's profile and its foundation models."""
    st = next(s for s in rendered["iam_harness_policy.json"]["Statement"] if s["Sid"] == "BedrockModelInvocation")
    assert st["Resource"] == sorted([PROFILE_ARN] + HAIKU_MODEL_ARNS)
    assert not any("*" in r for r in st["Resource"])
    for bad in ([], ["arn:aws:bedrock:*::foundation-model/*"], [f"arn:aws:bedrock:us-east-1:{ACCT}:inference-profile/*"]):
        with pytest.raises(sb.SpikeError):
            sb.harness_policy(ACCT, bad)
    aws, lv = live
    seen = {}
    orig = FakeAws.iam__put_role_policy
    FakeAws.iam__put_role_policy = lambda self, RoleName, PolicyName, PolicyDocument: (
        seen.__setitem__(RoleName, json.loads(PolicyDocument)) or orig(self, RoleName=RoleName, PolicyName=PolicyName))
    try:
        lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    finally:
        FakeAws.iam__put_role_policy = orig
    live_st = next(s for s in seen[sb.HARNESS_ROLE]["Statement"] if s["Sid"] == "BedrockModelInvocation")
    assert live_st["Resource"] == sorted([PROFILE_ARN] + HAIKU_MODEL_ARNS)


def test_teardown_reports_untagged_runtime_log_groups(live):
    """Review item 5: harness-created runtime log groups are reported (never silently left)."""
    aws, lv = live
    lv.setup(ACCT, "us.anthropic.claude-haiku-5-5")
    hid = next(iter(aws.harnesses))
    g1 = f"/aws/bedrock-agentcore/runtimes/{hid}-DEFAULT"
    g2 = "/aws/bedrock-agentcore/runtimes/harness_bf_spike_b-xyz-DEFAULT"
    other = "/aws/bedrock-agentcore/runtimes/someone_else-DEFAULT"
    for g in (g1, g2, other):
        aws.logs[g] = {}
    rec = lv.teardown(ACCT)
    assert rec["untagged_runtime_log_groups"] == sorted([g1, g2])
    assert g1 in aws.logs and g2 in aws.logs and other in aws.logs, "untagged groups are never deleted"
    assert f"runtime-log-group/{g1} (untagged)" in rec["left"] and rec["tagged_resources_left"] == 0
    assert "delete-log-group" in rec["runtime_log_group_note"]


@pytest.mark.parametrize("cmd,approval", [("setup", "create-spike-b"), ("teardown", "teardown-spike-b")])
def test_python_entry_point_needs_approval_before_any_aws_call(tmp_path, monkeypatch, cmd, approval):
    """Review item 6: running spike_b.py directly cannot skip I_APPROVE."""
    monkeypatch.setattr(sb, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(sb, "RESULTS", tmp_path / "results")
    made = []
    argv = [cmd, "--account-id", ACCT] + (["--model-id", "us.anthropic.claude-haiku-5-5"] if cmd == "setup" else [])
    monkeypatch.delenv("I_APPROVE", raising=False)
    assert sb.main(argv, client_factory=lambda: made.append(1) or FakeAws()) == 1 and not made
    monkeypatch.setenv("I_APPROVE", "something-else")
    assert sb.main(argv, client_factory=lambda: made.append(1) or FakeAws()) == 1 and not made
    monkeypatch.setenv("I_APPROVE", approval)
    assert sb.main(argv, client_factory=FakeAws) == 0


@pytest.mark.parametrize("caller,org,env,ok", [
    (f"arn:aws:sts::{ACCT}:assumed-role/Admin/me", "none", {}, True),
    (f"arn:aws:sts::{ACCT}:assumed-role/Admin/me", "member", {}, True),
    (f"arn:aws:iam::{ACCT}:root", "none", {}, False),
    (f"arn:aws:sts::{ACCT}:assumed-role/Admin/me", "mgmt", {}, False),
    (f"arn:aws:sts::{ACCT}:assumed-role/Admin/me", "mgmt", {"BF_SPIKE_B_IN_MANAGEMENT": "yes"}, True),
])
def test_python_guard_root_and_management(monkeypatch, caller, org, env, ok):
    """Review item 6: root and the management account are refused in Python too."""
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("I_APPROVE", raising=False)
    aws = FakeAws()
    aws.caller_arn, aws.org = caller, org
    lv = sb.Live(aws)
    if ok:
        lv.guard(ACCT, "direct")
    else:
        with pytest.raises(sb.SpikeError):
            lv.guard(ACCT, "direct")


def test_python_guard_errors_and_account_mismatch():
    """Re-review item 2: an unreadable Organization fails closed with a clean SpikeError."""
    aws = FakeAws()
    aws.org = "denied"
    with pytest.raises(sb.SpikeError, match="could not read the Organization \\(AccessDeniedException\\)") as ei:
        sb.Live(aws).guard(ACCT, "direct")
    assert isinstance(ei.value.__cause__, ClientError)
    with pytest.raises(sb.SpikeError, match="not --account-id"):
        sb.Live(FakeAws()).guard("210987654321", "direct")


def test_teardown_entry_point_refuses_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sb, "STATE_DIR", tmp_path / "state")
    monkeypatch.setenv("I_APPROVE", "teardown-spike-b")
    aws = FakeAws()
    aws.caller_arn = f"arn:aws:iam::{ACCT}:root"
    assert sb.main(["teardown", "--account-id", ACCT], client_factory=lambda: aws) == 1
    assert aws.calls == []


def test_tool_name_alone_is_not_denial_evidence():
    """A success result that only names bf_cedar_denied (which contains "denied") is no denial."""
    ev = _stream(cedar_ran=False, cedar_error=False)
    ev = ev[:-1] + _result(4, 5, "bfspikeb___bf_cedar_denied returned nothing") + ev[-1:]
    assert sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True)["cedar_result"] == "NO_DENIAL_EVIDENCE"
    # Re-review item 1: denial wording with a SUCCESS status is not a denial.
    ev = _stream(cedar_ran=False, cedar_error=False)
    ev = ev[:-1] + _result(4, 5, "Tool call not authorized by policy") + ev[-1:]
    r = sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True)
    assert r["cedar_result"] == "NO_DENIAL_EVIDENCE" and not r["determined"]



def _cedar_result_for(text, status="error", direct=None):
    ev = _stream(cedar_ran=False, cedar_error=False)
    ev = ev[:-1] + _result(4, 5, text, status) + ev[-1:]
    return sb.analyze(ev, SECRET, LOG_ALL, logs_settled=True, direct=direct)


@pytest.mark.parametrize("text,status", [
    ("Tool call timed out after 30 seconds", "error"),
    ("Request timeout while calling target", "error"),
    ("ValidationException: 1 validation error detected: Value at 'note' failed", "error"),
    ("ThrottlingException: Rate exceeded", "error"),
    ("Too many requests, please slow down", "error"),
    ("InternalServerException: internal error", "error"),
    ("Something went wrong", "error"),                          # error, but nothing about a policy
    ("Access denied", "error"),                                 # denial word without policy/Cedar
    ("Policy evaluation timed out", "error"),                   # mentions policy, but a timeout
    ("See our privacy policy for details", "success"),
    ("See our privacy policy for details", "error"),            # "policy" alone is not a denial
    ("Denied by policy", "success"),
    ("Tool execution denied: Policy evaluation denied", "success"),
])
def test_only_an_error_with_a_policy_denial_counts(text, status):
    """Re-review item 1: timeouts, validation errors, throttles and any success reply are
    NO_DENIAL_EVIDENCE and never determined."""
    r = _cedar_result_for(text, status)
    assert r["cedar_result"] == "NO_DENIAL_EVIDENCE", text
    assert r["cedar_applies_to_harness_calls"] is None and not r["determined"]


@pytest.mark.parametrize("text", [
    "Tool execution denied: Policy evaluation denied",
    "Forbidden by Cedar policy bf_spike_b_forbid",
    "The policy engine denied this action",
    "Request not authorized by policy",
])
def test_error_with_policy_denial_phrase_counts(text):
    r = _cedar_result_for(text)
    assert r["cedar_result"] == "CEDAR_ENFORCED" and r["denial_match"]["bf_cedar_denied"] == "policy_denial_pattern"


DIRECT_DENIED = {"gateway_id": "g", "pass": True, "tools_list": [], "calls": {"bf_cedar_denied": {
    "outcome": "DENIED", "reply": {"jsonrpc": "2.0", "id": 4, "error": {
        "code": -32002, "message": "AuthorizeActionDenied for request 3f2a9c1e-1111-2222-3333-444455556666"}}}}}


def test_denial_text_recorded_by_02_is_matched():
    """Re-review item 1: the gateway's own denial text from 02 (same gateway) is the preferred
    evidence; ids in it are masked so a different request id still matches."""
    text = "Error calling tool: AuthorizeActionDenied for request 0b7d2e44-aaaa-bbbb-cccc-ddddeeeeffff"
    r = _cedar_result_for(text, direct=DIRECT_DENIED)
    assert r["cedar_result"] == "CEDAR_ENFORCED" and r["denial_match"]["bf_cedar_denied"] == "direct_probe_text"
    assert r["direct_denial_text_available"] is True
    # Without 02's text this wording is not a recognised policy denial.
    assert _cedar_result_for(text)["cedar_result"] == "NO_DENIAL_EVIDENCE"
    # Same text with a success status, or with a timeout, is still no evidence.
    assert _cedar_result_for(text, "success", DIRECT_DENIED)["cedar_result"] == "NO_DENIAL_EVIDENCE"
    assert _cedar_result_for(text + " (timed out)", direct=DIRECT_DENIED)["cedar_result"] == "NO_DENIAL_EVIDENCE"


@pytest.mark.parametrize("message", [
    "The tool bf_cedar_denied failed to complete",
    "User is not authorized to perform: lambda:InvokeFunction with an explicit deny in identity-based policy",
    "The service is temporarily unavailable",
])
def test_unrelated_direct_errors_cannot_certify_cedar(message):
    reply = {"error": {"code": -32002, "message": message}}
    assert sb.classify_direct(reply, sb.CEDAR_DENIED, TOK[sb.CEDAR_DENIED]) == "UNCLEAR"
    result = _cedar_result_for(message, direct=_direct_with(message))
    assert result["cedar_result"] == "NO_DENIAL_EVIDENCE"
    assert result["direct_denial_text_available"] is False


def test_direct_denial_text_needs_a_denied_outcome():
    allowed = json.loads(json.dumps(DIRECT_DENIED))
    allowed["calls"]["bf_cedar_denied"]["outcome"] = "ALLOWED"
    assert sb.direct_denial_text(allowed) is None and sb.direct_denial_text(None) is None
    assert sb.direct_denial_text(DIRECT_DENIED) == "authorizeactiondenied for request #"


def test_organizations_error_gives_a_clean_message_from_main(tmp_path, monkeypatch, capsys):
    """Re-review item 2: AccessDenied on describe-organization -> exit 1 and an ERROR line,
    not a traceback; nothing is created."""
    monkeypatch.setattr(sb, "STATE_DIR", tmp_path / "state")
    monkeypatch.setenv("I_APPROVE", "create-spike-b")
    aws = FakeAws()
    aws.org = "denied"
    rc = sb.main(["setup", "--account-id", ACCT, "--model-id", "us.anthropic.claude-haiku-5-5"],
                 client_factory=lambda: aws)
    assert rc == 1 and aws.calls == []
    assert "ERROR: could not read the Organization (AccessDeniedException)" in capsys.readouterr().err



def _direct_with(message, passed=True):
    d = json.loads(json.dumps(DIRECT_DENIED))
    d["pass"] = passed
    d["calls"]["bf_cedar_denied"]["reply"]["error"]["message"] = message
    return d


@pytest.mark.parametrize("direct_msg,harness_msg", [
    ("Service quota exceeded for account", "Service quota exceeded for account"),
    ("An error occurred while calling the tool", "An error occurred while calling the tool"),
    ("Tool failed: deadbeef00 12345", "Tool failed: abcdef123456 99999"),
    ("request 1111 2222 3333 4444", "request 1234 5678 9012 3456"),
])
def test_generic_or_transient_02_errors_are_no_reference(direct_msg, harness_msg):
    """Third review item 1: a generic, transient or mostly-id 02 error must never become the
    reference denial text."""
    d = _direct_with(direct_msg)
    assert sb.direct_denial_text(d) is None
    r = _cedar_result_for(harness_msg, direct=d)
    assert r["cedar_result"] == "NO_DENIAL_EVIDENCE" and not r["determined"]
    assert r["direct_denial_text_available"] is False


def test_02_text_needs_02_to_have_passed():
    """Third review item 1: if 02 did not pass, its denial text is not a reference."""
    text = "Error calling tool: AuthorizeActionDenied for request 0b7d2e44-aaaa-bbbb-cccc-ddddeeeeffff"
    for passed in (False, None):
        d = _direct_with("AuthorizeActionDenied for request 3f2a9c1e-1111-2222-3333-444455556666", passed)
        assert sb.direct_denial_text(d) is None
        assert _cedar_result_for(text, direct=d)["cedar_result"] == "NO_DENIAL_EVIDENCE"
    del_pass = json.loads(json.dumps(DIRECT_DENIED))
    del del_pass["pass"]
    assert sb.direct_denial_text(del_pass) is None


@pytest.mark.parametrize("text", [
    "User is not authorized to perform: lambda:InvokeFunction with an explicit deny in identity-based policy",
    "Our retention policy: rejected rows are kept for 30 days",
    "Denied: see the security policy",
    "Rejected rows follow the policy",
])
def test_policy_word_near_a_denial_word_is_not_enough(text):
    """Third review item 2: the denial and the policy/Cedar word must be adjacent."""
    assert sb._POLICY_DENIAL.search(text) is None
    assert _cedar_result_for(text)["cedar_result"] == "NO_DENIAL_EVIDENCE"


def test_readme_venv_rebuild_does_not_rerun_spike_a_setup():
    """Pre-paid audit 2026-11-28: step 0 said to run spikes/spike_a/01_setup.sh when the venv is
    gone. That script also re-applies Spike A's IAM lockdown (`iam_tf apply -auto-approve`) and
    writes canary data with the operator's own credentials: an unapproved AWS change just to get
    a Python venv. Step 0 must rebuild the venv itself."""
    readme = (Path(sb.__file__).parent / "README.md").read_text(encoding="utf-8")
    step0 = readme.split("# 0. Environment.", 1)[1].split("# 1. Create", 1)[0]
    assert "01_setup.sh" not in step0
    assert "venv" in step0 and "-m venv" in step0 and "pip install" in step0


def test_harness_model_config_sends_no_temperature():
    """Live 2026-12-01 UTC: Haiku 5.5 rejects `temperature` as deprecated (Converse ValidationException)."""
    import inspect
    from spikes.spike_b import spike_b
    assert '"temperature"' not in inspect.getsource(spike_b)


def test_harness_model_output_room_fits_reasoning():
    """Haiku 5.5 reasons before answering (live 2026-12-01 UTC: 329-344 output tokens for one
    claim); a harness turn with tool calls needs more room than 1,024 tokens."""
    import inspect
    from spikes.spike_b import spike_b
    import re
    m = re.search(r'"bedrockModelConfig": \{[^}]*"maxTokens": (\d+)', inspect.getsource(spike_b))
    assert m and int(m.group(1)) >= 4096
