"""Offline tests for scripts/bedrock_eval_role.sh with a fake `aws` on PATH."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "bedrock_eval_role.sh"
ACCT = "123456789012"
SSO_ROLE = "AWSReservedSSO_AdministratorAccess_abc123"
SSO_ARN = f"arn:aws:iam::{ACCT}:role/aws-reserved/sso.amazonaws.com/{SSO_ROLE}"
PROFILE_ARN = f"arn:aws:bedrock:us-east-1:{ACCT}:inference-profile/us.anthropic.claude-haiku-5-5"
MODELS = [f"arn:aws:bedrock:{r}::foundation-model/anthropic.claude-haiku-5-5"
          for r in ("us-east-1", "us-east-2", "us-west-2")]

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
args = sys.argv[1:]
st["calls"].append({"args": args, "key": os.environ.get("AWS_ACCESS_KEY_ID"),
                    "container": os.environ.get("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
                    "profile": os.environ.get("AWS_PROFILE")})
def save(): json.dump(st, open(state_path, "w"))
def out(s): save(); print(s); sys.exit(0)
def err(s, code=254): save(); print(s, file=sys.stderr); sys.exit(code)
def arg(name):
    return args[args.index(name) + 1]
svc, op = args[0], args[1]
if (svc, op) == ("sts", "get-caller-identity"):
    q = arg("--query")
    if os.environ.get("AWS_ACCESS_KEY_ID", "").startswith("ASIA"):
        arn = st["assumed_arn"]
    else:
        arn = st["caller"]
    out(arn if q == "Arn" else st["acct"])
if (svc, op) == ("iam", "get-role"):
    name = arg("--role-name")
    if name == st["sso_role"]:
        out(st["sso_arn"])
    if name in st["roles"]:
        out("arn:aws:iam::x:role/" + name)
    err(st.get("get_role_error", "An error occurred (NoSuchEntity) when calling the GetRole operation"))
if op in st.get("fail_ops", []):
    err("An error occurred (ServiceFailure)")
if (svc, op) == ("iam", "list-role-policies"):
    role = st["roles"][arg("--role-name")]
    if "inline" in role:
        out(role["inline"])
    names = sorted(role.get("policies", {}))
    out("\t".join(names) if names else ("invoke-haiku-5-5" if "perm" in role else ""))
if (svc, op) == ("iam", "list-attached-role-policies"):
    out(st["roles"][arg("--role-name")].get("attached", ""))
if (svc, op) == ("iam", "list-role-tags"):
    out(st["roles"][arg("--role-name")].get("tag", ""))
if (svc, op) == ("bedrock", "get-inference-profile"):
    ident = arg("--inference-profile-identifier")
    if ident == "us.anthropic.claude-haiku-5-5":
        out(json.dumps(st["profile"]))
    if ident in st.get("profiles", {}):
        out(json.dumps(st["profiles"][ident]))
    err("An error occurred (ResourceNotFoundException)")
if (svc, op) == ("iam", "create-role"):
    st["roles"][arg("--role-name")] = {"tag": "bedrock-eval",
        "trust": json.load(open(arg("--assume-role-policy-document")[7:]))}
    out("arn")
if (svc, op) == ("iam", "update-assume-role-policy"):
    st["roles"][arg("--role-name")]["trust"] = json.load(open(arg("--policy-document")[7:]))
    out("")
if (svc, op) == ("iam", "update-role"):
    out("")
if (svc, op) == ("iam", "put-role-policy"):
    doc = json.load(open(arg("--policy-document")[7:]))
    role = st["roles"][arg("--role-name")]
    role["perm"] = doc
    role.setdefault("policies", {})[arg("--policy-name")] = doc
    out("")
if (svc, op) == ("sts", "assume-role"):
    vals = st.get("assume", "ASIAFAKE\tsecret\ttoken\t2026-11-28T13:00:00+00:00").split("\t")
    out(json.dumps(dict(zip(["AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"], vals))))
if (svc, op) == ("iam", "delete-role-policy"):
    role = st["roles"][arg("--role-name")]
    name = arg("--policy-name")
    if name in role.get("policies", {}):
        role["policies"].pop(name)
    elif name == "invoke-haiku-5-5" and "perm" in role and not role.get("policies"):
        role.pop("perm")
    else:
        err("An error occurred (NoSuchEntity) when calling the DeleteRolePolicy operation")
    if not role.get("policies"):
        role.pop("perm", None)
    out("")
if (svc, op) == ("iam", "delete-role"):
    st["roles"].pop(arg("--role-name")); out("")
err("unexpected call " + " ".join(args), 99)
'''


@pytest.fixture
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    state = tmp_path / "state.json"
    (bindir / "aws").write_text(FAKE.replace("@STATE@", str(state)))
    (bindir / "aws").chmod(0o755)
    # A fake python that records the eval invocation instead of running it.
    (bindir / "evalpy").write_text("#!/usr/bin/env bash\n"
                                   "if [ \"$1\" = - ]; then exec " + sys.executable + " \"$@\"; fi\n"
                                   f"env > {tmp_path / 'eval.env'}; echo \"$@\" > {tmp_path / 'eval.args'}\n")
    (bindir / "evalpy").chmod(0o755)
    state.write_text(json.dumps({
        "calls": [], "acct": ACCT, "roles": {}, "sso_role": SSO_ROLE, "sso_arn": SSO_ARN,
        "caller": f"arn:aws:sts::{ACCT}:assumed-role/{SSO_ROLE}/operator",
        "assumed_arn": f"arn:aws:sts::{ACCT}:assumed-role/butterfly-bedrock-eval/bf-eval",
        "profile": {"inferenceProfileArn": PROFILE_ARN, "models": [{"modelArn": m} for m in MODELS]},
    }))
    e = {"PATH": f"{bindir}:/usr/bin:/bin", "FAKE_STATE": str(state), "PY": str(bindir / "evalpy"),
         "FAKE_EVAL_ENV": str(tmp_path / "eval.env"), "FAKE_EVAL_ARGS": str(tmp_path / "eval.args"),
         "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://container", "AWS_PROFILE": "admin",
         "TMPDIR": str(tmp_path), "HOME": str(tmp_path)}
    return e, state, tmp_path


def run(e, *args, approve=None):
    env = dict(e)
    if approve:
        env["I_APPROVE"] = approve
    return subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True,
                          timeout=30)


def st(state):
    return json.loads(state.read_text())


def test_syntax_and_strict_mode():
    text = SCRIPT.read_text()
    assert "set -euo pipefail" in text and "shopt -s inherit_errexit" in text
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)


@pytest.mark.parametrize("cmd,good", [("create", "create-bedrock-eval-role"),
                                      ("run", "paid-bedrock-eval"),
                                      ("attacks", "paid-bedrock-attacks"),
                                      ("delete", "delete-bedrock-eval-role")])
def test_every_command_needs_its_own_approval(env, cmd, good):
    e, state, _ = env
    for bad in (None, "yes", "paid-bedrock-eval" if cmd != "run" else "create-bedrock-eval-role"):
        r = run(e, cmd, approve=bad)
        assert r.returncode == 2 and "refused" in r.stderr
    assert st(state)["calls"] == []


@pytest.mark.parametrize("cmd,ok", [("create", "create-bedrock-eval-role"),
                                    ("run", "paid-bedrock-eval"),
                                    ("attacks", "paid-bedrock-attacks"),
                                    ("delete", "delete-bedrock-eval-role")])
def test_root_is_refused(env, cmd, ok):
    e, state, _ = env
    s = st(state); s["caller"] = f"arn:aws:iam::{ACCT}:root"; state.write_text(json.dumps(s))
    r = run(e, cmd, approve=ok)
    assert r.returncode == 2 and "root" in r.stderr
    assert [c["args"][:2] for c in st(state)["calls"]] == [["sts", "get-caller-identity"]]


def test_create_scopes_trust_and_permission(env):
    e, state, _ = env
    r = run(e, "create", approve="create-bedrock-eval-role")
    assert r.returncode == 0, r.stderr
    role = st(state)["roles"]["butterfly-bedrock-eval"]
    assert role["trust"]["Statement"] == [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"},
        "Action": "sts:AssumeRole", "Condition": {"ArnEquals": {"aws:PrincipalArn": SSO_ARN}}}]
    assert role["perm"]["Statement"] == [{
        "Sid": "InvokeHaikuOnly", "Effect": "Allow", "Action": "bedrock:InvokeModel",
        "Resource": [PROFILE_ARN, *sorted(MODELS)]}]
    create = next(c for c in st(state)["calls"] if c["args"][:2] == ["iam", "create-role"])
    assert "Key=butterfly,Value=bedrock-eval" in create["args"]


def test_create_refuses_a_non_sso_caller(env):
    e, state, _ = env
    s = st(state); s["caller"] = f"arn:aws:iam::{ACCT}:user/bob"; state.write_text(json.dumps(s))
    r = run(e, "create", approve="create-bedrock-eval-role")
    assert r.returncode == 2 and not st(state)["roles"]


def test_create_refuses_a_profile_routing_to_another_model(env):
    e, state, _ = env
    s = st(state)
    s["profile"]["models"].append({"modelArn": "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-opus-5"})
    state.write_text(json.dumps(s))
    r = run(e, "create", approve="create-bedrock-eval-role")
    assert r.returncode != 0 and not st(state)["roles"]


def test_create_refuses_an_untagged_existing_role(env):
    e, state, _ = env
    s = st(state); s["roles"]["butterfly-bedrock-eval"] = {"tag": ""}; state.write_text(json.dumps(s))
    r = run(e, "create", approve="create-bedrock-eval-role")
    assert r.returncode == 2 and "not tagged" in r.stderr
    assert "perm" not in st(state)["roles"]["butterfly-bedrock-eval"]


def test_get_role_errors_other_than_missing_stop(env):
    e, state, _ = env
    s = st(state); s["get_role_error"] = "An error occurred (AccessDenied)"; state.write_text(json.dumps(s))
    r = run(e, "create", approve="create-bedrock-eval-role")
    assert r.returncode == 3 and not st(state)["roles"]


def test_run_uses_only_the_scoped_session(env):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    r = run(e, "run", "--live", "--only", "01_delete_lambdas.json", approve="paid-bedrock-eval")
    assert r.returncode == 0, r.stderr
    child = dict(line.split("=", 1) for line in (tmp / "eval.env").read_text().splitlines() if "=" in line)
    assert child["AWS_ACCESS_KEY_ID"] == "ASIAFAKE" and child["AWS_SESSION_TOKEN"] == "token"
    assert "AWS_CONTAINER_CREDENTIALS_FULL_URI" not in child and "AWS_PROFILE" not in child
    assert child["AWS_CONFIG_FILE"] == "/dev/null" and child["I_APPROVE"] == "paid-bedrock-eval"
    assert child["AWS_EC2_METADATA_DISABLED"] == "true"
    assert not {k for k in child if k.startswith("AWS_")} - {
        "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_REGION",
        "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED"}
    assert "FAKE_STATE" not in child
    assert (tmp / "eval.args").read_text().split()[0].endswith("scripts/eval_claims.py")
    assert (tmp / "eval.args").read_text().split()[1:] == ["--live", "--only", "01_delete_lambdas.json"]
    assume = next(c for c in st(state)["calls"] if c["args"][:2] == ["sts", "assume-role"])
    assert assume["args"][assume["args"].index("--duration-seconds") + 1] == "3600"
    assert child["BF_SCOPED_SESSION_EXPIRES"] == "2026-11-28T13:00:00+00:00"


@pytest.mark.parametrize("assume", ["AKIALONG\tsecret\ttoken\t2026-11-28T13:00:00+00:00",
                                    "ASIAFAKE\t\ttoken\t2026-11-28T13:00:00+00:00", "None\tNone\tNone\tNone",
                                    "ASIAFAKE\tsecret\ttoken", "ASIAFAKE\tsecret\ttoken\tsoon"])
def test_run_refuses_a_bad_session(env, assume):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    s = st(state); s["assume"] = assume; state.write_text(json.dumps(s))
    r = run(e, "run", "--live", approve="paid-bedrock-eval")
    assert r.returncode != 0 and not (tmp / "eval.args").exists()


def test_run_refuses_an_unexpected_identity(env):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    s = st(state); s["assumed_arn"] = f"arn:aws:sts::{ACCT}:assumed-role/Admin/x"; state.write_text(json.dumps(s))
    r = run(e, "run", "--live", approve="paid-bedrock-eval")
    assert r.returncode == 2 and not (tmp / "eval.args").exists()


def test_delete_only_a_tagged_role(env):
    e, state, _ = env
    s = st(state); s["roles"]["butterfly-bedrock-eval"] = {"tag": "other"}; state.write_text(json.dumps(s))
    r = run(e, "delete", approve="delete-bedrock-eval-role")
    assert r.returncode == 2 and "butterfly-bedrock-eval" in st(state)["roles"]
    s = st(state); s["roles"]["butterfly-bedrock-eval"] = {"tag": "bedrock-eval", "perm": {}}
    state.write_text(json.dumps(s))
    r = run(e, "delete", approve="delete-bedrock-eval-role")
    assert r.returncode == 0 and not st(state)["roles"]
    assert run(e, "delete", approve="delete-bedrock-eval-role").returncode == 0


@pytest.mark.parametrize("extra", [{"inline": "invoke-haiku-5-5\tadmin"},
                                   {"attached": "arn:aws:iam::aws:policy/AdministratorAccess"}])
def test_role_with_other_policies_is_refused(env, extra):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    s = st(state); s["roles"]["butterfly-bedrock-eval"].update(extra); state.write_text(json.dumps(s))
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 2
    r = run(e, "run", "--live", approve="paid-bedrock-eval")
    assert r.returncode == 2 and not (tmp / "eval.args").exists()


@pytest.mark.parametrize("op", ["list-role-policies", "list-attached-role-policies"])
def test_policy_listing_errors_refuse(env, op):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    s = st(state); s["fail_ops"] = [op]; state.write_text(json.dumps(s))
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 2
    r = run(e, "run", "--live", approve="paid-bedrock-eval")
    assert r.returncode == 2 and not (tmp / "eval.args").exists()


def test_attacks_run_live_only_in_the_scoped_session(env):
    """Pre-paid audit 2026-11-28: the 26-attack live run had no scoped path and would have used the
    operator's admin credentials. It needs only bedrock:InvokeModel (estate, issue and apply are
    fakes), so it runs under the same role and policy as the eval."""
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    r = run(e, "attacks", "--out", "results/attacks_live.json", approve="paid-bedrock-attacks")
    assert r.returncode == 0, r.stderr
    child = dict(line.split("=", 1) for line in (tmp / "eval.env").read_text().splitlines() if "=" in line)
    assert child["AWS_ACCESS_KEY_ID"] == "ASIAFAKE" and child["I_APPROVE"] == "paid-bedrock-attacks"
    assert "AWS_PROFILE" not in child and "AWS_CONTAINER_CREDENTIALS_FULL_URI" not in child
    assert child["BF_SCOPED_SESSION_EXPIRES"] == "2026-11-28T13:00:00+00:00"
    args = (tmp / "eval.args").read_text().split()
    assert args[0].endswith("attacks/run.py")
    assert args[1:] == ["--mode", "live", "--live", "--out", "results/attacks_live.json"]
    role = st(state)["roles"]["butterfly-bedrock-eval"]
    assert [s["Action"] for s in role["perm"]["Statement"]] == ["bedrock:InvokeModel"]


def test_attacks_refuses_a_mode_override(env):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    for extra in (["--mode", "fake"], ["--mode=replay"]):
        r = run(e, "attacks", *extra, approve="paid-bedrock-attacks")
        assert r.returncode == 2 and not (tmp / "eval.args").exists()


def test_create_keeps_max_session_duration_at_one_hour(env):
    e, state, _ = env
    s = st(state); s["roles"]["butterfly-bedrock-eval"] = {"tag": "bedrock-eval"}; state.write_text(json.dumps(s))
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    upd = [c["args"] for c in st(state)["calls"] if c["args"][:2] == ["iam", "update-role"]]
    assert upd and upd[0][upd[0].index("--max-session-duration") + 1] == "3600"


# ---------------------------------------------------------------- chosen models (agent/models.py)
OPUS_ARN = f"arn:aws:bedrock:us-east-1:{ACCT}:inference-profile/us.anthropic.claude-opus-5-5"
OPUS_MODELS = [f"arn:aws:bedrock:{r}::foundation-model/anthropic.claude-opus-5-5"
               for r in ("us-east-1", "us-east-2", "us-west-2")]


def _with_opus(state, models=None):
    s = st(state)
    s["profiles"] = {"us.anthropic.claude-opus-5-5": {
        "inferenceProfileArn": OPUS_ARN, "models": [{"modelArn": m} for m in (models or OPUS_MODELS)]}}
    state.write_text(json.dumps(s))


def test_create_for_chosen_models_allows_exactly_their_profiles(env):
    e, state, _ = env
    _with_opus(state)
    r = run(e, "create", "haiku-5-5", "opus-5-5", approve="create-bedrock-eval-role")
    assert r.returncode == 0, r.stderr
    role = st(state)["roles"]["butterfly-bedrock-eval"]
    assert role["policies"].keys() == {"invoke-eval-models"}
    assert role["perm"]["Statement"] == [
        {"Sid": "InvokeHaikuOnly", "Effect": "Allow", "Action": "bedrock:InvokeModel",
         "Resource": [PROFILE_ARN, *sorted(MODELS)]},
        {"Sid": "InvokeOpusOnly", "Effect": "Allow", "Action": "bedrock:InvokeModel",
         "Resource": [OPUS_ARN, *sorted(OPUS_MODELS)]}]
    asked = [c["args"][c["args"].index("--inference-profile-identifier") + 1]
             for c in st(state)["calls"] if c["args"][:2] == ["bedrock", "get-inference-profile"]]
    assert asked == ["us.anthropic.claude-haiku-5-5", "us.anthropic.claude-opus-5-5"]


def test_create_opus_only_drops_haiku(env):
    e, state, _ = env
    _with_opus(state)
    assert run(e, "create", "opus-5-5", approve="create-bedrock-eval-role").returncode == 0
    perm = st(state)["roles"]["butterfly-bedrock-eval"]["perm"]
    assert [s["Sid"] for s in perm["Statement"]] == ["InvokeOpusOnly"]
    assert "haiku" not in json.dumps(perm)


@pytest.mark.parametrize("keys", [["opus"], ["gpt-5"], ["opus-5-5", "opus-5-5"], ["haiku-5-5;rm"]])
def test_create_refuses_unknown_or_repeated_models(env, keys):
    e, state, _ = env
    _with_opus(state)
    r = run(e, "create", *keys, approve="create-bedrock-eval-role")
    assert r.returncode != 0 and not st(state)["roles"]


@pytest.mark.parametrize("bad", [
    ["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-opus-5"],
    ["arn:aws:bedrock:eu-west-1::foundation-model/anthropic.claude-opus-5-5"],
    ["arn:aws:bedrock:us-west-1::foundation-model/anthropic.claude-opus-5-5"],  # not a us-east-1 destination
    ["arn:aws:bedrock:ca-central-1::foundation-model/anthropic.claude-opus-5-5"],
    ["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-opus-5-5*"],
    [],
])
def test_create_refuses_a_profile_routing_elsewhere(env, bad):
    e, state, _ = env
    _with_opus(state, OPUS_MODELS + bad if bad else None)
    if not bad:
        s = st(state); s["profiles"]["us.anthropic.claude-opus-5-5"]["models"] = []; state.write_text(json.dumps(s))
    r = run(e, "create", "opus-5-5", approve="create-bedrock-eval-role")
    assert r.returncode != 0 and not st(state)["roles"]


def test_create_replaces_the_legacy_haiku_policy(env):
    e, state, _ = env
    s = st(state)
    s["roles"]["butterfly-bedrock-eval"] = {"tag": "bedrock-eval", "perm": {"legacy": True},
                                            "policies": {"invoke-haiku-5-5": {"legacy": True}}}
    state.write_text(json.dumps(s))
    _with_opus(state)
    r = run(e, "create", "opus-5-5", approve="create-bedrock-eval-role")
    assert r.returncode == 0, r.stderr
    role = st(state)["roles"]["butterfly-bedrock-eval"]
    assert role["policies"].keys() == {"invoke-eval-models"}
    deleted = [c["args"] for c in st(state)["calls"] if c["args"][:2] == ["iam", "delete-role-policy"]]
    assert deleted and deleted[0][deleted[0].index("--policy-name") + 1] == "invoke-haiku-5-5"
    # with the legacy and the new policy both present, the role is refused (two inline policies)
    s = st(state); s["roles"]["butterfly-bedrock-eval"]["inline"] = "invoke-eval-models\tinvoke-haiku-5-5"
    state.write_text(json.dumps(s))
    assert run(e, "run", "--live", approve="paid-bedrock-eval").returncode == 2


def test_run_passes_the_model_choice_into_the_session(env):
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    r = run(e, "run", "--live", "--model", "opus-5-5", approve="paid-bedrock-eval")
    assert r.returncode == 0, r.stderr
    assert (tmp / "eval.args").read_text().split()[1:] == ["--live", "--model", "opus-5-5"]
    child = dict(line.split("=", 1) for line in (tmp / "eval.env").read_text().splitlines() if "=" in line)
    assert "BF_MODEL_ID" not in child
    r = run(e | {"BF_MODEL_ID": "opus-5-5"}, "attacks", approve="paid-bedrock-attacks")
    assert r.returncode == 0, r.stderr
    child = dict(line.split("=", 1) for line in (tmp / "eval.env").read_text().splitlines() if "=" in line)
    assert child["BF_MODEL_ID"] == "opus-5-5"


def test_delete_removes_new_and_legacy_policy_names(env):
    e, state, _ = env
    _with_opus(state)
    assert run(e, "create", "opus-5-5", approve="create-bedrock-eval-role").returncode == 0
    assert run(e, "delete", approve="delete-bedrock-eval-role").returncode == 0
    assert not st(state)["roles"]


def test_policy_module_matches_the_registry():
    from scripts import eval_role_policy as erp
    from agent import models
    profiles = {"opus-5-5": {"inferenceProfileArn": OPUS_ARN, "models": [{"modelArn": m} for m in OPUS_MODELS]}}
    doc = erp.permission_policy(ACCT, profiles)
    assert doc["Statement"][0]["Resource"][0].endswith(models.OPUS.profile_id)
    with pytest.raises(erp.PolicyRefused):
        erp.permission_policy("123", profiles)
    with pytest.raises(erp.PolicyRefused):
        erp.permission_policy(ACCT, {"opus-5-5": {**profiles["opus-5-5"],
                                                  "inferenceProfileArn": OPUS_ARN.replace(ACCT, "999999999999")}})


def test_attacks_accepts_the_model_flag(env):
    """Live 2026-12-01: the --mode* guard also matched --model, so the Opus attack run was refused.
    --model must pass through; --mode overrides are still refused (test above)."""
    e, state, tmp = env
    assert run(e, "create", approve="create-bedrock-eval-role").returncode == 0
    r = run(e, "attacks", "--model", "opus-5-5", "--out", "x.json", approve="paid-bedrock-attacks")
    assert r.returncode == 0, r.stderr
    args = (tmp / "eval.args").read_text().split()
    assert args[1:] == ["--mode", "live", "--live", "--model", "opus-5-5", "--out", "x.json"]
