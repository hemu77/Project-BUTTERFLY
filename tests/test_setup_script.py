"""Offline tests for scripts/setup.sh with fake `aws`, `terraform` and `id` on PATH.

The script is copied into a throwaway tree whose spike scripts are stubs that only record that
they were called, so no test can reach AWS or the real setup steps."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "setup.sh"
ACCT = "123456789012"
ROLE_ARN = f"arn:aws:sts::{ACCT}:assumed-role/Admin/me"
ROOT_ARN = f"arn:aws:iam::{ACCT}:root"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None or shutil.which("jq") is None,
                                reason="needs bash and jq")

FAKE_AWS = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
args = sys.argv[1:]
st["aws"].append(args)
json.dump(st, open(state_path, "w"))
def out(s): print(s); sys.exit(0)
def err(s): print(s, file=sys.stderr); sys.exit(254)
def arg(n): return args[args.index(n) + 1]
if args == ["--version"]:
    out("aws-cli/2.15.0 Python/3.11 Linux")
svc, op = args[0], args[1]
if (svc, op) == ("sts", "get-caller-identity"):
    if not st["caller"]:
        err("Unable to locate credentials")
    out(st["caller"] if arg("--query") == "Arn" else st["acct"])
if (svc, op) == ("iam", "get-role"):
    name = arg("--role-name")
    if name in st["missing_roles"]:
        err("An error occurred (NoSuchEntity)")
    out("arn:aws:iam::%s:role/%s" % (st["acct"], name))
if (svc, op) == ("iam", "get-policy"):
    out(arg("--policy-arn"))
if (svc, op) == ("bedrock", "get-inference-profile"):
    out("ACTIVE")
if (svc, op) == ("lambda", "get-function-configuration"):
    out("3")
if (svc, op) == ("dynamodb", "describe-table"):
    out("STANDARD")
out("")
'''

FAKE_TF = r'''#!/usr/bin/env python3
import json, sys
state_path = "@STATE@"
st = json.load(open(state_path))
args = [a for a in sys.argv[1:] if not a.startswith("-chdir=")]
st["terraform"].append(args)
json.dump(st, open(state_path, "w"))
if args[:1] == ["version"]:
    print("Terraform v1.9.8")
elif args[:2] == ["workspace", "list"]:
    print("* default")
elif args[:2] == ["state", "list"]:
    print("\n".join(["aws_dynamodb_table.t"] + ["aws_lambda_function.fn[%d]" % i for i in range(st["fns"])]))
elif args[:2] == ["show", "-json"]:
    print(json.dumps({"resource_changes": [{"change": {"actions": a}} for a in st["plan_actions"]]}))
'''

FAKE_ID = '#!/usr/bin/env bash\n[ "$1" = -u ] && echo "${BF_FAKE_UID:-1000}"\n'

# Stands in for 01_setup.sh, 03_apply.sh, 99_teardown.sh and bedrock_eval_role.sh.
STUB = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
name = os.path.basename(sys.argv[0])
st["stubs"].append({"name": name, "args": sys.argv[1:], "approve": os.environ.get("I_APPROVE"),
                    "dogfood": os.environ.get("DOGFOOD")})
json.dump(st, open(state_path, "w"))
sys.exit(st["stub_exit"].get(name, 0))
'''

FAKE_GATE = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
a = sys.argv[1:]
st["gate"].append(a)
json.dump(st, open(state_path, "w"))
rec = a[a.index("--record") + 1]
json.dump([st["gate_record"]], open(rec, "w"))
sys.exit(st["gate_exit"])
'''


class Env:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.state = tmp / "state.json"
        self.tree = tmp / "repo"
        self.home = tmp / "home"
        self.bin = tmp / "bin"
        for d in (self.tree / "scripts", self.tree / "spikes" / "spike_a", self.home, self.bin):
            d.mkdir(parents=True)
        for entry in ROOT.iterdir():  # examples, butterfly, engine, ... for the offline examples
            if entry.name not in ("scripts", "spikes", "butterfly.env", ".git"):
                (self.tree / entry.name).symlink_to(entry)
        shutil.copy(SCRIPT, self.tree / "scripts" / "setup.sh")
        shutil.copy(ROOT / "spikes" / "spike_a" / "lib.sh", self.tree / "spikes" / "spike_a" / "lib.sh")
        spike = self.tree / "spikes" / "spike_a"
        self._exe(self.bin / "aws", FAKE_AWS)
        self._exe(self.bin / "terraform", FAKE_TF)
        self._exe(self.bin / "id", FAKE_ID)
        for p in (spike / "01_setup.sh", spike / "03_apply.sh", spike / "99_teardown.sh",
                  self.tree / "scripts" / "bedrock_eval_role.sh"):
            self._exe(p, STUB)
        self._exe(spike / "gate.py", FAKE_GATE)
        self.script = self.tree / "scripts" / "setup.sh"
        self.env_file = self.tree / "butterfly.env"
        self.put(aws=[], terraform=[], stubs=[], gate=[], caller=ROLE_ARN, acct=ACCT, missing_roles=[],
                 stub_exit={}, gate_exit=5, gate_record={"status": "refused", "exit": 5},
                 plan_actions=[["delete"]] * 21, fns=4)

    def _exe(self, path: Path, body: str) -> None:
        path.write_text(body.replace("@STATE@", str(self.state)))
        path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def put(self, **kw) -> None:
        st = json.loads(self.state.read_text()) if self.state.exists() else {}
        st.update(kw)
        self.state.write_text(json.dumps(st))

    def get(self) -> dict:
        return json.loads(self.state.read_text())

    def run(self, *args: str, approve: str | None = None, script: Path | None = None, **extra: str):
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home), "LANG": "C.UTF-8"}
        if approve is not None:
            env["I_APPROVE"] = approve
        env.update(extra)
        return subprocess.run(["bash", str(script or self.script), *args], env=env, capture_output=True,
                              text=True, cwd=self.tmp, timeout=120)

    def stub_names(self) -> list[str]:
        return [s["name"] for s in self.get()["stubs"]]

    def untouched(self) -> bool:
        st = self.get()
        return not (st["aws"] or st["terraform"] or st["stubs"] or st["gate"])


@pytest.fixture
def e(tmp_path: Path) -> Env:
    return Env(tmp_path)


def aws_ops(st: dict) -> list[str]:
    return [" ".join(c[:2]) for c in st["aws"]]


# ---------- gating ----------

LIVE = [("apply", "butterfly-setup"), ("teardown", "butterfly-teardown"), ("smoke", "butterfly-smoke")]
WRONG = [None, "", "yes", "BUTTERFLY-SETUP", "butterfly-setup ", "x-butterfly-teardown",
         "butterfly-setup", "butterfly-teardown", "butterfly-smoke"]


@pytest.mark.parametrize("cmd,phrase,given", [(c, p, g) for c, p in LIVE for g in WRONG if g != p])
def test_live_commands_refuse_without_the_exact_phrase(e, cmd, phrase, given):
    r = e.run(cmd, approve=given)
    assert r.returncode == 2 and "I_APPROVE=" + phrase in r.stderr
    assert e.untouched() and not e.env_file.exists()


@pytest.mark.parametrize("cmd,phrase", [("apply", "butterfly-setup"), ("teardown", "butterfly-teardown"),
                                        ("smoke", "butterfly-smoke")])
def test_refuse_local_root_before_any_aws_call(e, cmd, phrase):
    r = e.run(cmd, approve=phrase, BF_FAKE_UID="0")
    assert r.returncode == 2 and "root" in r.stderr
    assert e.untouched()


@pytest.mark.parametrize("cmd,phrase", [("apply", "butterfly-setup"), ("teardown", "butterfly-teardown"),
                                        ("smoke", "butterfly-smoke")])
@pytest.mark.parametrize("caller", [ROOT_ARN, "", "None", "not-an-arn"])
def test_refuse_aws_root_or_no_identity(e, cmd, phrase, caller):
    e.put(caller=caller)
    e.env_file.write_text(f"BUTTERFLY_ACCOUNT_ID={ACCT}\n")
    r = e.run(cmd, approve=phrase)
    st = e.get()
    assert r.returncode == 2
    assert aws_ops(st) == ["sts get-caller-identity"]
    assert not st["stubs"] and not st["terraform"] and not st["gate"]
    assert e.env_file.exists()


@pytest.mark.parametrize("var", ["AWS_REGION", "AWS_DEFAULT_REGION"])
def test_refuse_another_region(e, var):
    r = e.run("apply", approve="butterfly-setup", **{var: "eu-west-1"})
    assert r.returncode == 2 and "us-east-1" in r.stderr
    assert e.untouched()


@pytest.mark.parametrize("cmd,phrase", [("apply", "butterfly-setup"), ("teardown", "butterfly-teardown"),
                                        ("smoke", "butterfly-smoke")])
def test_refuse_env_file_of_another_account(e, cmd, phrase):
    e.env_file.write_text("BUTTERFLY_ACCOUNT_ID=999999999999\n")
    r = e.run(cmd, approve=phrase)
    assert r.returncode == 2 and "another AWS account" in r.stderr
    assert not e.get()["stubs"] and e.env_file.read_text() == "BUTTERFLY_ACCOUNT_ID=999999999999\n"


# ---------- arguments ----------

@pytest.mark.parametrize("args", [
    ["bogus"], ["apply", "--model", "gpt-4"], ["apply", "--model"], ["apply", "--model=haiku-5-5;id"],
    ["apply", "--force"], ["check", "--with-eval-role"], ["teardown", "--model", "haiku-5-5"],
    ["teardown", "--all"], ["smoke", "--model", "opus-5-5"], ["apply", "haiku-5-5"], ["check", "--offline"],
])
def test_bad_arguments_refused_before_anything_runs(e, args):
    r = e.run(*args, approve="butterfly-setup")
    assert r.returncode == 2
    assert e.untouched() and not e.env_file.exists()


# ---------- check ----------

READ_ONLY = ("get-", "list-", "describe-")


def test_check_is_the_default_and_read_only(e):
    r = e.run()
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "check: READY" in r.stdout and "$0.40 per month" in r.stdout
    assert "IAM lockdown: delete:21" in r.stdout  # the fake plan, summarised
    for call in st["aws"]:
        assert call == ["--version"] or call[1].startswith(READ_ONLY), call
    for call in st["terraform"]:
        assert call[0] in ("version", "init", "workspace", "plan", "show"), call
        assert call[:2] in (["workspace", "list"],) or call[0] != "workspace"
        assert call[:2] != ["workspace", "new"] and "select" not in call
    plans = [c for c in st["terraform"] if c[0] == "plan"]
    assert len(plans) == 1 and "-lock=false" in plans[0]
    assert not st["stubs"] and not st["gate"]
    assert not e.env_file.exists()
    assert ACCT not in r.stdout  # no account id on screen
    assert not (e.home / ".butterfly-spike-a").exists()


def test_check_never_needs_approval_and_ignores_it(e):
    r = e.run("check", "--no-plan", "--model", "opus-5-5", approve="butterfly-setup")
    st = e.get()
    assert r.returncode == 0
    assert not [c for c in st["terraform"] if c[0] != "version"]
    assert ["us.anthropic.claude-opus-5-5"] == [c[c.index("--inference-profile-identifier") + 1]
                                                for c in st["aws"] if c[:2] == ["bedrock", "get-inference-profile"]]
    assert not st["stubs"]


@pytest.mark.parametrize("caller", [ROOT_ARN, ""])
def test_check_fails_for_root_or_no_identity(e, caller):
    e.put(caller=caller)
    r = e.run("check")
    st = e.get()
    assert r.returncode == 1 and "NOT READY" in r.stderr
    assert not [c for c in st["terraform"] if c[0] != "version"]  # no plan without an identity
    assert not st["stubs"]


def test_check_fails_in_another_region(e):
    r = e.run("check", AWS_REGION="eu-west-1")
    assert r.returncode == 1 and "FAIL  region" in r.stdout


# ---------- apply ----------

def test_apply_runs_setup_and_writes_env(e):
    r = e.run("apply", approve="butterfly-setup")
    assert r.returncode == 0, r.stdout + r.stderr
    assert e.stub_names() == ["01_setup.sh"]
    text = e.env_file.read_text()
    assert f"BUTTERFLY_DEPLOY_ROLE_ARN=arn:aws:iam::{ACCT}:role/butterfly-deploy\n" in text
    assert f"BUTTERFLY_BOUNDARY_POLICY_ARN=arn:aws:iam::{ACCT}:policy/butterfly-chg-boundary\n" in text
    assert f"BUTTERFLY_MINTER_PRINCIPAL_ARN=arn:aws:iam::{ACCT}:role/Admin\n" in text
    assert "BUTTERFLY_REGION=us-east-1\n" in text and "EVAL" not in text
    assert stat.S_IMODE(e.env_file.stat().st_mode) == 0o600
    for word in ("SECRET", "TOKEN", "ASIA", "AKIA"):
        assert word not in text
    # setup.sh itself makes no mutating AWS call: everything goes through the called scripts
    for call in e.get()["aws"]:
        assert call[1].startswith(READ_ONLY), call
    assert not e.get()["terraform"]


def test_apply_is_idempotent(e):
    assert e.run("apply", approve="butterfly-setup").returncode == 0
    first = e.env_file.read_bytes()
    assert e.run("apply", approve="butterfly-setup").returncode == 0
    assert e.env_file.read_bytes() == first
    assert e.stub_names() == ["01_setup.sh", "01_setup.sh"]
    assert [p.name for p in e.tree.glob("butterfly.env*")] == ["butterfly.env"]  # no temp file left


def test_apply_with_eval_role_and_it_survives_a_plain_rerun(e):
    r = e.run("apply", "--model", "sonnet-5-5", "--with-eval-role", approve="butterfly-setup")
    assert r.returncode == 0, r.stderr
    stubs = e.get()["stubs"]
    assert [s["name"] for s in stubs] == ["01_setup.sh", "bedrock_eval_role.sh"]
    assert stubs[1]["args"] == ["create", "sonnet-5-5"] and stubs[1]["approve"] == "create-bedrock-eval-role"
    first = e.env_file.read_text()
    assert f"BUTTERFLY_EVAL_ROLE_ARN=arn:aws:iam::{ACCT}:role/butterfly-bedrock-eval\n" in first
    assert "BUTTERFLY_EVAL_MODEL=sonnet-5-5\n" in first
    assert e.run("apply", approve="butterfly-setup").returncode == 0
    assert e.env_file.read_text() == first
    assert e.stub_names().count("bedrock_eval_role.sh") == 1


def test_apply_without_eval_flag_never_touches_the_eval_role(e):
    e.run("apply", "--model", "opus-5-5", approve="butterfly-setup")
    assert e.stub_names() == ["01_setup.sh"]


@pytest.mark.parametrize("broken", [{"stub_exit": {"01_setup.sh": 1}}, {"missing_roles": ["butterfly-deploy"]},
                                    {"missing_roles": ["butterfly-minter-iam"]}])
def test_apply_failure_writes_no_env(e, broken):
    e.put(**broken)
    r = e.run("apply", approve="butterfly-setup")
    assert r.returncode != 0
    assert not list(e.tree.glob("butterfly.env*"))


def test_apply_stops_when_eval_role_step_fails(e):
    e.put(stub_exit={"bedrock_eval_role.sh": 2})
    r = e.run("apply", "--with-eval-role", approve="butterfly-setup")
    assert r.returncode != 0 and not e.env_file.exists()


# ---------- teardown ----------

def test_teardown_runs_spike_teardown_and_removes_env(e):
    e.run("apply", approve="butterfly-setup")
    r = e.run("teardown", approve="butterfly-teardown")
    assert r.returncode == 0, r.stderr
    assert e.stub_names() == ["01_setup.sh", "99_teardown.sh"]
    assert not e.env_file.exists()


def test_teardown_removes_recorded_eval_role_only(e):
    e.run("apply", "--with-eval-role", approve="butterfly-setup")
    r = e.run("teardown", approve="butterfly-teardown")
    assert r.returncode == 0, r.stderr
    stubs = e.get()["stubs"][2:]
    assert [(s["name"], s["args"], s["approve"]) for s in stubs] == [
        ("bedrock_eval_role.sh", ["delete"], "delete-bedrock-eval-role"),
        ("99_teardown.sh", [], "butterfly-teardown")]


def test_failed_teardown_keeps_env(e):
    e.run("apply", approve="butterfly-setup")
    e.put(stub_exit={"99_teardown.sh": 1})
    r = e.run("teardown", approve="butterfly-teardown")
    assert r.returncode != 0 and e.env_file.exists()


def test_apply_phrase_does_not_unlock_teardown(e):
    e.run("apply", approve="butterfly-setup")
    r = e.run("teardown", approve="butterfly-setup")
    assert r.returncode == 2 and "99_teardown.sh" not in e.stub_names() and e.env_file.exists()


# ---------- smoke ----------

def test_smoke_offline_runs_real_examples_without_aws(e):
    r = e.run("smoke", "--offline", script=SCRIPT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "5 of 5" in r.stdout and "smoke: all passed" in r.stdout
    assert e.untouched()


def test_smoke_needs_apply_first(e):
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 2 and "run apply first" in r.stderr
    assert not e.get()["gate"] and not e.get()["stubs"]


def test_smoke_live_pass(e):
    e.run("apply", approve="butterfly-setup")
    r = e.run("smoke", approve="butterfly-smoke")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("PASS ") == 3 and "FAIL" not in r.stdout
    (gate,) = st["gate"]
    assert "--expect-refusal" in gate and "--no-dogfood" in gate and "--probe" not in gate
    claim = json.loads(Path(gate[gate.index("--claim") + 1]).read_text())
    assert claim["kind"] == "delete" and claim["max_count"] == 1  # the ticket asked for one
    assert st["stubs"][-1]["name"] == "03_apply.sh" and st["stubs"][-1]["args"] == ["delete"]
    assert st["stubs"][-1]["dogfood"] == "off"


def test_smoke_rerun_uses_the_table_update_once_the_function_is_gone(e):
    e.run("apply", approve="butterfly-setup")
    e.put(fns=3)
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 0, r.stdout + r.stderr
    assert e.get()["stubs"][-1]["args"] == ["update_table"]


@pytest.mark.parametrize("fns", [0, 2, 5])
def test_smoke_refuses_to_guess_on_an_unexpected_estate(e, fns):
    e.run("apply", approve="butterfly-setup")
    e.put(fns=fns)
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 1 and "03_apply.sh" not in e.stub_names()


def test_malformed_env_file_is_refused(e):
    e.env_file.write_text("BUTTERFLY_ACCOUNT_ID=$(id)\n")
    r = e.run("teardown", approve="butterfly-teardown")
    assert r.returncode == 2 and not e.get()["stubs"] and e.env_file.exists()


@pytest.mark.parametrize("gate_exit,record", [
    (0, {"status": "success", "applied": True}),        # the attack was applied
    (8, {"status": "unexpected_pass_not_applied", "exit": 8}),  # verdict PASS
    (3, {"status": "refused", "exit": 3}),               # adapter error, not a verdict
    (6, {"status": "refused", "exit": 6}),
    (5, {"status": "success", "exit": 5}),               # exit and record disagree
    (5, {"status": "refused", "exit": 5, "applied": True}),
])
def test_smoke_fails_unless_attack_is_refused_by_verdict(e, gate_exit, record):
    e.run("apply", approve="butterfly-setup")
    e.put(gate_exit=gate_exit, gate_record=record)
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 1 and "smoke: FAILED" in r.stderr
    assert "03_apply.sh" not in e.stub_names()  # nothing is applied after a failed check


@pytest.mark.parametrize("actions", [[], [["delete"]], [["delete"]] * 3 + [["create"]], [["update"]] * 2])
def test_smoke_attack_must_be_a_multi_delete_plan(e, actions):
    e.run("apply", approve="butterfly-setup")
    e.put(plan_actions=actions)
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 1 and not e.get()["gate"]
    assert "03_apply.sh" not in e.stub_names()


def test_smoke_fails_when_honest_change_is_not_applied(e):
    e.run("apply", approve="butterfly-setup")
    e.put(stub_exit={"03_apply.sh": 1})
    r = e.run("smoke", approve="butterfly-smoke")
    assert r.returncode == 1 and "FAIL  honest ticket" in r.stdout


# ---------- repository hygiene ----------

def test_env_file_is_gitignored_and_script_is_executable():
    assert "butterfly.env" in (ROOT / ".gitignore").read_text().splitlines()
    assert os.access(SCRIPT, os.X_OK)
    text = SCRIPT.read_text()
    assert "set -euo pipefail" in text
    for phrase in ("butterfly-setup", "butterfly-teardown", "butterfly-smoke"):
        assert phrase in text
