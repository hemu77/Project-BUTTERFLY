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
def has(part):  # which parts of a sandbox exist in the fake account
    return st["exists"] is True or part in (st["exists"] or [])
SANDBOX_ROLES = {"bf-spike-a-exec": "exec", "butterfly-deploy": "iam", "butterfly-plan": "iam",
                 "butterfly-developer": "iam", "butterfly-minter-iam": "iam", "bf-sbx-lambda-exec": "iam"}
if args == ["--version"]:
    out("aws-cli/2.15.0 Python/3.11 Linux")
svc, op = args[0], args[1]
if (svc, op) == ("sts", "get-caller-identity"):
    if not st["caller"]:
        err("Unable to locate credentials")
    out(st["caller"] if arg("--query") == "Arn" else st["acct"])
if (svc, op) == ("iam", "get-role"):
    name = arg("--role-name")
    if name in st["missing_roles"] or (name in SANDBOX_ROLES and not has(SANDBOX_ROLES[name])):
        err("An error occurred (NoSuchEntity)")
    out("arn:aws:iam::%s:role/%s" % (st["acct"], name))
if (svc, op) == ("iam", "get-policy"):
    if not has("iam"):
        err("An error occurred (NoSuchEntity)")
    out(arg("--policy-arn"))
if (svc, op) == ("iam", "get-role-policy"):
    out("ok") if has("iam") else err("An error occurred (NoSuchEntity)")
if (svc, op) == ("iam", "list-attached-role-policies"):
    out("1")
if (svc, op) == ("iam", "list-role-tags"):
    out("None" if arg("--role-name") in st["untagged"] else "a")
if (svc, op) == ("dynamodb", "list-tags-of-resource"):
    out("a")
if (svc, op) == ("lambda", "list-functions"):
    if not has("fns"):
        out("")
    out("\t".join(["bf-spike-a-fn-%d" % i for i in range(st["fns"])]
                  + ["bf-spike-a-bulk-%d" % i for i in range(20)] + ["bf-spike-a-other"]))
if (svc, op) == ("s3api", "head-bucket"):
    out("") if has("bucket") else err("An error occurred (404)")
if (svc, op) == ("ec2", "describe-security-groups"):
    out("sg-0abc123" if has("sg") else "")
if (svc, op) == ("bedrock", "get-inference-profile"):
    out("ACTIVE")
if (svc, op) == ("lambda", "get-function-configuration"):
    out("3")
if (svc, op) == ("dynamodb", "describe-table"):
    out("STANDARD") if has("table") else err("An error occurred (ResourceNotFoundException)")
out("")
'''

FAKE_TF = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
chdir = ([a[len("-chdir="):] for a in sys.argv[1:] if a.startswith("-chdir=")] or ["."])[0]
args = [a for a in sys.argv[1:] if not a.startswith("-chdir=")]
st["terraform"].append(args)
if args[:1] == ["import"]:  # record the address, and a local state file as real Terraform would
    st.setdefault("tf_addrs", {}).setdefault(chdir, []).append(args[-2])
    f = os.path.join(chdir, "terraform.tfstate")
    if os.path.basename(chdir) == "iam":
        f = os.path.join(chdir, "terraform.tfstate.d", "spike-a", "terraform.tfstate")
    os.makedirs(os.path.dirname(f), exist_ok=True)
    json.dump({"resources": [{}] * len(st["tf_addrs"][chdir])}, open(f, "w"))
json.dump(st, open(state_path, "w"))
if args[:1] in (["import"], ["apply"]) and args[0] in st["tf_fail"]:
    print("Error: " + args[0] + " failed", file=sys.stderr)
    sys.exit(1)
if args[:1] == ["version"]:
    print("Terraform v1.9.8")
elif args[:2] == ["workspace", "list"]:
    print("* default")
elif args[:2] == ["state", "list"] and "tf_addrs" in st:  # adopt tests: the state is what was imported
    print("\n".join(st["tf_addrs"].get(chdir, [])))
elif args[:2] == ["state", "list"]:
    print("\n".join(["aws_dynamodb_table.t"] + ["aws_lambda_function.fn[%d]" % i for i in range(st["fns"])]))
elif args[:2] == ["show", "-json"]:
    acts = st.get("restore_actions", [["create"]]) if "restore" in args[-1] else st["plan_actions"]
    print(json.dumps({"resource_changes": [{"change": {"actions": a}} for a in acts]}))
'''

FAKE_ID = '#!/usr/bin/env bash\n[ "$1" = -u ] && echo "${BF_FAKE_UID:-1000}"\n'

# Stands in for 01_setup.sh, 03_apply.sh, 99_teardown.sh and bedrock_eval_role.sh.
STUB = r'''#!/usr/bin/env python3
import json, os, sys
state_path = "@STATE@"
st = json.load(open(state_path))
name = os.path.basename(sys.argv[0])
tools_only = os.environ.get("SPIKE_TOOLS_ONLY")
st["stubs"].append({"name": name, "args": sys.argv[1:], "approve": os.environ.get("I_APPROVE"),
                    "dogfood": os.environ.get("DOGFOOD"), "tools_only": tools_only})
rc = st["stub_exit"].get(name, 0)
if name == "01_setup.sh" and rc == 0 and tools_only != "1":
    # a finished setup: the sandbox exists and this checkout's two Terraform states own it
    st["exists"] = True
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    for f in (os.path.join(here, "tf", "terraform.tfstate"),
              os.path.join(here, "..", "..", "infra", "envs", "sandbox", "iam", "terraform.tfstate.d",
                           "spike-a", "terraform.tfstate")):
        if not os.path.exists(f):
            os.makedirs(os.path.dirname(f), exist_ok=True)
            json.dump({"resources": [{}]}, open(f, "w"))
json.dump(st, open(state_path, "w"))
sys.exit(rc)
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
        self.tf_dir = self.tree / "spikes" / "spike_a" / "tf"
        self.iam_dir = self.tree / "infra" / "envs" / "sandbox" / "iam"  # real dirs: state files land here
        for d in (self.tree / "scripts", self.tf_dir, self.iam_dir, self.home, self.bin):
            d.mkdir(parents=True)
        for entry in ROOT.iterdir():  # examples, butterfly, engine, ... for the offline examples
            if entry.name not in ("scripts", "spikes", "infra", "butterfly.env", ".git"):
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
                 plan_actions=[["delete"]] * 21, fns=4, exists=False, untagged=[], tf_fail=[])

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

LIVE = [("apply", "butterfly-setup"), ("teardown", "butterfly-teardown"), ("smoke", "butterfly-smoke"),
        ("adopt", "butterfly-adopt")]
WRONG = [None, "", "yes", "BUTTERFLY-SETUP", "butterfly-setup ", "x-butterfly-teardown",
         "butterfly-setup", "butterfly-teardown", "butterfly-smoke", "butterfly-adopt", "butterfly-adopt "]


@pytest.mark.parametrize("cmd,phrase,given", [(c, p, g) for c, p in LIVE for g in WRONG if g != p])
def test_live_commands_refuse_without_the_exact_phrase(e, cmd, phrase, given):
    r = e.run(cmd, approve=given)
    assert r.returncode == 2 and "I_APPROVE=" + phrase in r.stderr
    assert e.untouched() and not e.env_file.exists()


@pytest.mark.parametrize("cmd,phrase", LIVE)
def test_refuse_local_root_before_any_aws_call(e, cmd, phrase):
    r = e.run(cmd, approve=phrase, BF_FAKE_UID="0")
    assert r.returncode == 2 and "root" in r.stderr
    assert e.untouched()


@pytest.mark.parametrize("cmd,phrase", LIVE)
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


@pytest.mark.parametrize("cmd,phrase", [("apply", "butterfly-setup"), ("adopt", "butterfly-adopt")])
@pytest.mark.parametrize("var", ["AWS_REGION", "AWS_DEFAULT_REGION"])
def test_refuse_another_region(e, var, cmd, phrase):
    r = e.run(cmd, approve=phrase, **{var: "eu-west-1"})
    assert r.returncode == 2 and "us-east-1" in r.stderr
    assert e.untouched()


@pytest.mark.parametrize("cmd,phrase", LIVE)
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
    ["adopt", "--model", "haiku-5-5"], ["adopt", "--force"], ["adopt", "bf-spike-a-fn-0"],
])
def test_bad_arguments_refused_before_anything_runs(e, args):
    r = e.run(*args, approve="butterfly-adopt" if args[0] == "adopt" else "butterfly-setup")
    assert r.returncode == 2
    assert e.untouched() and not e.env_file.exists()


# ---------- check ----------

READ_ONLY = ("get-", "list-", "describe-", "head-")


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


def test_smoke_offline_says_why_an_example_could_not_run(e):
    """Skipping `pip install` used to print only 'expected PASS, exit 1' for every example."""
    e._exe(e.bin / "python3", "#!/usr/bin/env bash\n"
           "echo \"ModuleNotFoundError: No module named 'jsonschema'\" >&2\nexit 1\n")
    r = e.run("smoke", "--offline", script=SCRIPT)
    assert r.returncode == 1 and "0 of 5" in r.stdout
    assert "No module named 'jsonschema'" in r.stderr


# macOS ships bash 3.2, whose `shopt -s inherit_errexit` fails with exactly this message.
OLD_BASH = '''shopt() {
  if [ "${2:-}" = inherit_errexit ]; then
    echo "shopt: inherit_errexit: invalid shell option name" >&2
    return 1
  fi
  builtin shopt "$@"
}
'''


def test_smoke_offline_runs_on_an_old_bash(e):
    shim = e.tmp / "old_bash.sh"
    shim.write_text(OLD_BASH)
    r = e.run("smoke", "--offline", script=SCRIPT, BASH_ENV=str(shim))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "smoke: all passed" in r.stdout and "inherit_errexit" not in r.stderr


@pytest.mark.parametrize("cmd,phrase", [*LIVE, ("check", None)])
def test_everything_else_refuses_an_old_bash(e, cmd, phrase):
    shim = e.tmp / "old_bash.sh"
    shim.write_text(OLD_BASH)
    r = e.run(cmd, approve=phrase, BASH_ENV=str(shim))
    assert r.returncode == 2 and "needs bash 4.4" in r.stderr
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


def test_smoke_rerun_recreates_the_worker_then_deletes_it(e):
    # DynamoDB allows two table class changes in 30 days, so a rerun never toggles the class: it
    # recreates fn-3 with the operator's credentials (create:1 only), then runs the same delete.
    e.run("apply", approve="butterfly-setup")
    e.put(fns=3, terraform=[])
    r = e.run("smoke", approve="butterfly-smoke")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert st["stubs"][-1]["args"] == ["delete"]
    (restore,) = [c for c in st["terraform"] if c[0] == "plan" and any("restore" in a for a in c)]
    assert "fn_count=4" in restore
    applies = [c for c in st["terraform"] if c[0] == "apply"]
    assert len(applies) == 1 and "restore" in applies[0][-1]
    assert "update_table" not in r.stdout + r.stderr


def test_smoke_rerun_refuses_a_restore_that_is_not_one_create(e):
    e.run("apply", approve="butterfly-setup")
    e.put(fns=3, terraform=[], restore_actions=[["create"], ["delete"]])
    r = e.run("smoke", approve="butterfly-smoke")
    st = e.get()
    assert r.returncode == 1 and "not create:1" in r.stderr
    assert not [c for c in st["terraform"] if c[0] == "apply"] and "03_apply.sh" not in e.stub_names()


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
    for phrase in ("butterfly-setup", "butterfly-teardown", "butterfly-smoke", "butterfly-adopt"):
        assert phrase in text


# ---------- an existing sandbox made by another checkout ----------

FOUND = "existing Butterfly sandbox found (created by another checkout)"
ESTATE_IMPORTS = ([(f"aws_lambda_function.fn[{i}]", f"bf-spike-a-fn-{i}") for i in range(4)]
                  + [(f"aws_lambda_function.bulk[{i}]", f"bf-spike-a-bulk-{i}") for i in range(20)]
                  + [("aws_dynamodb_table.t", "bf-spike-a-table"), ("aws_s3_bucket.b", f"bf-spike-a-{ACCT}"),
                     ("aws_security_group.sg", "sg-0abc123")])
M = "module.iam_workload."
IAM_IMPORTS = [
    (M + "aws_iam_policy.boundary", f"arn:aws:iam::{ACCT}:policy/butterfly-chg-boundary"),
    (M + "aws_iam_policy.minter_identity", f"arn:aws:iam::{ACCT}:policy/butterfly-minter-identity"),
    (M + "aws_iam_role.deploy", "butterfly-deploy"),
    (M + "aws_iam_role_policy.deploy", "butterfly-deploy:ceiling"),
    (M + "aws_iam_role.plan", "butterfly-plan"),
    (M + 'aws_iam_role_policy.readonly["plan"]', "butterfly-plan:readonly-with-data-read-deny"),
    (M + "aws_iam_role.developer", "butterfly-developer"),
    (M + 'aws_iam_role_policy.readonly["developer"]', "butterfly-developer:readonly-with-data-read-deny"),
    (M + "aws_iam_role.minter_iam[0]", "butterfly-minter-iam"),
    (M + "aws_iam_role_policy_attachment.minter_iam[0]",
     f"butterfly-minter-iam/arn:aws:iam::{ACCT}:policy/butterfly-minter-identity"),
    ("aws_iam_role.estate_lambda_exec", "bf-sbx-lambda-exec"),
]


def imports(st: dict) -> list[tuple[str, str]]:
    return [(c[-2], c[-1]) for c in st["terraform"] if c[0] == "import"]


def tf_applies(st: dict) -> list[list[str]]:
    return [c for c in st["terraform"] if c[0] == "apply"]


def foreign(e, **kw) -> None:
    """A whole sandbox exists in the account; this checkout's Terraform state is empty."""
    e.put(exists=True, tf_addrs={}, plan_actions=[["update"]] * 26, **kw)


def test_check_reports_a_sandbox_made_by_another_checkout(e):
    foreign(e)
    r = e.run("check")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert FOUND in r.stdout and "24 Lambda functions named bf-spike-a-*" in r.stdout
    for part in ("table bf-spike-a-table", "bucket bf-spike-a-<account>", "role bf-spike-a-exec",
                 "role butterfly-deploy", "policy butterfly-chg-boundary"):
        assert part in r.stdout
    assert "check: READY" in r.stdout
    assert "I_APPROVE=butterfly-adopt ./scripts/setup.sh adopt" in r.stdout
    assert "Next: I_APPROVE=butterfly-setup" not in r.stdout
    assert ACCT not in r.stdout
    for call in st["aws"]:
        assert call == ["--version"] or call[1].startswith(READ_ONLY), call
    assert not imports(st) and not tf_applies(st) and not st["stubs"]


def test_check_says_nothing_exists_on_a_fresh_account(e):
    r = e.run("check", "--no-plan")
    assert r.returncode == 0 and FOUND not in r.stdout
    assert "none in this account yet" in r.stdout
    assert "Next: I_APPROVE=butterfly-setup ./scripts/setup.sh apply" in r.stdout
    ops = aws_ops(e.get())
    for op in ("lambda list-functions", "dynamodb describe-table", "s3api head-bucket", "iam get-role",
               "iam get-policy"):
        assert op in ops


def test_check_knows_its_own_sandbox(e):
    assert e.run("apply", approve="butterfly-setup").returncode == 0
    r = e.run("check", "--no-plan")
    assert r.returncode == 0 and FOUND not in r.stdout and "butterfly-adopt" not in r.stdout
    assert "already set up by this checkout" in r.stdout
    assert "Next: I_APPROVE=butterfly-smoke ./scripts/setup.sh smoke" in r.stdout


@pytest.mark.parametrize("parts", [True, ["fns"], ["table"], ["bucket"], ["iam"], ["exec", "fns", "iam"]])
def test_apply_refuses_fast_when_the_sandbox_belongs_to_another_checkout(e, parts):
    import time
    e.put(exists=parts)
    t0 = time.monotonic()
    r = e.run("apply", approve="butterfly-setup")
    took = time.monotonic() - t0
    st = e.get()
    assert r.returncode == 2 and took < 10, (r.returncode, took, r.stderr)
    assert FOUND in r.stderr
    assert "I_APPROVE=butterfly-adopt ./scripts/setup.sh adopt" in r.stderr
    assert "I_APPROVE=butterfly-teardown ./scripts/setup.sh teardown" in r.stderr
    assert "checkout that created it" in r.stderr
    assert not st["terraform"] and not st["stubs"] and not e.env_file.exists()  # before any Terraform
    assert ACCT not in r.stderr
    for call in st["aws"]:
        assert call[1].startswith(READ_ONLY), call


def test_apply_refuses_when_only_one_root_is_owned(e):
    e.put(exists=True)
    (e.tf_dir / "terraform.tfstate").write_text('{"resources": [{}]}')  # the estate is ours, the IAM is not
    r = e.run("apply", approve="butterfly-setup")
    assert r.returncode == 2 and FOUND in r.stderr and not e.get()["stubs"]


@pytest.mark.parametrize("state", [None, "", "{}", '{"resources": []}', "not json"])
def test_an_empty_or_unreadable_state_file_owns_nothing(e, state):
    e.put(exists=["fns"])
    if state is not None:
        (e.tf_dir / "terraform.tfstate").write_text(state)
    r = e.run("apply", approve="butterfly-setup")
    assert r.returncode == 2 and FOUND in r.stderr and not e.get()["stubs"]


def test_apply_goes_ahead_when_only_the_tagged_execution_role_is_left(e):
    e.put(exists=["exec"])  # 01_setup.sh makes it outside Terraform and reuses it
    r = e.run("apply", approve="butterfly-setup")
    assert r.returncode == 0, r.stderr
    assert e.stub_names() == ["01_setup.sh"]


def test_adopt_imports_every_resource_then_finishes_setup(e):
    foreign(e)
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    got = imports(st)
    assert sorted(got[:27]) == sorted(ESTATE_IMPORTS)
    assert sorted(got[27:]) == sorted(IAM_IMPORTS) and len(got) == 38
    for c in st["terraform"]:
        if c[0] == "import":
            assert "-input=false" in c
    est = [c for c in st["terraform"] if c[0] == "import"][0]
    assert f"account_id={ACCT}" in est and f"exec_role_arn=arn:aws:iam::{ACCT}:role/bf-spike-a-exec" in est
    # the imported estate is settled by one saved, update-only plan; never an auto-approved apply here
    (plan,) = [c for c in st["terraform"] if c[0] == "plan"]
    for v in ("fn_count=4", "bulk_count=20", "fn0_timeout=3"):
        assert v in plan
    (applied,) = tf_applies(st)
    assert "-auto-approve" not in applied and applied[-1].endswith("adopt.tfplan")
    assert [(s["name"], s["tools_only"]) for s in st["stubs"]] == [("01_setup.sh", "1"), ("01_setup.sh", None)]
    order = [c[0] for c in st["terraform"]]
    assert order.index("import") < order.index("apply")
    text = e.env_file.read_text()
    assert f"BUTTERFLY_DEPLOY_ROLE_ARN=arn:aws:iam::{ACCT}:role/butterfly-deploy\n" in text
    assert "imported 38 resources; 0 were already" in r.stdout and "adopt: done" in r.stdout
    tfvars = json.loads((e.home / ".butterfly-spike-a" / "iam.tfvars.json").read_text())
    assert tfvars["minter_principal_arn"] == f"arn:aws:iam::{ACCT}:role/Admin"  # teardown needs this file
    # this checkout now owns the sandbox: check and apply agree
    assert e.run("apply", approve="butterfly-setup").returncode == 0
    assert FOUND not in e.run("check", "--no-plan").stdout


def test_adopt_is_idempotent(e):
    foreign(e)
    assert e.run("adopt", approve="butterfly-adopt").returncode == 0
    first = e.env_file.read_bytes()
    e.put(terraform=[], plan_actions=[["no-op"]] * 27)
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert not imports(st) and not tf_applies(st)
    assert "imported 0 resources; 38 were already" in r.stdout
    assert e.env_file.read_bytes() == first


def test_adopt_resumes_after_a_failed_import(e):
    foreign(e, tf_fail=["import"])
    r = e.run("adopt", approve="butterfly-adopt")
    assert r.returncode != 0 and "terraform import failed" in r.stderr
    assert not tf_applies(e.get()) and not e.env_file.exists()
    e.put(tf_fail=[], terraform=[])
    assert e.run("adopt", approve="butterfly-adopt").returncode == 0
    assert len(imports(e.get())) == 37  # the one recorded before the failure is not imported twice


def test_adopt_takes_the_estate_as_it_is_today(e):
    foreign(e, fns=3)  # the honest smoke change already deleted one function
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "aws_lambda_function.fn[3]" not in [a for a, _ in imports(st)]
    (plan,) = [c for c in st["terraform"] if c[0] == "plan"]
    assert "fn_count=3" in plan


def test_adopt_skips_iam_objects_that_do_not_exist(e):
    e.put(exists=["exec", "fns", "table", "bucket", "sg"], tf_addrs={}, plan_actions=[["update"]] * 26)
    r = e.run("adopt", approve="butterfly-adopt")
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(imports(e.get())) == sorted(ESTATE_IMPORTS)  # the full 01_setup.sh run then creates the IAM lockdown


@pytest.mark.parametrize("actions", [[["create"]], [["update"]] * 3 + [["delete"]], [["delete", "create"]]])
def test_adopt_applies_nothing_but_in_place_updates(e, actions):
    foreign(e)
    e.put(plan_actions=actions)
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode != 0 and "not in-place updates only" in r.stderr
    assert not tf_applies(st) and not e.env_file.exists()
    assert [s["tools_only"] for s in st["stubs"]] == ["1"]  # the full setup never ran


def test_adopt_refuses_when_there_is_nothing_to_adopt(e):
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode == 2 and "run apply instead" in r.stderr
    assert not st["terraform"] and not st["stubs"] and not e.env_file.exists()


@pytest.mark.parametrize("role", ["bf-spike-a-exec", "butterfly-deploy"])
def test_adopt_refuses_what_is_not_tagged_as_the_sandbox(e, role):
    foreign(e, untagged=[role])
    r = e.run("adopt", approve="butterfly-adopt")
    st = e.get()
    assert r.returncode == 2 and "not tagged butterfly-spike=a" in r.stderr
    assert not st["terraform"] and not st["stubs"]


@pytest.mark.parametrize("parts", [["fns", "exec"], ["table", "bucket", "exec"], ["fns", "table"]])
def test_adopt_refuses_an_incomplete_estate(e, parts):
    e.put(exists=parts, tf_addrs={})
    r = e.run("adopt", approve="butterfly-adopt")
    assert r.returncode == 2 and not imports(e.get()) and not e.env_file.exists()


def test_adopt_changes_aws_only_through_terraform_and_setup(e):
    foreign(e)
    assert e.run("adopt", approve="butterfly-adopt").returncode == 0
    for call in e.get()["aws"]:
        assert call[1].startswith(READ_ONLY), call


def test_applies_are_time_boxed_and_lambda_creates_give_up_early():
    setup = (ROOT / "spikes" / "spike_a" / "01_setup.sh").read_text()
    assert setup.count("timeout -k 30 900 terraform -chdir=") == 2
    assert not [ln for ln in setup.splitlines() if " apply " in ln and "terraform" in ln and "timeout" not in ln]
    assert setup.index("SPIKE_TOOLS_ONLY") < setup.index("aws iam create-role")  # tools only: before any change
    text = SCRIPT.read_text()
    assert "timeout -k 30 900 terraform" in text and "timeout -k 30 300 terraform" in text
    hcl2 = pytest.importorskip("hcl2")
    with (ROOT / "spikes" / "spike_a" / "tf" / "main.tf").open() as f:
        doc = hcl2.load(f)
    fns = [body for res in doc["resource"] for kind, named in res.items() if kind == "aws_lambda_function"
           for body in named.values()]
    assert len(fns) == 2
    for body in fns:
        assert body["timeouts"][0]["create"] == "3m"
