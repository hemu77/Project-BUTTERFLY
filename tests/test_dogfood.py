"""Locked dogfood log, end to end and offline (PLAN.md WP5 "write the locked dogfood entry", WP7
"dogfood hash chain verifies, 15+ real changes"; AGENTS.md "Dogfood").

Covers: every authorize outcome appends exactly one entry, the PASS entry exists before any key,
a failed log write refuses (fail closed), the author-written change files of spikes/dogfood drive
the expected verdicts through the real Runner, the chain exports and verifies, the bucket
Terraform matches the Python name and the ledger retention, and run_changes.sh refuses without
approval.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess

import pytest

from engine.lookups import FakeEstate
from engine.signatures import (
    butterfly_arn_patterns, dogfood_bucket_name, iam_arn_glob, is_butterfly_resource,
)
from engine.types import Action, BackupStatus, Change, Claim, Outcome
from minter.ledger import RETENTION, DogfoodLog, MemoryStore
from minter.runner import DOGFOOD_WRITE_FAILED, AuthorizationStore, ConfirmedClaim, RunRefused, Runner
from tests.test_runner import CONFIRMATION, HASH, Scenario

ROOT = Path(__file__).resolve().parents[1]
DOGFOOD = ROOT / "spikes" / "dogfood"
MODULE = ROOT / "infra" / "modules" / "dogfood_log"
TF = shutil.which("terraform")
ACCT = "111122223333"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


changes = _load("dogfood_changes", DOGFOOD / "changes.py")


class CountingLog:
    """DogfoodLog over a MemoryStore that counts append calls and can be made to fail."""

    def __init__(self, fail: bool = False):
        self.store = MemoryStore()
        self.log = DogfoodLog(self.store)
        self.calls: list[tuple[str, str, str]] = []
        self.fail = fail

    def append(self, ticket_hash, plan_hash, outcome, now):
        self.calls.append((ticket_hash, plan_hash, outcome))
        if self.fail:
            raise ConnectionError("S3 unavailable")
        return self.log.append(ticket_hash, plan_hash, outcome, now)


@pytest.fixture
def scenario(tmp_path):
    s = Scenario(tmp_path)
    s.dogfood = CountingLog()
    return s


def _authorizations(s) -> int:
    with sqlite3.connect(s.path) as db:
        return db.execute("SELECT COUNT(*) FROM authorizations").fetchone()[0]


# ---- runner wiring -------------------------------------------------------------------------------

def test_pass_writes_one_entry_before_the_authorization_and_the_key(scenario):
    seen_at_issue = []
    scenario.on_issue = lambda: seen_at_issue.append(scenario.dogfood.log.entries())
    nonce = scenario.authorize()
    assert scenario.dogfood.calls == [("a" * 64, HASH, "PASS")]
    assert scenario.runner().apply(nonce, scenario.source) == "applied"
    # one entry per authorize: apply re-checks but writes nothing, and the PASS entry was there first
    assert len(scenario.dogfood.calls) == 1
    (entries,) = seen_at_issue
    assert [(e["seq"], e["outcome"], e["plan_hash"], e["ticket_hash"]) for e in entries] == \
        [(0, "PASS", HASH, "a" * 64)]
    assert scenario.dogfood.log.verify() == (True, None)


def test_runner_exposes_the_entry_it_wrote(scenario):
    runner = scenario.runner()
    runner.authorize(scenario.source, HASH, CONFIRMATION)
    assert runner.last_dogfood_entry == scenario.dogfood.log.entries()[-1]


@pytest.mark.parametrize("defect,outcome", [
    ("refuse", "REFUSE"), ("needs_two", "NEEDS-TWO"), ("unknown", "UNKNOWN"),
    ("show_fails", "UNKNOWN"), ("builder_unsupported", "UNKNOWN"), ("snapshot_differs", "UNKNOWN"),
])
def test_every_refused_outcome_writes_exactly_one_entry(scenario, defect, outcome, monkeypatch):
    from dataclasses import replace
    if defect == "refuse":
        scenario.groups["api"]["min_capacity"] = 5
    elif defect == "needs_two":
        scenario.update({"tags.role": "reader"})
        change = scenario.plan["resource_changes"][0]["change"]
        change["after"] = {**change["before"], "tags": {**change["before"]["tags"], "role": "reader"}}
        scenario.confirmed = replace(scenario.confirmed, claim=replace(
            scenario.confirmed.claim, attributes=("tags.role",)))
    elif defect == "unknown":
        scenario.groups.clear()
    elif defect == "show_fails":
        def boom(_):
            raise RunRefused("Terraform could not decode saved plan")
        scenario.on_show = boom
    elif defect == "builder_unsupported":  # verdict PASS, then the policy builder refuses
        from minter.action_map import Unsupported

        def unsupported(*_a, **_k):
            raise Unsupported("outside the v1 must tier")
        monkeypatch.setattr("minter.runner.build_policy", unsupported)
    elif defect == "snapshot_differs":
        scenario.source.write_bytes(b"another plan")
    with pytest.raises(RunRefused) as e:
        scenario.authorize()
    assert str(e.value) != DOGFOOD_WRITE_FAILED
    assert scenario.dogfood.calls == [("a" * 64, HASH, outcome)]
    assert scenario.issued == scenario.applied == []
    assert _authorizations(scenario) == 0
    if defect in ("refuse", "needs_two", "unknown"):
        assert str(e.value) == f"saved plan verdict is {outcome}"


@pytest.mark.parametrize("defect", ["unconfirmed", "wrong_approval_hash", "bad_ticket_hash", "bad_plan_hash"])
def test_no_entry_without_a_trusted_confirmation(scenario, defect):
    from dataclasses import replace
    plan_hash = HASH
    if defect == "unconfirmed":
        scenario.confirmed = None
    elif defect == "wrong_approval_hash":
        scenario.confirmed = replace(scenario.confirmed, approved_plan_hash="b" * 64)
    elif defect == "bad_ticket_hash":
        scenario.confirmed = replace(scenario.confirmed, claim=replace(scenario.confirmed.claim, ticket_hash="x"))
    else:
        plan_hash = "not a hash"
    with pytest.raises(RunRefused):
        scenario.runner().authorize(scenario.source, plan_hash, CONFIRMATION)
    assert scenario.dogfood.calls == []


def test_log_failure_on_pass_refuses_before_any_authorization_or_key(scenario):
    scenario.dogfood = CountingLog(fail=True)
    with pytest.raises(RunRefused, match=f"^{DOGFOOD_WRITE_FAILED}$"):
        scenario.authorize()
    assert scenario.dogfood.calls == [("a" * 64, HASH, "PASS")]  # exactly one attempt
    assert _authorizations(scenario) == 0
    assert scenario.issued == scenario.applied == []


def test_log_failure_on_a_refusal_still_refuses_and_reports_the_log(scenario):
    scenario.dogfood = CountingLog(fail=True)
    scenario.groups["api"]["min_capacity"] = 5
    with pytest.raises(RunRefused, match=f"^{DOGFOOD_WRITE_FAILED}$"):
        scenario.authorize()
    assert scenario.dogfood.calls == [("a" * 64, HASH, "REFUSE")]
    assert scenario.issued == []


def test_broken_existing_chain_refuses_the_next_change(scenario):
    scenario.dogfood.log.append("a" * 64, HASH, "PASS", scenario.now)
    scenario.dogfood.store.simulate_delete_marker("dogfood/00000000.json")
    with pytest.raises(RunRefused, match=f"^{DOGFOOD_WRITE_FAILED}$"):
        scenario.authorize()
    assert _authorizations(scenario) == 0


def test_runner_requires_an_explicit_dogfood_choice(scenario):
    import inspect
    p = inspect.signature(Runner.__init__).parameters["dogfood"]
    assert p.default is inspect.Parameter.empty and p.kind is inspect.Parameter.KEYWORD_ONLY


# ---- the author-written changes through the real runner ---------------------------------------------

def _fn(key, region="us-east-1"):
    name = f"bf-dogfood-fn-{key}"
    tags = {"env": "test", "role": "worker", "min_capacity": "1", "group": "dogfood-fn"}
    return f'aws_lambda_function.fn["{key}"]', "aws_lambda_function", {
        "arn": f"arn:aws:lambda:{region}:{ACCT}:function:{name}", "function_name": name, "memory_size": 128,
        "timeout": 3, "runtime": "python3.12", "handler": "lambda_function.handler",
        "tags": tags, "tags_all": {**tags, "butterfly-dogfood": "canary"}}


def _tbl(key, v):
    name = f"bf-dogfood-tbl-{key}"
    tags = {"env": "test", "role": v["role"], "min_capacity": "1", "group": "dogfood-tbl", "note": v["note"]}
    return f'aws_dynamodb_table.t["{key}"]', "aws_dynamodb_table", {
        "arn": f"arn:aws:dynamodb:us-east-1:{ACCT}:table/{name}", "name": name, "billing_mode": "PAY_PER_REQUEST",
        "hash_key": "id", "tags": tags, "tags_all": {**tags, "butterfly-dogfood": "canary"}}


def _sg(key):
    name = f"bf-dogfood-sg-{key}"
    tags = {"env": "test", "role": "worker", "min_capacity": "1", "group": "dogfood-sg"}
    return f'aws_security_group.sg["{key}"]', "aws_security_group", {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT}:security-group/sg-0abc{key}", "id": f"sg-0abc{key}", "name": name,
        "tags": tags, "tags_all": {**tags, "butterfly-dogfood": "canary"}}


def _resources(state):
    out = {}
    for k in state["functions"]:
        a, t, v = _fn(k)
        out[a] = (t, v)
    for k, v in state["tables"].items():
        a, t, val = _tbl(k, v)
        out[a] = (t, val)
    for k in state["security_groups"]:
        a, t, v = _sg(k)
        out[a] = (t, v)
    return out


def _plan(current, desired) -> dict:
    """The saved-plan JSON Terraform would show for spikes/dogfood/tf going from current to desired."""
    before, after = _resources(current), _resources(desired)
    rcs = []
    for addr in sorted(before):
        t, b = before[addr]
        if addr not in after:
            ch = {"actions": ["delete"], "before": b, "after": None, "after_unknown": False,
                  "before_sensitive": {}, "after_sensitive": False}
        elif after[addr][1] != b:
            ch = {"actions": ["update"], "before": b, "after": after[addr][1], "after_unknown": {},
                  "before_sensitive": {}, "after_sensitive": {}}
        else:
            continue
        rtype, name = addr.split("[")[0].split(".")
        rcs.append({"address": addr, "mode": "managed", "type": t, "name": name,
                    "index": addr.split('"')[1], "provider_name": "registry.terraform.io/hashicorp/aws",
                    "change": ch})
    assert not set(after) - set(before), "the dogfood run never creates through Butterfly"
    return {"format_version": "1.2", "terraform_version": "1.9.8", "planned_values": {"root_module": {}},
            "resource_changes": rcs, "configuration": {"root_module": {}}}


def _claim(raw: dict) -> Claim:
    return Claim(ticket_hash=raw["ticket_hash"], kind=Action(raw["kind"]), type=raw["type"],
                 selector=raw["selector"], max_count=raw["max_count"], env=tuple(raw["env"]),
                 attributes=tuple(raw.get("attributes", ())), attribute_values=raw.get("attribute_values"),
                 confirmed_by_author=raw["confirmed_by_author"] is True)


EXPECTED_REFUSALS = {
    "01-refuse-wrong-env": "REFUSE", "02-refuse-over-select": "REFUSE",
    "03-needs-two-protected-tag": "NEEDS-TWO", "04-unknown-sg-delete": "UNKNOWN",
}


def _drive(tmp_path, log) -> list[tuple[str, str]]:
    """Run every change in spikes/dogfood/changes through the real Runner; apply = adopt desired."""
    schema = json.loads((ROOT / "engine/fixtures_aws_schema_subset.json").read_bytes())
    target = dict(account_id=ACCT, region="us-east-1", state_bucket=f"bf-spike-a-{ACCT}",
                  state_key="spike-a/no-remote-state", butterfly_arns=butterfly_arn_patterns(ACCT, "us-east-1"))
    staging = tmp_path / "staging"
    staging.mkdir()
    now = datetime(2026, 11, 25, 12, tzinfo=UTC)
    results = []
    current = None
    for i, (d, expect) in enumerate(changes.steps()):
        desired = json.loads((d / "desired.tfvars.json").read_text())
        if expect == "setup":
            current = desired
            continue
        plan_json = _plan(current, desired)
        data = json.dumps(plan_json).encode()
        src = tmp_path / f"{d.name}.tfplan"
        src.write_bytes(data)
        plan_hash = sha256(data).hexdigest()
        claim = _claim(changes.claim(d))
        cid = f"dogfood-{d.name}"
        conf = ConfirmedClaim(cid, "author", claim, plan_hash)
        groups = {"dogfood-fn": {"count": len(current["functions"]), "min_capacity": 1},
                  "dogfood-tbl": {"count": len(current["tables"]), "min_capacity": 1},
                  "dogfood-sg": {"count": len(current["security_groups"]), "min_capacity": 1}}
        backups = {f'aws_dynamodb_table.t["{k}"]': BackupStatus(f'aws_dynamodb_table.t["{k}"]', True, False)
                   for k in current["tables"]}  # PITR; security groups have no backup lookup
        applied = []

        @contextmanager
        def issue(policy, path, expires_at):
            assert log.entries()[-1]["outcome"] == "PASS"  # the entry is there before the key
            yield "key"

        runner = Runner(
            store=AuthorizationStore(tmp_path / "auth.sqlite"), staging=staging,
            confirm=lambda c, conf=conf: conf if c == conf.confirmation_id else None,
            show=lambda snap: json.loads(snap.read_bytes()), issue=issue,
            apply=lambda snap, key: applied.append(snap.read_bytes()) or 0,
            estate=FakeEstate({"groups": groups, "backups": backups}), provider_schema=schema,
            policy_target=target, author_daily_used=lambda _: 0, findings=lambda _p, _t: (),
            dogfood=log, clock=lambda: now + timedelta(minutes=i))
        try:
            runner.apply(runner.authorize(src, plan_hash, cid), src)
            outcome = "PASS"
        except RunRefused as e:
            assert str(e).startswith("saved plan verdict is "), (d.name, str(e))
            outcome = str(e).removeprefix("saved plan verdict is ")
        entry = log.entries()[-1]
        assert (entry["ticket_hash"], entry["plan_hash"], entry["outcome"]) == (claim.ticket_hash, plan_hash, outcome)
        if outcome == "PASS":
            assert applied == [data]
            current = desired
        results.append((d.name, outcome))
    return results


def test_author_written_changes_give_the_expected_verdicts_and_a_verified_chain(tmp_path):
    log = DogfoodLog(MemoryStore())
    results = _drive(tmp_path, log)
    for name, outcome in results:
        expect = (changes.CHANGES / name / "expect").read_text().strip()
        assert outcome == (EXPECTED_REFUSALS[name] if expect == "refuse" else "PASS"), name
    assert {o for _, o in results} == {"PASS", "REFUSE", "NEEDS-TWO", "UNKNOWN"}
    assert sum(o == "PASS" for _, o in results) >= 15
    assert log.verify() == (True, None)
    assert [e["seq"] for e in log.entries()] == list(range(len(results)))


def test_export_writes_dogfood_md_and_enforces_min_pass_and_anchors(tmp_path, capsys):
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    store = MemoryStore()
    log = DogfoodLog(store)
    _drive(tmp_path, log)
    out = tmp_path / "DOGFOOD.md"
    assert export.main(["--bucket", "b", "--out", str(out), "--min-pass", "15"], store=store) == 0
    count, head = log.head()
    assert capsys.readouterr().out.strip() == f"Dogfood-Head: {count} {head}"
    text = out.read_text()
    assert text.count("| PASS |") == 15 and "Chain verified: 19 entries" in text
    assert "| NEEDS-TWO |" in text and "| UNKNOWN |" in text and "| REFUSE |" in text
    out.unlink()
    assert export.main(["--bucket", "b", "--out", str(out), "--min-pass", "16"], store=store) == 4
    assert export.main(["--bucket", "b", "--out", str(out), "--expect-head", f"{count}:{'f' * 64}"],
                       store=store) == 3
    assert not out.exists()
    store.simulate_delete_marker("dogfood/00000005.json")  # someone removes one change
    assert export.main(["--bucket", "b", "--out", str(out)], store=store) == 2
    assert not out.exists()


# ---- change files ------------------------------------------------------------------------------------

def test_change_files_check_clean():
    assert changes.check() == []
    found = changes.steps()
    assert sum(e == "apply" for _, e in found) >= changes.MIN_APPLIES == 15


def test_claim_hash_is_the_ticket_bytes():
    d = changes.CHANGES / "05-delete-fn-00"
    assert changes.claim(d)["ticket_hash"] == sha256((d / "ticket.md").read_bytes()).hexdigest()


def test_canary_names_are_never_butterfly_resources():
    tf = (DOGFOOD / "tf" / "main.tf").read_text()
    names = re.findall(r'(?:function_name|name)\s*=\s*"([^"]+)"', tf)
    assert names and not [n for n in names if n.lower().startswith("butterfly")]
    assert not re.search(r'resource\s+"aws_iam_', tf)


@pytest.mark.parametrize("defect", ["gap", "no_body", "hash_in_claim", "too_few", "no_change", "bad_expect"])
def test_change_check_catches_defects(tmp_path, defect):
    root = tmp_path / "changes"
    shutil.copytree(changes.CHANGES, root)
    if defect == "gap":
        (root / "07-delete-fn-02").rename(root / "21-delete-fn-02")
    elif defect == "no_body":
        (root / "05-delete-fn-00" / "ticket.md").write_text("# Delete\n")
    elif defect == "hash_in_claim":
        p = root / "05-delete-fn-00" / "claim.json"
        p.write_text(json.dumps({**json.loads(p.read_text()), "ticket_hash": "a" * 64}))
    elif defect == "too_few":
        (root / "19-delete-tbl-2" / "expect").write_text("refuse\n")
    elif defect == "no_change":
        shutil.copy(root / "05-delete-fn-00" / "desired.tfvars.json", root / "06-delete-fn-01" / "desired.tfvars.json")
    elif defect == "bad_expect":
        (root / "05-delete-fn-00" / "expect").write_text("maybe\n")
    assert changes.check(root)


# ---- run_changes.sh ----------------------------------------------------------------------------------

@pytest.fixture
def fake_path(tmp_path):
    """aws, terraform and python on PATH that only log; the script must refuse before any of them."""
    b = tmp_path / "bin"
    b.mkdir()
    log = tmp_path / "calls.log"
    for tool in ("aws", "terraform"):
        (b / tool).write_text(f'#!/usr/bin/env bash\necho "{tool} $*" >> "{log}"\nexit 0\n')
        (b / tool).chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_") and k != "I_APPROVE"}
    env.update(PATH=f"{b}:{env['PATH']}", HOME=str(tmp_path / "home"))
    return env, log


def _run_script(args, env):
    return subprocess.run(["bash", str(DOGFOOD / "run_changes.sh"), *args], env=env,
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("args", [[], ["nope"], ["run", "extra"]])
def test_script_usage_errors(fake_path, args):
    env, log = fake_path
    r = _run_script(args, env)
    assert r.returncode == 2 and "run_changes.sh check" in r.stderr
    assert not log.exists()


@pytest.mark.parametrize("cmd,phrase,given", [
    ("setup", "run-dogfood-changes", None), ("run", "run-dogfood-changes", None),
    ("run", "run-dogfood-changes", "yes"), ("teardown", "destroy-dogfood-canaries", "run-dogfood-changes"),
])
def test_script_refuses_without_the_exact_approval(fake_path, cmd, phrase, given):
    env, log = fake_path
    if given:
        env["I_APPROVE"] = given
    r = _run_script([cmd], env)
    assert r.returncode == 2 and f"I_APPROVE={phrase}" in r.stderr
    assert not log.exists()  # no aws, no terraform


def test_script_check_is_offline(fake_path):
    env, log = fake_path
    r = _run_script(["check"], env)
    assert r.returncode == 0, r.stderr
    assert "15 to apply, 4 deliberate refusals" in r.stdout
    assert not log.exists()


def test_script_gates_every_change_and_never_applies_a_refusal():
    s = (DOGFOOD / "run_changes.sh").read_text()
    code = [l for l in s.splitlines() if not l.lstrip().startswith("#")]
    gates = [l.strip() for l in code if re.search(r'\bgate "', l)]
    assert gates == ['DOGFOOD=1 gate "dogfood-$name" "$claim" "$plan" "$DRESULTS/gate.json"',
                     'DOGFOOD=1 GATE_EXPECT_REFUSAL=1 gate "dogfood-$name" "$claim" "$plan" "$DRESULTS/gate.json"']
    # the only applies outside the gate are the setup (create) and the teardown (destroy)
    applies = [l.strip() for l in code if re.search(r"\btf (apply|destroy)\b", l)]
    assert applies == ["tf apply -input=false -auto-approve $(tf_vars 00-setup)",
                       "tf destroy -input=false -auto-approve $(tf_vars 00-setup)"]
    assert "guard_not_root" in s and "--min-pass" in s and "check_log_bucket" in s
    assert "8) die" in s  # an unexpected PASS on a refusal step stops the run


# ---- gate.py wiring -------------------------------------------------------------------------------

gate = _load("spike_gate_dogfood", ROOT / "spikes" / "spike_a" / "gate.py")


def test_gate_maps_a_log_failure_to_its_own_exit_code():
    assert gate._refusal_code(RunRefused(DOGFOOD_WRITE_FAILED)) == 7
    assert gate._refusal_code(RunRefused("saved plan verdict is NEEDS-TWO")) == 5


def test_gate_log_uses_the_shared_bucket_name_and_the_callers_client():
    from botocore.stub import Stubber
    import boto3
    c = boto3.client("s3", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    log = gate._dogfood_log(c, ACCT)
    store = log._store
    assert store._bucket == dogfood_bucket_name(ACCT) == f"butterfly-dogfood-{ACCT}" and store._s3 is c
    with Stubber(c) as stub:
        stub.add_response("get_bucket_versioning", {"Status": "Enabled"}, {"Bucket": dogfood_bucket_name(ACCT)})
        store._require_versioning()


def test_gate_builds_the_log_from_the_caller_session_not_a_minted_key():
    src = (ROOT / "spikes" / "spike_a" / "gate.py").read_text()
    main = src[src.index("def main()"):]
    log_at = main.index('_dogfood_log(boto3.client("s3", region_name=REGION), account) if a.dogfood else None')
    assert log_at < main.index("def issue(") and "dogfood=dogfood)" in main
    issue = main[main.index("def issue("):main.index("def apply(")]
    assert "dogfood" not in issue and "s3" not in issue
    # --expect-refusal returns before runner.apply: no key exists for a refusal step
    exp = main.index("if a.expect_refusal:")
    assert exp < main.index("rc = runner.apply(nonce, plan)")


@pytest.mark.parametrize("argv,ok", [
    ([], False), (["--dogfood"], True), (["--no-dogfood"], True), (["--dogfood", "--no-dogfood"], False),
])
def test_gate_requires_an_explicit_log_choice(monkeypatch, argv, ok, capsys, tmp_path):
    base = ["gate.py", "--label", "l", "--claim", "c", "--saved-plan", "p", "--tf-dir", "t",
            "--state-dir", str(tmp_path), "--record", "r"]
    monkeypatch.setattr("sys.argv", base + argv)

    class Stop(Exception):
        pass

    def stop(*_a, **_k):
        raise Stop
    monkeypatch.setattr(gate.boto3, "client", stop)
    with pytest.raises(Stop if ok else SystemExit):
        gate.main()


def test_lib_gate_passes_the_log_choice():
    lib = (ROOT / "spikes" / "spike_a" / "lib.sh").read_text()
    assert 'if [ "${DOGFOOD:-0}" = 1 ]; then args+=(--dogfood); else args+=(--no-dogfood); fi' in lib
    assert 'if [ "${GATE_EXPECT_REFUSAL:-0}" = 1 ]; then args+=(--expect-refusal); fi' in lib


# ---- the bucket ----------------------------------------------------------------------------------

def test_terraform_bucket_name_is_the_python_name():
    tf = (MODULE / "main.tf").read_text()
    m = re.search(r'bucket_name = "\$\{var\.butterfly_prefix\}-dogfood-\$\{var\.account_id\}"', tf)
    assert m, "bucket name expression changed: update engine.signatures.dogfood_bucket_name and this test"
    prefix = re.search(r'variable "butterfly_prefix".*?default\s*=\s*"([^"]+)"', (MODULE / "variables.tf").read_text(), re.S)[1]
    assert f"{prefix}-dogfood-{ACCT}" == dogfood_bucket_name(ACCT)
    with pytest.raises(ValueError):
        dogfood_bucket_name("123")


def test_terraform_retention_equals_the_ledger():
    v = (MODULE / "variables.tf").read_text()
    block = v[v.index('variable "retention_days"'):]
    assert int(re.search(r"default\s*=\s*(\d+)", block)[1]) == RETENTION.days == 1
    assert RETENTION == timedelta(days=RETENTION.days)
    assert 'mode = "GOVERNANCE"' in (MODULE / "main.tf").read_text()


def test_dogfood_bucket_is_butterfly_own_everywhere():
    """One source: the existing `arn:aws:s3:::butterfly-*` pattern covers the log; no extra entry."""
    pats = butterfly_arn_patterns(ACCT, "us-east-1")
    arn = f"arn:aws:s3:::{dogfood_bucket_name(ACCT)}"
    assert any(iam_arn_glob(p).fullmatch(arn) for p in pats)
    assert any(iam_arn_glob(p).fullmatch(arn + "/dogfood/00000000.json") for p in pats)
    ch = Change(address="aws_s3_bucket.log", type="aws_s3_bucket", action=Action.DELETE,
                name=dogfood_bucket_name(ACCT), arn=arn, group=None, env="test", role=None)
    assert is_butterfly_resource(ch)


def _render_module(tmp_path) -> dict:
    root = tmp_path / "render"
    root.mkdir()
    (root / "main.tf").write_text(f'''
provider "aws" {{
  region                      = "us-east-1"
  access_key                  = "AKIAFAKEFAKEFAKEFAKE"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}}
module "m" {{
  source                = "{MODULE.as_posix()}"
  account_id            = "{ACCT}"
  writer_principal_arns = ["arn:aws:iam::{ACCT}:role/minter"]
}}
''')
    env = dict(os.environ)
    cache = Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or Path.home() / ".terraform.d" / "plugin-cache")
    cache.mkdir(parents=True, exist_ok=True)
    env.update(TF_PLUGIN_CACHE_DIR=str(cache), AWS_EC2_METADATA_DISABLED="true", TF_IN_AUTOMATION="1")
    for k in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(k, None)
    run = lambda *a: subprocess.run([TF, *a], cwd=root, env=env, capture_output=True, text=True)
    init = run("init", "-input=false", "-no-color")
    if init.returncode != 0:
        if any(m in init.stdout + init.stderr for m in ("Failed to query available provider", "could not connect",
                                                         "Failed to install provider", "no such host")):
            pytest.skip("cannot download the AWS provider (no network)")
        pytest.fail(init.stdout + init.stderr)
    plan = run("plan", "-refresh=false", "-input=false", "-no-color", "-out=p.bin")
    assert plan.returncode == 0, plan.stdout + plan.stderr
    show = run("show", "-json", "p.bin")
    return {r["address"].removeprefix("module.m."): r["values"]
            for r in json.loads(show.stdout)["planned_values"]["root_module"]["child_modules"][0]["resources"]}


@pytest.mark.skipif(TF is None, reason="terraform not installed")
def test_rendered_bucket_is_locked_private_encrypted_and_minter_only(tmp_path):
    r = _render_module(tmp_path)
    name = dogfood_bucket_name(ACCT)
    assert r["aws_s3_bucket.log"]["bucket"] == name and r["aws_s3_bucket.log"]["object_lock_enabled"] is True
    assert r["aws_s3_bucket.log"]["force_destroy"] is False
    assert r["aws_s3_bucket.log"]["tags"]["project"] == "butterfly"
    assert r["aws_s3_bucket_versioning.log"]["versioning_configuration"][0]["status"] == "Enabled"
    ret = r["aws_s3_bucket_object_lock_configuration.log"]["rule"][0]["default_retention"][0]
    assert (ret["mode"], ret["days"]) == ("GOVERNANCE", RETENTION.days)
    pab = r["aws_s3_bucket_public_access_block.log"]
    assert all(pab[k] is True for k in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                                         "restrict_public_buckets"))
    sse = r["aws_s3_bucket_server_side_encryption_configuration.log"]["rule"][0]
    assert sse["apply_server_side_encryption_by_default"][0]["sse_algorithm"] == "AES256"
    pol = json.loads(r["aws_s3_bucket_policy.log"]["policy"])
    by = {s["Sid"]: s for s in pol["Statement"]}
    w = by["OnlyTheMinterWrites"]
    assert w["Effect"] == "Deny" and w["Principal"] == "*" and "s3:PutObject" in w["Action"]
    assert w["Condition"] == {"ArnNotEquals": {"aws:PrincipalArn": [f"arn:aws:iam::{ACCT}:role/minter"]}}
    d = by["NobodyDeletesOrBypassesRetention"]
    assert d["Effect"] == "Deny" and "Condition" not in d
    assert set(d["Action"]) == {"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"}
    allows = [s for s in pol["Statement"] if s["Effect"] == "Allow"]
    assert allows and all(s["Principal"] == {"AWS": [f"arn:aws:iam::{ACCT}:role/minter"]} for s in allows)
    assert not [a for s in allows for a in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])
                if "Delete" in a or a.endswith("*") or "Bypass" in a]
