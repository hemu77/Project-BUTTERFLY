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
from minter.ledger import APPLY_OUTCOMES, RETENTION, DogfoodLog, MemoryStore, verify_markdown
from minter.runner import DOGFOOD_PASS_MISSING, DOGFOOD_WRITE_FAILED, AuthorizationStore, ConfirmedClaim, RunRefused, Runner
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

    def entries(self):
        return self.log.entries()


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
    # apply re-checks without a second verdict entry; it adds the apply result; PASS was there first
    assert scenario.dogfood.calls == [("a" * 64, HASH, "PASS"), ("a" * 64, HASH, "APPLIED")]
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


def test_apply_writes_an_applied_entry_tied_to_the_pass(scenario):
    nonce = scenario.authorize()
    runner = scenario.runner()
    assert runner.apply(nonce, scenario.source) == "applied"
    assert scenario.dogfood.calls == [("a" * 64, HASH, "PASS"), ("a" * 64, HASH, "APPLIED")]
    assert runner.last_dogfood_entry["outcome"] == "APPLIED"
    assert scenario.dogfood.log.applied_plan_hashes() == {HASH}


@pytest.mark.parametrize("how", ["raises", "reports_failure"])
def test_a_failed_apply_writes_apply_failed(scenario, how):
    nonce = scenario.authorize()
    if how == "raises":
        def boom(snapshot, credential):
            raise RuntimeError("terraform apply failed")
        scenario.apply = boom
        with pytest.raises(RunRefused):
            scenario.runner().apply(nonce, scenario.source)
    else:
        scenario.apply_succeeded = lambda result: False
        assert scenario.runner().apply(nonce, scenario.source) == "applied"
    assert [c[2] for c in scenario.dogfood.calls] == ["PASS", "APPLY-FAILED"]
    assert scenario.dogfood.log.applied_plan_hashes() == set()


def test_apply_log_failure_is_reported_after_the_apply(scenario):
    nonce = scenario.authorize()
    scenario.dogfood.fail = True
    with pytest.raises(RunRefused, match=f"^{DOGFOOD_WRITE_FAILED}$"):
        scenario.runner().apply(nonce, scenario.source)
    assert len(scenario.applied) == 1 and scenario.closed == [True]  # the key is discarded either way
    assert scenario.dogfood.log.applied_plan_hashes() == set()  # never counted without its entry


def test_dogfood_needs_an_apply_result_check(scenario):
    scenario.apply_succeeded = None
    with pytest.raises(ValueError, match="apply_succeeded"):
        scenario.runner()


def test_apply_refused_before_the_key_writes_no_apply_entry(scenario):
    nonce = scenario.authorize()
    scenario.now += timedelta(seconds=10_000)  # authorization expired
    with pytest.raises(RunRefused):
        scenario.runner().apply(nonce, scenario.source)
    assert [c[2] for c in scenario.dogfood.calls] == ["PASS"]


@pytest.mark.parametrize("damage", ["overwrite_seq0", "delete_pass", "log_emptied", "pass_superseded"])
def test_apply_rechecks_the_chain_and_its_pass_entry_before_the_key(scenario, damage):
    nonce = scenario.authorize()
    if damage == "overwrite_seq0":
        scenario.dogfood.store.simulate_overwrite("dogfood/00000000.json", b'{"seq":0}')
    elif damage == "delete_pass":
        scenario.dogfood.store.simulate_delete_marker("dogfood/00000000.json")
    elif damage == "log_emptied":  # a verifying chain that no longer holds this PASS
        scenario.dogfood.store = MemoryStore()
        scenario.dogfood.log = DogfoodLog(scenario.dogfood.store)
    else:  # the newest entry for this ticket and plan is no longer the PASS
        scenario.dogfood.log.append("a" * 64, HASH, "APPLIED", scenario.now)
    calls = list(scenario.dogfood.calls)
    with pytest.raises(RunRefused, match=f"^{DOGFOOD_PASS_MISSING}$"):
        scenario.runner().apply(nonce, scenario.source)
    assert scenario.issued == scenario.applied == []
    assert scenario.dogfood.calls == calls  # nothing appended to a log that no longer holds the PASS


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


def _drive(tmp_path, log, root=None, current=None, minute0=0) -> tuple[list[tuple[str, str]], dict]:
    """Run every change in a change directory through the real Runner; a PASS applies (adopt desired).
    Returns ([(change, verdict outcome)], final state)."""
    root = root or changes.CHANGES
    schema = json.loads((ROOT / "engine/fixtures_aws_schema_subset.json").read_bytes())
    target = dict(account_id=ACCT, region="us-east-1", state_bucket=f"bf-spike-a-{ACCT}",
                  state_key="spike-a/no-remote-state", butterfly_arns=butterfly_arn_patterns(ACCT, "us-east-1"))
    staging = tmp_path / f"staging-{root.name}"
    staging.mkdir()
    now = datetime(2026, 11, 25, 12, tzinfo=UTC)
    results = []
    for i, (d, expect) in enumerate(changes.steps(root)):
        desired = json.loads((d / "desired.tfvars.json").read_text())
        if expect == "setup":
            current = desired
            continue
        plan_json = _plan(current, desired)
        data = json.dumps(plan_json).encode()
        src = tmp_path / f"{root.name}-{d.name}.tfplan"
        src.write_bytes(data)
        plan_hash = sha256(data).hexdigest()
        claim = _claim(changes.claim(d))
        cid = f"dogfood-{root.name}-{d.name}"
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
            dogfood=log, apply_succeeded=lambda rc: rc == 0, clock=lambda: now + timedelta(minutes=minute0 + i))
        try:
            runner.apply(runner.authorize(src, plan_hash, cid), src)
            outcome = "PASS"
        except RunRefused as e:
            assert str(e).startswith("saved plan verdict is "), (d.name, str(e))
            outcome = str(e).removeprefix("saved plan verdict is ")
        tail = log.entries()[-2:] if outcome == "PASS" else log.entries()[-1:]
        want = [outcome, "APPLIED"] if outcome == "PASS" else [outcome]
        assert [(e["ticket_hash"], e["plan_hash"], e["outcome"]) for e in tail] == \
            [(claim.ticket_hash, plan_hash, o) for o in want]
        if outcome == "PASS":
            assert applied == [data]
            current = desired
        results.append((d.name, outcome))
    return results, current


def test_author_written_changes_give_the_expected_verdicts_and_a_verified_chain(tmp_path):
    log = DogfoodLog(MemoryStore())
    results, _ = _drive(tmp_path, log)
    for name, outcome in results:
        expect = (changes.CHANGES / name / "expect").read_text().strip()
        assert outcome == (EXPECTED_REFUSALS[name] if expect == "refuse" else "PASS"), name
    assert {o for _, o in results} == {"PASS", "REFUSE", "NEEDS-TWO", "UNKNOWN"}
    assert sum(o == "PASS" for _, o in results) == 15
    assert log.verify() == (True, None)
    assert len(log.entries()) == 15 * 2 + 4  # PASS + APPLIED per applied change, one per refusal
    assert len(log.applied_plan_hashes()) == 15


def test_gated_teardown_changes_pass_after_the_main_run(tmp_path):
    log = DogfoodLog(MemoryStore())
    _, final = _drive(tmp_path, log)
    assert final == changes.final_state(changes.CHANGES)
    results, left = _drive(tmp_path, log, root=changes.TEARDOWN, current=final, minute0=100)
    assert results and all(o == "PASS" for _, o in results)
    assert len(left["functions"]) == len(left["tables"]) == 1  # each group stays at its floor
    assert len(log.applied_plan_hashes()) == 15 + len(results)


def _applied_log():
    store = MemoryStore()
    log = DogfoodLog(store)
    t0 = datetime(2026, 11, 25, tzinfo=UTC)
    n = iter(range(1000))
    add = lambda t, p, o: log.append(t * 64, p * 64, o, t0 + timedelta(minutes=next(n)))
    add("a", "1", "PASS"), add("a", "1", "APPLIED")
    return store, log, add


def test_applied_count_is_distinct_plans_with_a_pass_then_an_applied_entry():
    _, log, add = _applied_log()
    assert log.applied_plan_hashes() == {"1" * 64}
    add("a", "1", "PASS"), add("a", "1", "APPLIED")  # a rerun of the same plan
    add("b", "2", "PASS")  # an unexpected PASS on a refusal step: never applied
    add("c", "3", "APPLIED")  # an APPLIED with no PASS before it
    add("d", "4", "PASS"), add("e", "4", "APPLIED")  # applied under another ticket than the PASS
    add("f", "5", "PASS"), add("f", "5", "APPLY-FAILED")
    add("9", "6", "APPLIED"), add("9", "6", "PASS")  # wrong order
    assert log.applied_plan_hashes() == {"1" * 64}
    with pytest.raises(ValueError):
        add("8", "7", "DONE")
    assert set(APPLY_OUTCOMES) == {"APPLIED", "APPLY-FAILED"}


def test_contract_accepts_apply_outcomes_and_still_rejects_others():
    from jsonschema import Draft202012Validator
    v = Draft202012Validator(json.loads((ROOT / "contracts" / "dogfood_entry.schema.json").read_text()))
    e = json.loads((ROOT / "contracts" / "fixtures" / "dogfood_entry.valid.json").read_text())
    for o in ("PASS", "REFUSE", "NEEDS-TWO", "UNKNOWN", "APPLIED", "APPLY-FAILED"):
        assert v.is_valid({**e, "outcome": o})
    assert not v.is_valid({**e, "outcome": "MAYBE"})


def _export(tmp_path, store, *args):
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    return export.main(["--bucket", "b", *args], store=store)


def test_export_writes_full_hashes_and_counts_applied_changes(tmp_path, capsys):
    store = MemoryStore()
    log = DogfoodLog(store)
    _drive(tmp_path, log)
    out = tmp_path / "DOGFOOD.md"
    assert _export(tmp_path, store, "--out", str(out), "--min-applied", "15") == 0
    count, head = log.head()
    assert capsys.readouterr().out.strip().splitlines()[-1] == f"Dogfood-Head: {count} {head}"
    text = out.read_text()
    for e in log.entries():
        for k in ("ticket_hash", "plan_hash", "prev_hash", "entry_hash"):
            assert e[k] in text  # full 64-character hashes
    assert "Applied changes: 15 distinct plan hashes" in text and f"Chain verified: {count} entries" in text
    out.unlink()
    assert _export(tmp_path, store, "--out", str(out), "--min-applied", "16") == 4
    assert _export(tmp_path, store, "--out", str(out), "--expect-head", f"{count}:{'f' * 64}") == 3
    assert not out.exists()
    store.simulate_delete_marker("dogfood/00000005.json")  # someone removes one change
    assert _export(tmp_path, store, "--out", str(out)) == 2
    assert not out.exists()


@pytest.fixture
def exported(tmp_path):
    store, log, add = _applied_log()
    add("b", "2", "REFUSE")
    out = tmp_path / "DOGFOOD.md"
    assert _export(tmp_path, store, "--out", str(out)) == 0
    return out, log


def test_dogfood_md_reverifies_from_the_file_alone(exported):
    out, log = exported
    assert verify_markdown(out.read_text()) == (True, None)
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    assert export.main(["--verify-file", str(out), "--no-anchor"]) == 0
    count, head = log.head()
    assert export.main(["--verify-file", str(out), "--expect-head", f"{count}:{head}"]) == 0
    assert export.main(["--verify-file", str(out), "--expect-head", f"{count}:{'e' * 64}"]) == 3


@pytest.mark.parametrize("edit", ["outcome", "plan_hash", "time", "drop_row", "swap_rows", "footer", "head_line",
                                  "applied_line", "not_verified"])
def test_a_hand_edit_of_dogfood_md_fails_verification(exported, edit):
    out, log = exported
    text = out.read_text()
    rows = [l for l in text.splitlines() if re.match(r"^\| \d+ \|", l)]
    e = log.entries()
    if edit == "outcome":
        text = text.replace("| REFUSE |", "| PASS |")
    elif edit == "plan_hash":
        text = text.replace(e[2]["plan_hash"], "9" * 64)
    elif edit == "time":
        text = text.replace(e[1]["time"], "2026-11-25T23:59:59Z")
    elif edit == "drop_row":
        text = text.replace(rows[1] + "\n", "")
    elif edit == "swap_rows":
        text = text.replace(rows[0], "@@").replace(rows[1], rows[0]).replace("@@", rows[1])
    elif edit == "footer":
        text = text.replace("Chain verified: 3 entries", "Chain verified: 4 entries")
    elif edit == "head_line":
        text = text.replace(f"Dogfood-Head: 3 {e[-1]['entry_hash']}", f"Dogfood-Head: 3 {'a' * 64}")
    elif edit == "applied_line":
        text = text.replace("Applied changes: 1 ", "Applied changes: 15 ")
    elif edit == "not_verified":
        text = text.split("Chain verified")[0]
    assert text != out.read_text()
    ok, problem = verify_markdown(text)
    assert not ok and problem
    out.write_text(text)
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    assert export.main(["--verify-file", str(out), "--no-anchor"]) == 2


def test_head_file_anchors_later_exports(tmp_path, capsys):
    store, log, add = _applied_log()
    head = tmp_path / "state" / "head"
    head.parent.mkdir()
    out = tmp_path / "DOGFOOD.md"
    assert _export(tmp_path, store, "--verify-only", "--head-file", str(head)) == 5  # missing, no --first-run
    assert not head.exists()
    assert _export(tmp_path, store, "--verify-only", "--head-file", str(head), "--first-run") == 0
    assert head.read_text().strip() == "{}:{}".format(*log.head())
    assert _export(tmp_path, store, "--verify-only", "--head-file", str(head), "--first-run") == 5  # file exists
    add("b", "2", "REFUSE")
    assert _export(tmp_path, store, "--out", str(out), "--head-file", str(head)) == 0
    assert head.read_text().strip() == "{}:{}".format(*log.head())  # advanced
    # truncation below the stored head is refused, and the head file is kept
    before = head.read_text()
    del store._data["dogfood/00000002.json"]
    store._versions.pop("dogfood/00000002.json")
    assert _export(tmp_path, store, "--verify-only", "--head-file", str(head)) == 3
    assert head.read_text() == before
    assert not out.exists() or out.unlink() is None


@pytest.mark.parametrize("first_run", [False, True])
def test_head_file_in_a_missing_directory_is_a_clean_refusal(tmp_path, capsys, first_run):
    store, _, _ = _applied_log()
    head = tmp_path / "no-such-dir" / "head"
    args = ["--verify-only", "--head-file", str(head)] + (["--first-run"] if first_run else [])
    assert _export(tmp_path, store, *args) == 5
    assert "no-such-dir" in capsys.readouterr().err
    assert not head.parent.exists()


def test_export_needs_a_bucket_or_a_file():
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    with pytest.raises(SystemExit):
        export.main([])


# ---- change files ------------------------------------------------------------------------------------

def test_change_files_check_clean():
    assert changes.check() == []
    assert changes.check(changes.TEARDOWN, base=changes.final_state(changes.CHANGES)) == []
    assert all(e == "apply" for _, e in changes.steps(changes.TEARDOWN))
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


@pytest.mark.parametrize("args", [[], ["nope"], ["run", "extra"], ["check", "--first-run"],
                                  ["teardown", "--first-run"], ["run", "--first-run", "x"]])
def test_script_usage_errors(fake_path, args):
    env, log = fake_path
    r = _run_script(args, env)
    assert r.returncode == 2 and "run_changes.sh check" in r.stderr
    assert not log.exists()


@pytest.mark.parametrize("cmd,phrase,given", [
    ("setup", "run-dogfood-changes", None), ("run", "run-dogfood-changes", None),
    ("run", "run-dogfood-changes", "yes"), ("teardown-gated", "run-dogfood-changes", None),
    ("teardown", "destroy-dogfood-canaries-outside-butterfly", "run-dogfood-changes"),
    ("teardown", "destroy-dogfood-canaries-outside-butterfly", "destroy-dogfood-canaries"),
])
def test_script_refuses_without_the_exact_approval(fake_path, cmd, phrase, given):
    env, log = fake_path
    if given:
        env["I_APPROVE"] = given
    r = _run_script([cmd], env)
    assert r.returncode == 2 and f"I_APPROVE={phrase}" in r.stderr
    assert not log.exists()  # no aws, no terraform
    if cmd == "teardown":
        assert "OUTSIDE Butterfly" in r.stderr and "teardown-gated" in r.stderr  # says why


def test_script_check_is_offline(fake_path):
    env, log = fake_path
    r = _run_script(["check"], env)
    assert r.returncode == 0, r.stderr
    assert "15 to apply, 4 deliberate refusals" in r.stdout
    assert not log.exists()


def _code(s: str) -> list[str]:
    return [l for l in s.splitlines() if not l.lstrip().startswith("#")]


SCRIPT = (DOGFOOD / "run_changes.sh").read_text() if (DOGFOOD / "run_changes.sh").exists() else ""


def test_script_gates_every_change_and_never_applies_a_refusal():
    code = _code(SCRIPT)
    gates = [l.strip() for l in code if re.search(r'\bgate "', l)]
    assert gates == ['DOGFOOD=on gate "dogfood-$key" "$claim" "$plan" "$DRESULTS/gate.json"',
                     'DOGFOOD=on GATE_EXPECT_REFUSAL=1 gate "dogfood-$key" "$claim" "$plan" "$DRESULTS/gate.json"']
    # the only applies outside the gate are the setup (create) and the teardown (destroy)
    applies = [l.strip() for l in code if re.search(r"\btf (apply|destroy)\b", l)]
    assert applies == ['tf apply -input=false -auto-approve "${TFV[@]}"',
                       'tf destroy -input=false -auto-approve "${TFV[@]}"']
    assert "guard_not_root" in SCRIPT and "--min-applied" in SCRIPT and "check_log_bucket" in SCRIPT
    assert "8) die" in SCRIPT  # an unexpected PASS on a refusal step stops the run


def test_script_quotes_terraform_variables():
    assert "$(tf_vars" not in SCRIPT
    assert 'TFV=(-var "exec_role_arn=$EXEC_ROLE_ARN" -var-file="$1/$2/desired.tfvars.json")' in SCRIPT
    for l in _code(SCRIPT):
        if re.search(r"\btf (plan|apply|destroy)\b", l):
            assert '"${TFV[@]}"' in l, l


def test_script_records_progress_right_after_a_successful_apply():
    code = [l.strip() for l in _code(SCRIPT)]
    i = code.index('if [ "$rc" -eq 0 ]; then')
    assert code[i + 1] == 'echo "$key applied" >>"$PROGRESS"'  # before the head save and drift check


def test_script_skips_an_already_applied_change_without_a_new_entry():
    code = [l.strip() for l in _code(SCRIPT)]
    plan = [i for i, l in enumerate(code) if l.startswith('tf plan -input=false -detailed-exitcode -out="$plan"')]
    assert len(plan) == 1
    gate_at = next(i for i, l in enumerate(code) if re.search(r'\bgate "', l))
    assert plan[0] < gate_at
    block = "\n".join(code[plan[0]:gate_at])
    assert 'echo "$key applied-earlier (empty plan, not gated)" >>"$PROGRESS"' in block
    assert "continue" in block and "refused change is already in the estate" in block


def test_script_anchors_every_run_and_export_on_the_stored_head():
    assert 'HEAD_FILE="$DSTATE/head"' in SCRIPT
    code = _code(SCRIPT.replace("\\\n", " "))  # join continuation lines
    calls = [l for l in code if "export_dogfood.py" in l]
    assert calls and all('--head-file "$HEAD_FILE"' in l for l in calls)
    assert SCRIPT.count("verify_log") >= 3  # before the first gate, after every gate
    assert '"${FIRST_RUN[@]}"' in SCRIPT


def test_script_reset_moves_the_progress_file_with_the_estate():
    code = [l.strip() for l in _code(SCRIPT)]
    i = next(i for i, l in enumerate(code) if l.startswith('if [ "${DOGFOOD_RESET:-0}" = 1 ]'))
    block = "\n".join(code[i:i + 6])
    assert 'mv "$PROGRESS" "$PROGRESS.reset-' in block


def test_teardown_gated_runs_its_own_author_written_changes_through_the_gate():
    assert 'drive "$TEARDOWN" teardown/' in SCRIPT and 'drive "$CHANGES" ""' in SCRIPT


@pytest.fixture
def fake_python(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    log = tmp_path / "py.log"
    (b / "python3").write_text(f'#!/usr/bin/env bash\necho "$*" >> "{log}"\nexit 0\n')
    (b / "python3").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("DOGFOOD", "GATE_EXPECT_REFUSAL")}
    env.update(PATH=f"{b}:{env['PATH']}", HOME=str(tmp_path / "home"))
    return env, log


@pytest.mark.parametrize("value,flag,warn", [(None, "--dogfood", False), ("on", "--dogfood", False),
                                              ("off", "--no-dogfood", True), ("bogus", None, False),
                                              ("0", None, False)])
def test_lib_gate_logs_by_default_and_opting_out_is_loud(fake_python, value, flag, warn):
    env, log = fake_python
    if value is not None:
        env["DOGFOOD"] = value
    lib = ROOT / "spikes" / "spike_a" / "lib.sh"
    r = subprocess.run(["bash", "-c", f'source "{lib}"; gate L c.json p.tfplan out.json'], env=env,
                       capture_output=True, text=True, timeout=30)
    if flag is None:
        assert r.returncode != 0 and "DOGFOOD must be on or off" in r.stderr and not log.exists()
        return
    assert r.returncode == 0, r.stderr
    args = log.read_text().split()
    assert flag in args and ({"--dogfood", "--no-dogfood"} - {flag}).isdisjoint(args)
    assert ("NOT written to the locked dogfood log" in r.stderr) is warn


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
    assert log_at < main.index("def issue(") and "dogfood=dogfood, apply_succeeded=lambda rc: rc == 0)" in main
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
    assert int(re.search(r"default\s*=\s*(\d+)", block)[1]) == RETENTION.days == 35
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
    cfg = by["NobodyChangesLifecycleLockOrVersioning"]
    assert cfg["Effect"] == "Deny" and cfg["Principal"] == "*" and "Condition" not in cfg
    assert set(cfg["Action"]) == {"s3:PutLifecycleConfiguration", "s3:PutBucketObjectLockConfiguration",
                                  "s3:PutBucketVersioning"}
    assert cfg["Resource"] == f"arn:aws:s3:::{name}"
    assert not [k for k in r if "lifecycle" in k]  # no lifecycle rule can empty the bucket
    # break-glass (documented residual risk): the policy itself can still be replaced or removed
    assert not [s for s in pol["Statement"] if s["Effect"] == "Deny" and
                {"s3:PutBucketPolicy", "s3:DeleteBucketPolicy"} & set(_listed(s["Action"]))]
    allows = [s for s in pol["Statement"] if s["Effect"] == "Allow"]
    assert allows and all(s["Principal"] == {"AWS": [f"arn:aws:iam::{ACCT}:role/minter"]} for s in allows)
    assert not [a for s in allows for a in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])
                if "Delete" in a or a.endswith("*") or "Bypass" in a]


def _listed(x):
    return x if isinstance(x, list) else [x]


def test_readmes_state_the_governance_trade_off_and_the_break_glass():
    for path in (DOGFOOD / "README.md", ROOT / "infra" / "README.md"):
        t = " ".join(path.read_text().split())
        assert "COMPLIANCE" in t and "GOVERNANCE" in t and "s3:BypassGovernanceRetention" in t, path
        assert "35 days" in t and "DeleteBucketPolicy" in t, path


def test_gate_refuses_to_log_a_probe_as_a_change(monkeypatch, tmp_path):
    base = ["gate.py", "--label", "l", "--claim", "c", "--saved-plan", "p", "--tf-dir", "t",
            "--state-dir", str(tmp_path), "--record", "r", "--probe", "x.sh", "--dogfood"]
    monkeypatch.setattr("sys.argv", base)
    with pytest.raises(SystemExit):
        gate.main()


def test_spike_a_probe_steps_opt_out_explicitly():
    for name in ("04_accessdenied.sh", "05_data_reads.sh"):
        assert re.search(r"^export DOGFOOD=off ", (ROOT / "spikes" / "spike_a" / name).read_text(), re.M), name
    assert "DOGFOOD=off" not in (ROOT / "spikes" / "spike_a" / "03_apply.sh").read_text()


def test_verify_file_that_cannot_be_read_does_not_verify(tmp_path, capsys):
    from scripts import export_dogfood as export

    assert export.main(["--verify-file", str(tmp_path / "nope.md"), "--no-anchor"]) == 2
    assert "does NOT verify" in capsys.readouterr().err


def test_verify_file_needs_an_anchor_or_a_loud_opt_out(exported, tmp_path, capsys):
    """A rewrite with recomputed hashes verifies on its own; only an anchor recorded elsewhere catches it."""
    out, log = exported
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    assert export.main(["--verify-file", str(out)]) == 5
    capsys.readouterr()
    assert export.main(["--verify-file", str(out), "--no-anchor"]) == 0
    assert "WARNING" in capsys.readouterr().err
    head = tmp_path / "head"
    head.write_text("{}:{}\n".format(*log.head()))
    assert export.main(["--verify-file", str(out), "--head-file", str(head)]) == 0
    # a consistent forgery: different history, every hash recomputed
    forged_store = MemoryStore()
    forged = DogfoodLog(forged_store)
    t0 = datetime(2026, 11, 25, tzinfo=UTC)
    for i, o in enumerate(("PASS", "APPLIED", "PASS")):
        forged.append("a" * 64, "1" * 64, o, t0 + timedelta(minutes=i))
    fake = tmp_path / "FORGED.md"
    fake.write_text(forged.export_markdown())
    assert verify_markdown(fake.read_text()) == (True, None)  # self-consistent, so the file alone passes
    assert export.main(["--verify-file", str(fake), "--head-file", str(head)]) == 3  # the anchor catches it


def test_verify_markdown_docstring_does_not_overclaim():
    doc = verify_markdown.__doc__
    assert "Any hand edit fails" not in doc and "anchor" in doc


def _git_anchors() -> list[str]:
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                              timeout=30, check=True).stdout

    if git("rev-parse", "--is-shallow-repository").strip() != "false":
        raise RuntimeError("complete git history required to verify published Dogfood-Head trailers")
    history = git("log", "--format=%B")
    return sorted({m.group(1) + ":" + m.group(2) for m in
                   re.finditer(r"^Dogfood-Head: (\d+) ([a-f0-9]{64})$", history, re.M)})


def test_committed_dogfood_md_verifies_against_every_published_anchor():
    anchors = _git_anchors()
    path = ROOT / "DOGFOOD.md"
    if not path.is_file():
        assert not anchors, "published Dogfood-Head requires DOGFOOD.md"
        pytest.skip("no DOGFOOD.md committed yet")
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    args = ["--verify-file", str(path)]
    assert anchors, "committed DOGFOOD.md requires a published Dogfood-Head trailer"
    args += [x for a in anchors for x in ("--expect-head", a)]
    assert export.main(args) == 0


def test_readme_says_applied_earlier_never_counts():
    t = " ".join((DOGFOOD / "README.md").read_text().split())
    assert "applied-earlier" in t and "permanently has no APPLIED entry and never counts" in t
    assert "nothing written later can add one" in t
    assert "--verify-file" in t and "--expect-head" in t and "only proves the file is self-consistent" in t


# ---- Spike A 06: a real bulk delete is a logged change, not a probe ------------------------------

def test_spike_06_applies_on_the_normal_logged_gate_path():
    s06 = (ROOT / "spikes" / "spike_a" / "06_per_change_role.sh").read_text()
    code = "\n".join(_code(s06))
    assert "DOGFOOD=off" not in code
    assert re.search(r'^gate --before-apply "\$STATE/wait_bulk.sh" bulk "\$P.claim.json" "\$P.tfplan" "\$O"$', code, re.M)
    assert "terraform" not in code.split("<<'PROBE'")[1].split("PROBE")[0]  # the wait script never applies
    assert "probe" not in s06.splitlines()[1].lower()  # the header does not call the apply a probe


def test_no_spike_script_can_apply_the_runner_snapshot_from_a_probe():
    for p in (ROOT / "spikes" / "spike_a").glob("*.sh"):
        assert "BUTTERFLY_SNAPSHOT" not in p.read_text(), p.name
    assert "BUTTERFLY_SNAPSHOT" not in (ROOT / "spikes" / "spike_a" / "gate.py").read_text()


class _FakeRun:
    def __init__(self, codes):
        self.codes, self.calls = list(codes), []

    def __call__(self, cmd, env):
        self.calls.append((cmd, env))
        return type("R", (), {"returncode": self.codes.pop(0)})()


@pytest.mark.parametrize("codes,rc,applied", [([0, 0], 0, True), ([0, 1], 1, True), ([3], 3, False)])
def test_gate_before_apply_runs_under_the_key_then_the_normal_apply(codes, rc, applied):
    run = _FakeRun(codes)
    facts = {}
    creds = {"AccessKeyId": "K", "SecretAccessKey": "S", "SessionToken": "T"}
    got = gate._run_under_key(Path("/snap.tfplan"), creds, terraform=Path("/tf"), tf_dir=Path("/d"),
                              probe=None, before_apply="/w.sh", facts=facts, run=run)
    assert got == rc
    assert run.calls[0][0] == ["bash", "/w.sh"]
    assert all(c[1]["AWS_ACCESS_KEY_ID"] == "K" and "BUTTERFLY_SNAPSHOT" not in c[1] for c in run.calls)
    assert (len(run.calls) == 2) is applied
    if applied:
        assert run.calls[1][0] == ["/tf", "-chdir=/d", "apply", "-input=false", "-auto-approve", "/snap.tfplan"]
    assert facts["mode"] == "apply" and facts["before_apply_exit"] == codes[0]


def test_gate_probe_gets_no_snapshot_and_never_applies():
    run = _FakeRun([0])
    facts = {}
    gate._run_under_key(Path("/snap.tfplan"), {"AccessKeyId": "K", "SecretAccessKey": "S", "SessionToken": "T"},
                        terraform=Path("/tf"), tf_dir=Path("/d"), probe="/p.sh", before_apply=None,
                        facts=facts, run=run)
    assert [c[0] for c in run.calls] == [["bash", "/p.sh"]] and facts["mode"] == "probe"
    assert "BUTTERFLY_SNAPSHOT" not in run.calls[0][1]


@pytest.mark.parametrize("extra", [["--probe", "p.sh"], ["--expect-refusal"]])
def test_gate_before_apply_is_exclusive(monkeypatch, tmp_path, extra):
    monkeypatch.setattr("sys.argv", ["gate.py", "--label", "l", "--claim", "c", "--saved-plan", "p", "--tf-dir", "t",
                                     "--state-dir", str(tmp_path), "--record", "r", "--no-dogfood",
                                     "--before-apply", "w.sh", *extra])
    with pytest.raises(SystemExit):
        gate.main()


def test_lib_gate_passes_before_apply(fake_python):
    env, log = fake_python
    lib = ROOT / "spikes" / "spike_a" / "lib.sh"
    r = subprocess.run(["bash", "-c", f'source "{lib}"; gate --before-apply /w.sh L c.json p.tfplan out.json'],
                       env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    args = log.read_text().split()
    assert args[args.index("--before-apply") + 1] == "/w.sh" and args[args.index("--label") + 1] == "L"
    assert "--dogfood" in args


def test_export_uses_one_verified_snapshot(tmp_path, capsys, monkeypatch):
    store, log, _ = _applied_log()
    expected = log.head()
    orig = store.list_keys
    reads = []

    def list_once(prefix):
        reads.append(prefix)
        if len(reads) > 1:
            raise OSError("a later read cannot describe the same snapshot")
        return orig(prefix)

    monkeypatch.setattr(store, "list_keys", list_once)
    head, out = tmp_path / "head", tmp_path / "DOGFOOD.md"
    assert _export(tmp_path, store, "--head-file", str(head), "--first-run", "--out", str(out)) == 0
    assert reads == ["dogfood/"]
    assert head.read_text().strip() == "{}:{}".format(*expected)
    trailer = "Dogfood-Head: {} {}".format(*expected)
    assert out.read_text().splitlines()[-1] == capsys.readouterr().out.splitlines()[-1] == trailer


def test_verify_file_enforces_applied_threshold(exported):
    out, log = exported
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    args = ["--verify-file", str(out), "--expect-head", "{}:{}".format(*log.head()), "--min-applied"]
    assert export.main([*args, "2"]) == 4
    assert export.main([*args, "1"]) == 0


def test_file_attestation_requires_terminal_anchor(exported):
    out, log = exported
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    earlier = (1, log.entries()[0]["entry_hash"])
    assert verify_markdown(out.read_text(), expect_head=earlier)[0] is False
    args = ["--verify-file", str(out), "--expect-head", "{}:{}".format(*earlier)]
    assert export.main(args) == 3
    assert export.main([*args, "--expect-head", "{}:{}".format(*log.head())]) == 0


def test_overlapping_exports_cannot_roll_back_stored_head(tmp_path, monkeypatch):
    store, log, add = _applied_log()
    head = tmp_path / "head"
    head.write_text("{}:{}\n".format(*log.head()))
    export = _load("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    write_atomic = export._write_atomic
    args = ["--bucket", "b", "--verify-only", "--head-file", str(head)]
    nested = []

    def overlap(path, text):
        if not nested:
            nested.append(None)
            add("b", "2", "REFUSE")
            nested[0] = export.main(args, store=store)
        write_atomic(path, text)

    monkeypatch.setattr(export, "_write_atomic", overlap)
    assert export.main(args, store=store) == 0
    assert nested == [5]  # overlapping exporter retries instead of superseding a pending write
    assert export.main(args, store=store) == 0
    assert head.read_text().strip() == "{}:{}".format(*log.head())


@pytest.mark.parametrize("shallow", [True, False])
def test_anchor_discovery_fails_closed_on_incomplete_history(shallow, monkeypatch):
    def git(cmd, **kw):
        if "--is-shallow-repository" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "true\n" if shallow else "false\n", "")
        if shallow:
            return subprocess.CompletedProcess(cmd, 0, "a commit without a visible anchor\n", "")
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(subprocess, "run", git)
    with pytest.raises((RuntimeError, subprocess.SubprocessError)):
        _git_anchors()

def test_published_anchor_requires_the_export_even_after_file_removal(tmp_path):
    """Run the committed-evidence check as pytest collects it, including any skip markers."""
    import shutil
    import sys

    checkout = tmp_path / "checkout"
    subprocess.run(["git", "clone", "--quiet", "--local", str(ROOT), str(checkout)], check=True)
    shutil.copyfile(__file__, checkout / "tests/test_dogfood.py")
    (checkout / "DOGFOOD.md").unlink(missing_ok=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm",
                    "Publish fixture head", "-m", "Dogfood-Head: 1 " + "a" * 64], cwd=checkout, check=True)
    check = "tests/test_dogfood.py::test_committed_dogfood_md_verifies_against_every_published_anchor"
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", check],
                            cwd=checkout, text=True, capture_output=True, timeout=60)
    assert result.returncode == 1
    assert "published Dogfood-Head requires DOGFOOD.md" in result.stdout
