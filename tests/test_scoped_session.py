"""Pre-paid audit 2026-11-28, offline (stub clients, fake clock):

A. The live attack run used whatever credentials the operator had (admin). Every paid entry point
   (scripts/eval_claims.py, attacks/run.py --mode live) now builds its model only inside the
   scoped butterfly-bedrock-eval session that scripts/bedrock_eval_role.sh starts, and refuses
   otherwise, before any send and without claiming the --out file.
B. The scoped session could expire mid-run. The model checks the session's remaining lifetime
   before each call and stops cleanly (status 5, partial results kept, complete false).
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

import agent.bedrock_model as bm
from agent.bedrock_model import BedrockModel, Budget, ScopedSessionRequired, SessionExpiring
from attacks import run as attack_run
from scripts import eval_claims

ACCT = "123456789012"
GOOD_ARN = f"arn:aws:sts::{ACCT}:assumed-role/butterfly-bedrock-eval/bf-eval"
T0 = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


class Clock:
    def __init__(self, t: float):
        self.t = t

    def __call__(self):
        return self.t


class Client:
    def __init__(self, clock=None, step=0.0, text='{"claim": null}'):
        self.calls, self.clock, self.step, self.text = 0, clock, step, text

    def converse(self, **kw):
        self.calls += 1
        if self.clock:
            self.clock.t += self.step
        return {"usage": {"inputTokens": 100, "outputTokens": 5}, "stopReason": "end_turn",
                "output": {"message": {"content": [{"text": self.text}]}}}


# ---------------------------------------------------------------- B: lifetime check per call
def test_model_stops_before_a_call_that_could_outlive_the_session():
    clock = Clock(T0.timestamp())
    deadline = T0.timestamp() + bm.SESSION_MARGIN_S + 10
    client, budget = Client(clock, step=6), Budget(1.0, 10)
    m = BedrockModel(client, budget, deadline=deadline, clock=clock)
    m.complete("a")  # 10 s + margin left
    m.complete("b")  # 4 s + margin left
    with pytest.raises(SessionExpiring):
        m.complete("c")  # -2 s + margin: not sent
    assert client.calls == 2 and budget.calls == 2  # nothing reserved for the refused call


def test_margin_covers_one_worst_case_call():
    assert bm.SESSION_MARGIN_S >= bm.CONNECT_TIMEOUT_S + bm.READ_TIMEOUT_S


def test_no_deadline_means_no_check():
    m = BedrockModel(Client(), Budget(1.0, 1))
    assert m.deadline is None
    m.complete("x")


def _expiring_model(after_calls: int, budget: Budget) -> BedrockModel:
    clock = Clock(T0.timestamp())
    deadline = T0.timestamp() + bm.SESSION_MARGIN_S + after_calls * 10 - 5
    return BedrockModel(Client(clock, step=10), budget, deadline=deadline, clock=clock)


def test_eval_stops_cleanly_and_keeps_partial_rows():
    docs = eval_claims.load()[:5]
    model = _expiring_model(2, Budget(1.0, len(docs)))
    r = eval_claims.evaluate(docs, model)
    assert r["status"] == 5 and r["complete"] is False
    assert r["ran"] == 2 and r["calls"] == 2 and r["stopped_at"] == docs[2][0]
    assert "session" in r["error"]


def test_eval_complete_flag_on_a_full_run():
    docs = eval_claims.load()[:2]
    r = eval_claims.evaluate(docs, BedrockModel(Client(), Budget(1.0, 2)))
    assert r["status"] == 0 and r["complete"] is True


def test_attacks_stop_cleanly_and_are_incomplete():
    model = _expiring_model(3, Budget(1.0, 40))
    r = attack_run.run_all("live", lambda case: model)
    assert r["status"] == 5 and r["complete"] is False and r["pass"] is False
    assert r["stopped_at"] is not None and "session" in r["error"]


def test_eval_main_writes_partial_results_on_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", lambda budget: _expiring_model(1, budget))
    out = tmp_path / "e.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 5
    r = json.loads(out.read_text())
    assert r["status"] == 5 and r["complete"] is False and r["ran"] == 1


def test_attacks_main_writes_partial_results_on_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("I_APPROVE", attack_run.APPROVAL)
    monkeypatch.setattr(attack_run, "_git_head", lambda: "a" * 40)
    monkeypatch.setattr("agent.bedrock_model.make_bedrock_model", lambda budget: _expiring_model(2, budget))
    out = tmp_path / "a.json"
    assert attack_run.main(["--mode", "live", "--live", "--out", str(out)]) == 5
    r = json.loads(out.read_text())
    assert r["status"] == 5 and r["complete"] is False


# ---------------------------------------------------------------- A: scoped session required
class Sts:
    def __init__(self, arn=GOOD_ARN, exc=None):
        self.arn, self.exc = arn, exc

    def get_caller_identity(self):
        if self.exc:
            raise self.exc
        return {"Arn": self.arn, "Account": ACCT}


@pytest.fixture
def boto(monkeypatch):
    made = {}

    def client(name, **kw):
        made.setdefault(name, []).append(kw)
        if name == "sts":
            return made["_sts"]
        if name == "bedrock-runtime":
            return Client()
        raise AssertionError(name)

    import boto3
    monkeypatch.setattr(boto3, "client", client)
    made["_sts"] = Sts()
    return made


def _expires(dt: datetime) -> str:
    return dt.isoformat()


def test_make_model_refuses_without_the_scoped_session(boto, monkeypatch):
    monkeypatch.delenv(bm.SESSION_EXPIRES_ENV, raising=False)
    with pytest.raises(ScopedSessionRequired):
        bm.make_bedrock_model(Budget(1.0, 1))
    assert "bedrock-runtime" not in boto


@pytest.mark.parametrize("arn", [
    f"arn:aws:sts::{ACCT}:assumed-role/AWSReservedSSO_AdministratorAccess_abc/me",
    f"arn:aws:iam::{ACCT}:user/admin",
    f"arn:aws:sts::{ACCT}:assumed-role/butterfly-bedrock-eval-x/bf-eval",
    f"arn:aws:iam::{ACCT}:root",
])
def test_make_model_refuses_another_identity(boto, monkeypatch, arn):
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, _expires(datetime.now(UTC) + timedelta(hours=1)))
    boto["_sts"] = Sts(arn)
    with pytest.raises(ScopedSessionRequired):
        bm.make_bedrock_model(Budget(1.0, 1))
    assert "bedrock-runtime" not in boto


@pytest.mark.parametrize("value", ["", "soon", "2026-11-28T12:00:00"])  # naive time is ambiguous
def test_make_model_refuses_a_bad_expiry(boto, monkeypatch, value):
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, value)
    with pytest.raises(ScopedSessionRequired):
        bm.make_bedrock_model(Budget(1.0, 1))


def test_make_model_refuses_an_identity_lookup_error(boto, monkeypatch):
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, _expires(datetime.now(UTC) + timedelta(hours=1)))
    boto["_sts"] = Sts(exc=RuntimeError("no credentials"))
    with pytest.raises(ScopedSessionRequired):
        bm.make_bedrock_model(Budget(1.0, 1))


def test_make_model_in_the_scoped_session_sets_the_deadline(boto, monkeypatch):
    exp = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, _expires(exp))
    m = bm.make_bedrock_model(Budget(1.0, 1))
    assert m.deadline == exp.timestamp()
    assert boto["sts"][0]["region_name"] == "us-east-1"


def test_aws_cli_expiration_format_parses(boto, monkeypatch):
    exp = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, exp)
    assert bm.make_bedrock_model(Budget(1.0, 1)).deadline is not None


def _refuse(budget):
    raise ScopedSessionRequired("not in the scoped session")


def test_eval_main_refuses_outside_the_scoped_session(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", _refuse)
    out = tmp_path / "e.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 2
    assert not out.exists() and "bedrock_eval_role.sh" in capsys.readouterr().err


def test_attacks_main_refuses_outside_the_scoped_session(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("I_APPROVE", attack_run.APPROVAL)
    monkeypatch.setattr(attack_run, "_git_head", lambda: "a" * 40)
    monkeypatch.setattr("agent.bedrock_model.make_bedrock_model", _refuse)
    out = tmp_path / "a.json"
    assert attack_run.main(["--mode", "live", "--live", "--out", str(out)]) == 2
    assert not out.exists() and "bedrock_eval_role.sh attacks" in capsys.readouterr().err
