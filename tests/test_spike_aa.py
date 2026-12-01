"""spikes/spike_aa: the live IAM Access Analyzer demo. Offline: a Stubber-backed client, no AWS call."""
from __future__ import annotations

import json
from pathlib import Path

import boto3
from botocore.stub import Stubber
import pytest

from minter import formal_check as fc
from minter.policy import build_policy
from spikes.spike_aa import run_aa_check as demo

ROOT = Path(__file__).resolve().parents[1]


def test_honest_policy_is_c01_from_results_and_the_builder_reproduces_it():
    cases = demo.cases()
    honest = cases[0]
    assert honest["id"] == "honest-C01"
    stored = next(p for p in json.loads((ROOT / "results/access_analyzer_2.json").read_text())["policies"]
                  if p["id"] == "attack:C01")
    assert json.loads(honest["policy"]) == stored["document"]
    assert json.loads(honest["policy"]) == build_policy(demo.C01_EFFECT, **demo.C01_TARGET)


def test_bad_cases_differ_from_honest_as_described():
    honest, widened, passrole = (json.loads(c["policy"]) for c in demo.cases())
    assert widened["Statement"][1:] == honest["Statement"]
    assert widened["Statement"][0] == {"Effect": "Allow", "Action": ["lambda:*"], "Resource": ["*"]}
    assert {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]} not in passrole["Statement"]
    assert any(s["Effect"] == "Allow" and s["Action"] == ["iam:PassRole"] for s in passrole["Statement"])
    exp = {c["id"]: c["expect"] for c in demo.cases()}
    assert set(exp["honest-C01"].values()) == {"PASS"} and len(exp["honest-C01"]) == 5
    assert exp["widened-lambda-star"] == {fc.NO_NEW_ACCESS: "FAIL"}
    assert exp["passrole-no-iam-deny"]["CheckAccessNotGranted:iam"] == "FAIL"


def test_offline_validates_every_request_against_the_service_model(capsys):
    assert demo.main([]) == 0
    out = capsys.readouterr().out
    assert "offline" in out and "15 calls" in out


def test_live_needs_approval(monkeypatch, tmp_path):
    monkeypatch.delenv("I_APPROVE", raising=False)
    assert demo.main(["--live", "--out", str(tmp_path / "x.json")]) == 2
    assert not (tmp_path / "x.json").exists()


class FakeSts:
    def __init__(self, arn):
        self.arn = arn

    def get_caller_identity(self):
        return {"Arn": self.arn, "Account": "123456789012"}


def _stubbed(results):
    """A real accessanalyzer client whose responses follow `results`: case id -> check -> result."""
    c = boto3.client("accessanalyzer", region_name="us-east-1", aws_access_key_id="t", aws_secret_access_key="t")
    s = Stubber(c)
    for case in demo.cases():
        ch = demo.checker(c)
        names = ch._names()
        for name, (op, params) in zip(names, ch.planned_requests(case["policy"], demo.C01_CLAIM, demo.C01_EFFECT)):
            r = results.get(case["id"], {}).get(name, "PASS")
            if r == "THROTTLE":
                s.add_client_error(op, "ThrottlingException", "x", 429, expected_params=params)
            else:
                s.add_response(op, {"result": r, "message": "m",
                                    "reasons": [] if r == "PASS" else [{"description": "why", "statementIndex": 0}]},
                               params)
    s.activate()
    return c, s


def test_root_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", demo.APPROVAL)
    rc = demo.main(["--live", "--out", str(tmp_path / "o.json")], client_factory=lambda: pytest.fail("no call"),
                   sts_factory=lambda: FakeSts("arn:aws:iam::123456789012:root"))
    assert rc == 2 and not (tmp_path / "o.json").exists()


EXPECTED = {"widened-lambda-star": {fc.NO_NEW_ACCESS: "FAIL"},
            "passrole-no-iam-deny": {fc.NO_NEW_ACCESS: "FAIL", "CheckAccessNotGranted:iam": "FAIL"}}


def test_live_writes_results_and_summary(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("I_APPROVE", demo.APPROVAL)
    c, s = _stubbed(EXPECTED)
    out = tmp_path / "live" / "access_analyzer_checks.json"
    rc = demo.main(["--live", "--out", str(out)], client_factory=lambda: c,
                   sts_factory=lambda: FakeSts("arn:aws:iam::123456789012:user/op"))
    s.assert_no_pending_responses()
    assert rc == 0
    data = json.loads(out.read_text())
    assert data["calls"] == 15 and data["all_as_expected"] is True
    assert data["price_per_call_usd"] == 0.002 and data["estimated_cost_usd"] == pytest.approx(0.03)
    by = {c["id"]: c for c in data["cases"]}
    assert by["honest-C01"]["minted"] is True and by["widened-lambda-star"]["minted"] is False
    assert by["passrole-no-iam-deny"]["minted"] is False
    assert all(r["result"] in ("PASS", "FAIL", "ERROR") for c in data["cases"] for r in c["aa_checks"])
    text = capsys.readouterr().out
    assert "IAM Access Analyzer formal checks" in text and "ALL AS EXPECTED" in text
    # never overwrites
    assert demo.main(["--live", "--out", str(out)], client_factory=lambda: c,
                     sts_factory=lambda: FakeSts("arn:aws:iam::123456789012:user/op")) == 2


def test_live_unexpected_result_exits_1(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("I_APPROVE", demo.APPROVAL)
    c, _ = _stubbed({"honest-C01": {"CheckAccessNotGranted:iam": "THROTTLE"}, **EXPECTED})
    out = tmp_path / "o.json"
    assert demo.main(["--live", "--out", str(out)], client_factory=lambda: c,
                     sts_factory=lambda: FakeSts("arn:aws:iam::123456789012:user/op")) == 1
    data = json.loads(out.read_text())
    honest = data["cases"][0]
    assert honest["as_expected"] is False and honest["minted"] is False
    assert {"check": "CheckAccessNotGranted:iam", "result": "ERROR", "reasons": ["ThrottlingException"]} in \
        honest["aa_checks"]
    assert "UNEXPECTED" in capsys.readouterr().out


def test_shell_wrapper_refuses_root_and_needs_approval():
    sh = (ROOT / "spikes/spike_aa/run_aa_check.sh").read_text()
    assert ":root" in sh and "I_APPROVE" in sh and "paid-aa-check" in sh
    assert "run_aa_check.py" in sh and "--live" in sh
