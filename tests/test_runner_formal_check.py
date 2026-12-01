"""The trusted runner refuses to authorize (so no key is ever issued) unless IAM Access Analyzer's
formal check passes on the exact policy it binds. Offline: a Stubber-backed client and fakes."""
from __future__ import annotations

import json

import boto3
from botocore.stub import Stubber
import pytest

from engine.types import Claim, EffectSet
from minter import formal_check as fc
from minter.runner import FORMAL_CHECK_FAILED, RunRefused
from tests.test_dogfood import CountingLog
from tests.test_runner import CONFIRMATION, HASH, Scenario


@pytest.fixture
def scenario(tmp_path):
    return Scenario(tmp_path)


class Recorder:
    def __init__(self, result=None, exc=None):
        self.calls, self.result, self.exc = [], result, exc

    def __call__(self, policy, claim, effect):
        self.calls.append((policy, claim, effect))
        if self.exc is not None:
            raise self.exc
        return self.result


def runner(scenario, check):
    r = scenario.runner()
    r._formal_check = check  # the constructor argument, set after the shared Scenario builds it
    return r


def _pass_records():
    return [{"check": n, "result": "PASS", "reasons": []} for n in
            (fc.NO_NEW_ACCESS, "CheckAccessNotGranted:iam", "CheckAccessNotGranted:state-bucket",
             "CheckAccessNotGranted:butterfly-resources", "CheckAccessNotGranted:data-reads")]


def test_constructor_takes_formal_check(scenario):
    from minter.runner import AuthorizationStore, Runner

    rec = Recorder(_pass_records())
    r = Runner(store=AuthorizationStore(scenario.path), staging=scenario.staging, confirm=scenario.resolve,
               show=scenario.show, issue=scenario.issue, apply=scenario.apply,
               estate=scenario.runner()._estate, provider_schema={}, policy_target=scenario.target,
               author_daily_used=lambda _: 0, findings=scenario.read_findings, dogfood=None,
               formal_check=rec, clock=lambda: scenario.now)
    assert r._formal_check is rec


def test_pass_authorizes_and_the_checked_policy_is_the_issued_policy(scenario):
    rec = Recorder(_pass_records())
    r = runner(scenario, rec)
    nonce = r.authorize(scenario.source, HASH, CONFIRMATION)
    assert r.last_aa_checks == _pass_records()
    assert len(rec.calls) == 1
    policy, claim, effect = rec.calls[0]
    assert isinstance(policy, str) and isinstance(claim, Claim) and isinstance(effect, EffectSet)
    assert claim == scenario.confirmed.claim and effect.plan_hash == HASH
    assert r.apply(nonce, scenario.source) == "applied"
    assert scenario.issued[0][0] == json.loads(policy)  # bound by the authorization's policy digest
    assert len(rec.calls) == 1  # apply does not pay for a second check: the binding pins the policy


@pytest.mark.parametrize("rec", [
    Recorder(exc=fc.FormalCheckFailed([{"check": fc.NO_NEW_ACCESS, "result": "FAIL", "reasons": ["x"]}])),
    Recorder(exc=RuntimeError("boom")),
    Recorder(result=None),
    Recorder(result=[]),
    Recorder(result=[{"check": fc.NO_NEW_ACCESS, "result": "PASS", "reasons": []}]),  # not every check
    Recorder(result=[{**r, "result": "ERROR"} if i == 2 else r for i, r in enumerate(_pass_records())]),
])
def test_anything_but_pass_refuses_with_no_authorization_and_no_key(scenario, rec):
    scenario.dogfood = CountingLog()
    r = runner(scenario, rec)
    with pytest.raises(RunRefused, match=FORMAL_CHECK_FAILED):
        r.authorize(scenario.source, HASH, CONFIRMATION)
    assert scenario.issued == [] and scenario.applied == []
    assert r.last_aa_checks and any(x["result"] != "PASS" for x in r.last_aa_checks)
    assert scenario.dogfood.calls == [("a" * 64, HASH, "UNKNOWN")]  # never a PASS entry
    # the confirmation was never reserved: no authorization row exists
    import sqlite3
    with sqlite3.connect(scenario.path) as db:
        assert db.execute("SELECT COUNT(*) FROM authorizations").fetchone()[0] == 0


def test_refusal_record_keeps_failure_reasons(scenario):
    fail = [{"check": fc.NO_NEW_ACCESS, "result": "FAIL", "reasons": ["statement 0: lambda:*"]}]
    r = runner(scenario, Recorder(exc=fc.FormalCheckFailed(fail)))
    with pytest.raises(RunRefused):
        r.authorize(scenario.source, HASH, CONFIRMATION)
    assert r.last_aa_checks == fail


def test_unexpected_error_is_recorded_by_class_only(scenario):
    r = runner(scenario, Recorder(exc=RuntimeError("arn:aws:secret")))
    with pytest.raises(RunRefused):
        r.authorize(scenario.source, HASH, CONFIRMATION)
    assert r.last_aa_checks == [{"check": "formal_check", "result": "ERROR", "reasons": ["RuntimeError"]}]


def test_non_pass_verdict_never_calls_the_check(scenario):
    scenario.findings = ("agent says no",)
    rec = Recorder(_pass_records())
    r = runner(scenario, rec)
    with pytest.raises(RunRefused):
        r.authorize(scenario.source, HASH, CONFIRMATION)
    assert rec.calls == [] and r.last_aa_checks is None


def test_end_to_end_with_stubbed_access_analyzer(scenario):
    """The real FormalChecker on the runner's real policy, through a Stubber on the real model."""
    c = boto3.client("accessanalyzer", region_name="us-east-1", aws_access_key_id="t", aws_secret_access_key="t")
    checker = fc.FormalChecker.from_target(c, scenario.target)
    seen = []

    def check(policy, claim, effect):
        seen.extend(checker.planned_requests(policy, claim, effect))
        with Stubber(c) as s:
            for op, params in seen:
                s.add_response(op, {"result": "PASS", "message": "ok", "reasons": []}, params)
            return checker(policy, claim, effect)

    r = runner(scenario, check)
    nonce = r.authorize(scenario.source, HASH, CONFIRMATION)
    assert fc.passed(r.last_aa_checks)
    ceiling = json.loads(seen[0][1]["existingPolicyDocument"])
    assert ceiling["Statement"][0]["Resource"] == ["arn:aws:lambda:us-east-1:123456789012:function:bf-api"]
    assert r.apply(nonce, scenario.source) == "applied"


def test_end_to_end_throttled_refuses(scenario):
    c = boto3.client("accessanalyzer", region_name="us-east-1", aws_access_key_id="t", aws_secret_access_key="t")
    checker = fc.FormalChecker.from_target(c, scenario.target)

    def check(policy, claim, effect):
        op, params = checker.planned_requests(policy, claim, effect)[0]
        with Stubber(c) as s:
            s.add_client_error(op, "ThrottlingException", "slow down", 429, expected_params=params)
            return checker(policy, claim, effect)

    r = runner(scenario, check)
    with pytest.raises(RunRefused, match=FORMAL_CHECK_FAILED):
        r.authorize(scenario.source, HASH, CONFIRMATION)
    assert r.last_aa_checks == [{"check": fc.NO_NEW_ACCESS, "result": "ERROR", "reasons": ["ThrottlingException"]}]
    assert scenario.issued == []
