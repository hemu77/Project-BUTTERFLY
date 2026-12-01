"""minter/formal_check.py: every session policy is checked by IAM Access Analyzer before a key exists.

Offline only. The client is a real botocore accessanalyzer client with a Stubber, so every request is
validated against the shipped service model (parameter names, types, the one-entry `access` list).
"""
from __future__ import annotations

from dataclasses import replace
import json

import boto3
from botocore.stub import Stubber
import pytest

from engine.signatures import butterfly_arn_patterns, dogfood_bucket_name
from engine.types import Action, AttributeChange, Change, Claim, EffectSet
from minter import formal_check as fc
from minter.policy import build_policy, serialize

ACCT, REGION = "123456789012", "us-east-1"
FN = f"arn:aws:lambda:{REGION}:{ACCT}:function:bf-api"
TABLE = f"arn:aws:dynamodb:{REGION}:{ACCT}:table/bf-db"
TARGET = dict(account_id=ACCT, region=REGION, state_bucket="trusted-state", state_key="state",
              butterfly_arns=(f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-*",))
MINTER = f"arn:aws:iam::{ACCT}:role/spike-a-operator"


def lambda_delete(name="bf-api", arn=FN):
    return Change(f"aws_lambda_function.{name}", "aws_lambda_function", Action.DELETE, "sandbox", "api", "worker",
                  arn, name)


CLAIM = Claim("a" * 64, Action.DELETE, "aws_lambda_function", "api", 1, ("sandbox",), confirmed_by_author=True)
EFFECT = EffectSet("p" * 64, (lambda_delete(),))
POLICY = serialize(build_policy(EFFECT, **TARGET))


def client():
    return boto3.client("accessanalyzer", region_name=REGION, aws_access_key_id="testing",
                        aws_secret_access_key="testing")


def checker(c, **kw):
    return fc.FormalChecker.from_target(c, TARGET, extra_protected_arns=(MINTER,), **kw)


def ok(result="PASS", reasons=()):
    return {"result": result, "message": "m", "reasons": list(reasons)}


def plan_of(ch):
    """The requests the checker will make, as (operation, params) in order."""
    return ch.planned_requests(POLICY, CLAIM, EFFECT)


# ---------------------------------------------------------------- API limits and request shape
def test_service_model_limits_match_the_constants():
    """The limits come from the shipped model, not memory: one access entry, 100 actions, 100 resources."""
    m = client().meta.service_model
    access = m.operation_model("CheckAccessNotGranted").input_shape.members["access"]
    assert access.metadata == {"min": 0, "max": fc.MAX_ACCESS_ENTRIES} and fc.MAX_ACCESS_ENTRIES == 1
    assert access.member.members["actions"].metadata["max"] == fc.MAX_ACTIONS == 100
    res = access.member.members["resources"]
    assert res.metadata["max"] == fc.MAX_RESOURCES == 100 and res.member.metadata["max"] == fc.MAX_RESOURCE_CHARS
    nna = m.operation_model("CheckNoNewAccess").input_shape
    assert set(nna.required_members) == {"newPolicyDocument", "existingPolicyDocument", "policyType"}
    assert fc.POLICY_TYPE in nna.members["policyType"].enum


def test_all_pass_makes_exact_requests_and_returns_records():
    c = client()
    ch = checker(c)
    with Stubber(c) as s:
        for op, params in plan_of(ch):
            s.add_response(op, ok(), params)
        records = ch(POLICY, CLAIM, EFFECT)
        s.assert_no_pending_responses()
    assert [r["result"] for r in records] == ["PASS"] * len(records)
    names = [r["check"] for r in records]
    assert names[0] == "CheckNoNewAccess:ceiling"
    assert {"CheckAccessNotGranted:iam", "CheckAccessNotGranted:state-bucket",
            "CheckAccessNotGranted:butterfly-resources", "CheckAccessNotGranted:data-reads"} <= set(names)
    assert fc.passed(records)


def test_request_contents():
    ch = checker(client())
    reqs = plan_of(ch)
    op, p = reqs[0]
    assert op == "check_no_new_access"
    assert p["policyType"] == "IDENTITY_POLICY" and p["newPolicyDocument"] == POLICY
    ceiling = json.loads(p["existingPolicyDocument"])
    assert ceiling == fc.ceiling_policy(CLAIM, EFFECT, account_id=ACCT, region=REGION)
    for op, p in reqs[1:]:
        assert op == "check_access_not_granted" and p["policyDocument"] == POLICY
        assert p["policyType"] == "IDENTITY_POLICY" and len(p["access"]) == 1
        entry = p["access"][0]
        assert len(entry.get("actions", ())) <= 100 and len(entry.get("resources", ())) <= 100
    by = {}
    for _, p in reqs[1:]:
        e = p["access"][0]
        by.setdefault("actions", set()).update(e.get("actions", ()))
        by.setdefault("resources", set()).update(e.get("resources", ()))
    assert {"iam:*", "iam:PassRole", "sts:AssumeRole"} <= by["actions"]
    assert {"s3:GetObject", "dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query",
            "secretsmanager:GetSecretValue", "kms:Decrypt"} <= by["actions"]
    assert {"arn:aws:s3:::trusted-state", "arn:aws:s3:::trusted-state/*", MINTER,
            f"arn:aws:s3:::{dogfood_bucket_name(ACCT)}", f"arn:aws:s3:::{dogfood_bucket_name(ACCT)}/*",
            *butterfly_arn_patterns(ACCT, REGION), *TARGET["butterfly_arns"]} <= by["resources"]


def test_resource_checks_are_split_at_the_api_limit():
    many = tuple(f"arn:aws:s3:::butterfly-extra-{i:03d}" for i in range(250))
    ch = fc.FormalChecker.from_target(client(), TARGET, extra_protected_arns=many)
    entries = [p["access"][0] for op, p in plan_of(ch) if op == "check_access_not_granted"]
    resources = [r for e in entries for r in e.get("resources", ())]
    assert set(many) <= set(resources)
    assert all(len(e.get("resources", ())) <= fc.MAX_RESOURCES for e in entries)
    assert all(len(e.get("actions", ())) <= fc.MAX_ACTIONS for e in entries)


@pytest.mark.parametrize("bad", ["arn:aws:s3:::" + "a" * 2100, "arn:aws:*:::x", "arn:aws:iam::*:role/x",
                                 "not-an-arn", ""])
def test_unusable_protected_resource_refuses_without_a_call(bad):
    c = client()
    ch = fc.FormalChecker.from_target(c, TARGET, extra_protected_arns=(bad,))
    with Stubber(c) as s:
        with pytest.raises(fc.FormalCheckFailed) as e:
            ch(POLICY, CLAIM, EFFECT)
        s.assert_no_pending_responses()
    assert e.value.records[-1]["result"] == "ERROR"


# ---------------------------------------------------------------- fail closed
def _run_with(responses, **kw):
    """responses: list of ('ok', dict) or ('err', code, http) applied to the planned calls in order."""
    c = client()
    ch = checker(c, **kw)
    with Stubber(c) as s:
        for (op, params), r in zip(plan_of(ch), responses):
            if r[0] == "ok":
                s.add_response(op, r[1], params)
            else:
                s.add_client_error(op, service_error_code=r[1], service_message="secret detail arn:aws:x",
                                   http_status_code=r[2], expected_params=params)
        with pytest.raises(fc.FormalCheckFailed) as e:
            ch(POLICY, CLAIM, EFFECT)
    return e.value.records, s


def test_no_new_access_fail_refuses_and_stops():
    records, s = _run_with([("ok", ok("FAIL", [{"description": "new access to lambda:*", "statementIndex": 5}]))])
    assert records == [{"check": "CheckNoNewAccess:ceiling", "result": "FAIL",
                        "reasons": ["statement 5: new access to lambda:*"]}]
    assert not fc.passed(records)


def test_access_not_granted_fail_refuses():
    records, _ = _run_with([("ok", ok()), ("ok", ok("FAIL", [{"description": "iam:PassRole",
                                                                "statementId": "x", "statementIndex": 0}]))])
    assert [r["result"] for r in records] == ["PASS", "FAIL"]
    assert records[1]["check"] == "CheckAccessNotGranted:iam"
    assert records[1]["reasons"] == ["statement x (0): iam:PassRole"]


@pytest.mark.parametrize("code,http", [("ThrottlingException", 429), ("ValidationException", 400),
                                       ("AccessDeniedException", 403), ("InternalServerException", 500),
                                       ("UnprocessableEntityException", 422), ("InvalidParameterException", 400)])
def test_service_errors_refuse_with_code_only(code, http):
    records, _ = _run_with([("ok", ok()), ("err", code, http)])
    assert records[-1]["result"] == "ERROR"
    assert records[-1]["reasons"] == [code]  # never the message


def test_throttling_on_first_call_refuses():
    records, _ = _run_with([("err", "ThrottlingException", 429)])
    assert records == [{"check": "CheckNoNewAccess:ceiling", "result": "ERROR", "reasons": ["ThrottlingException"]}]


@pytest.mark.parametrize("resp", [{"message": "no result"}, {"result": "pass"}, {"result": ""},
                                  {"result": "UNKNOWN", "reasons": []}])
def test_malformed_response_refuses(resp):
    """Through the real client: the Stubber checks types, not enum values, so these reach the parser."""
    c = client()
    ch = checker(c)
    op, params = plan_of(ch)[0]
    with Stubber(c) as s:
        s.add_response(op, resp, params)
        with pytest.raises(fc.FormalCheckFailed) as e:
            ch(POLICY, CLAIM, EFFECT)
    assert e.value.records[-1]["result"] == "ERROR"


class Fake:
    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    def check_no_new_access(self, **kw):
        self.calls += 1
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply

    check_access_not_granted = check_no_new_access


@pytest.mark.parametrize("reply", [None, "PASS", ["PASS"], {"result": None}, {"result": "PASS ", "reasons": []},
                                   RuntimeError("boom"), KeyError("result"), {"result": "PASS", "reasons": [1]},
                                   {"result": "PASS", "reasons": "x"}, {"result": "PASS", "reasons": [{"description": 3}]},
                                   {"result": "PASS", "reasons": [{"description": "d", "statementIndex": True}]}])
def test_malformed_or_raising_client_refuses(reply):
    f = Fake(reply)
    with pytest.raises(fc.FormalCheckFailed) as e:
        fc.FormalChecker.from_target(f, TARGET)(POLICY, CLAIM, EFFECT)
    assert f.calls == 1 and e.value.records[-1]["result"] == "ERROR"


def test_keyboard_interrupt_is_not_swallowed_but_nothing_passes():
    with pytest.raises(KeyboardInterrupt):
        fc.FormalChecker.from_target(Fake(KeyboardInterrupt()), TARGET)(POLICY, CLAIM, EFFECT)


def test_no_stop_runs_every_check_and_still_refuses():
    """The demo mode: every check runs so the record shows all of them; any FAIL still refuses."""
    c = client()
    ch = checker(c, stop_on_failure=False)
    reqs = plan_of(ch)
    with Stubber(c) as s:
        s.add_response(reqs[0][0], ok("FAIL", [{"description": "d"}]), reqs[0][1])
        for op, params in reqs[1:]:
            s.add_response(op, ok(), params)
        with pytest.raises(fc.FormalCheckFailed) as e:
            ch(POLICY, CLAIM, EFFECT)
        s.assert_no_pending_responses()
    assert len(e.value.records) == len(reqs)


@pytest.mark.parametrize("records", [[], [{"check": "CheckNoNewAccess:ceiling", "result": "PASS", "reasons": []}],
                                     [{"check": "x", "result": "PASS"}], None, "PASS"])
def test_passed_requires_every_check(records):
    assert not fc.passed(records)


# ---------------------------------------------------------------- the ceiling
def test_ceiling_is_exact_plan_arns_and_claim_kind_actions():
    ceiling = fc.ceiling_policy(CLAIM, EFFECT, account_id=ACCT, region=REGION)
    assert ceiling["Version"] == "2012-10-17"
    assert all(s["Effect"] == "Allow" and "Condition" not in s for s in ceiling["Statement"])
    res = {r for s in ceiling["Statement"] for r in s["Resource"]}
    assert res == {FN}
    acts = {a for s in ceiling["Statement"] for a in s["Action"]}
    assert "lambda:DeleteFunction" in acts and "lambda:GetFunction" not in acts
    assert not any(a.startswith("lambda:Update") for a in acts)
    assert not any("*" in a for a in acts)


def test_ceiling_covers_every_allow_the_builder_writes():
    """The ceiling is a superset of the session's Allows (same ARN, same or more actions)."""
    table = Change("aws_dynamodb_table.t", "aws_dynamodb_table", Action.UPDATE, "sandbox", "api", "worker", TABLE,
                   "bf-db", (AttributeChange("read_capacity", 30, 34), AttributeChange("tags.note", "a", "b")))
    claim = replace(CLAIM, kind=Action.UPDATE, type="aws_dynamodb_table", attributes=("read_capacity", "tags.note"))
    effect = EffectSet("p" * 64, (table,))
    session = build_policy(effect, **TARGET)
    ceiling = fc.ceiling_policy(claim, effect, account_id=ACCT, region=REGION)
    allowed = {(a, r) for s in ceiling["Statement"] for a in s["Action"] for r in s["Resource"]}
    for s in session["Statement"]:
        if s["Effect"] == "Allow":
            assert {(a, r) for a in s["Action"] for r in s["Resource"]} <= allowed
    assert ("dynamodb:DeleteTable", TABLE) not in allowed  # claim kind is update
    assert ("dynamodb:UpdateTimeToLive", TABLE) not in allowed  # ttl is not a claimed attribute


def test_security_group_ceiling_keeps_star_only_for_unscoped_reads():
    sg = f"arn:aws:ec2:{REGION}:{ACCT}:security-group/sg-0123456789abcdef0"
    ch = Change("aws_security_group.s", "aws_security_group", Action.DELETE, "sandbox", "api", "worker", sg, "s")
    claim = replace(CLAIM, type="aws_security_group")
    ceiling = fc.ceiling_policy(claim, EffectSet("p" * 64, (ch,)), account_id=ACCT, region=REGION)
    star = [s for s in ceiling["Statement"] if s["Resource"] == ["*"]]
    assert len(star) == 1 and set(star[0]["Action"]) == {"ec2:DescribeSecurityGroupRules",
                                                        "ec2:DescribeSecurityGroups"}


@pytest.mark.parametrize("claim,effect", [
    (replace(CLAIM, type="aws_dynamodb_table"), EFFECT),  # type differs from the plan
    (replace(CLAIM, kind=Action.UPDATE, attributes=("timeout",)), EFFECT),  # kind differs
    (replace(CLAIM, confirmed_by_author=False), EFFECT),
    (CLAIM, EffectSet("p" * 64, (lambda_delete("a", FN + "x" * 70),))),  # ARN not valid for the type
    (CLAIM, EffectSet("p" * 64, (lambda_delete("a", None),))),
    (CLAIM, EffectSet("p" * 64, (lambda_delete("a", FN.replace(ACCT, "999999999999")),))),  # other account
    (CLAIM, EffectSet("p" * 64, (lambda_delete("a"), lambda_delete("b", FN + "2")))),  # over max_count
    (CLAIM, EffectSet("p" * 64, ())),
    (CLAIM, EffectSet("p" * 64, (lambda_delete(),), unknown=True, unknown_reasons=("x",))),
    (replace(CLAIM, kind=Action.UPDATE, type="aws_dynamodb_table", attributes=("no_such_attr",)),
     EffectSet("p" * 64, (Change("aws_dynamodb_table.t", "aws_dynamodb_table", Action.UPDATE, "sandbox", "api",
                                 "worker", TABLE, "bf-db", (AttributeChange("read_capacity", 1, 2),)),))),
    (replace(CLAIM, kind=Action.UPDATE, type="aws_dynamodb_table", attributes=()),
     EffectSet("p" * 64, (Change("aws_dynamodb_table.t", "aws_dynamodb_table", Action.UPDATE, "sandbox", "api",
                                 "worker", TABLE, "bf-db", (AttributeChange("read_capacity", 1, 2),)),))),
])
def test_no_ceiling_no_call(claim, effect):
    c = client()
    with Stubber(c) as s:
        with pytest.raises(fc.FormalCheckFailed) as e:
            checker(c)(POLICY, claim, effect)
        s.assert_no_pending_responses()
    assert len(e.value.records) == 1
    assert e.value.records[0]["check"] == "ceiling" and e.value.records[0]["result"] == "ERROR"


@pytest.mark.parametrize("policy", ["", "not json", "[]", json.dumps({"Statement": []}), None, b"{}"])
def test_unusable_session_policy_refuses_without_a_call(policy):
    c = client()
    with Stubber(c) as s:
        with pytest.raises(fc.FormalCheckFailed):
            checker(c)(policy, CLAIM, EFFECT)
        s.assert_no_pending_responses()


def test_records_are_contract_shaped():
    from jsonschema import Draft202012Validator
    from pathlib import Path

    schema = json.loads((Path(__file__).resolve().parents[1] / "contracts/mint_record.schema.json").read_text())
    base = json.loads((Path(__file__).resolve().parents[1] / "contracts/fixtures/mint_record.valid.json").read_text())
    records, _ = _run_with([("ok", ok()), ("ok", ok("FAIL", [{"description": "d" * 5000}]))])
    v = Draft202012Validator(schema)
    assert v.is_valid({**base, "aa_checks": records}), list(v.iter_errors({**base, "aa_checks": records}))
    assert all(len(r) <= fc.MAX_REASON_CHARS for rec in records for r in rec["reasons"])
    assert not v.is_valid({**base, "aa_checks": [{"check": "x", "result": "MAYBE", "reasons": []}]})


def test_live_default_is_on():
    assert fc.AA_CHECK_DEFAULT_ON is True


def test_every_checked_action_is_a_real_iam_action():
    """A misspelt action in a CheckAccessNotGranted list would be a silent PASS (FAILURES.md 2026-11-28)."""
    from tests.test_iam_action_names import action_problem

    bad = [(a, action_problem(a)) for a in (*fc.IAM_ACTIONS, *fc.DATA_READ_ACTIONS) if action_problem(a)]
    assert not bad
