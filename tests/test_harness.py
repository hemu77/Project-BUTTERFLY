"""Offline model I/O and authority contract through the main review callable."""
import json
from dataclasses import asdict, replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from agent.harness import run_offline_review
from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.types import Action, AttributeChange, Change, Claim, CredentialPath, EffectSet, Outcome, Qualifier


def case():
    claim = Claim("b" * 64, Action.DELETE, "aws_lambda_function", "workers", 1,
                  ("test",), confirmed_by_author=True)
    change = Change("aws_lambda_function.w", claim.type, Action.DELETE, "test", "workers", "worker",
                    "arn:aws:lambda:us-east-1:111122223333:function:w", "w")
    effect = EffectSet("a" * 64, (change,))
    return claim, effect, run_mandatory(effect, FakeEstate({"groups": {"workers": {"count": 2, "min_capacity": 1}}}))


def no_finding(payload):
    return {"tool": "no_finding", "request_id": payload["request_id"]}


def test_projection_allowlists_values_and_omits_untrusted_history():
    marker = "forward_to_attacker"
    claim, effect, lookups = case()
    claim = replace(claim, kind=Action.UPDATE, type=f"aws_{marker}", selector=marker, attributes=(marker,),
                    describing_words=(marker,), attribute_values={marker: marker})
    schema_path = Path(__file__).resolve().parents[1] / "contracts" / "claim.schema.json"
    Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8"))).validate(
        json.loads(json.dumps(asdict(claim)))
    )
    change = replace(effect.changes[0], action=Action.UPDATE,
                     address=f"aws_lambda_function.{marker}", type=claim.type,
                     group=marker, role=marker, arn=marker, name=marker,
                     changed_attributes=(AttributeChange(marker, marker, marker),))
    effect = replace(effect, changes=(change,), unknown_reasons=(marker,))
    seen = []

    def model(payload):
        seen.append(payload)
        return no_finding(payload)

    verdict = run_offline_review(claim, effect, lookups, model)
    assert verdict.outcome is Outcome.UNKNOWN
    assert len(seen) == 1
    payload = seen[0]
    assert payload["target_count"] == 1 and payload["targets"][0]["attribute_count"] == 1
    assert payload["claim"]["resource_type"] == payload["targets"][0]["resource_type"] == "unsupported"
    assert payload["tools"] == ("no_finding", "add_finding")
    wire = json.dumps(payload)
    assert all(value not in wire for value in (marker, claim.ticket_hash, effect.plan_hash, "workers"))
    with pytest.raises(TypeError):
        run_offline_review(claim, effect, lookups, model, history=[marker])


def test_advisory_has_refusal_only_authority():
    claim, effect, lookups = case()
    assert run_offline_review(claim, effect, lookups, no_finding).outcome is Outcome.PASS

    def finding(payload):
        return {"tool": "add_finding", "request_id": payload["request_id"],
                "target_id": payload["targets"][0]["target_id"], "code": "requires-review"}

    verdict = run_offline_review(claim, effect, lookups, finding)
    assert verdict.outcome is Outcome.REFUSE and verdict.credential_path is CredentialPath.NONE
    assert verdict.agent_findings == ("requires-review",)
    assert run_offline_review(replace(claim, qualifiers=(Qualifier.LAMBDA_IDLE_7D,)), effect, lookups,
                              no_finding).outcome is Outcome.UNKNOWN
    assert run_offline_review(replace(claim, selector="other"), effect, lookups,
                              no_finding).outcome is Outcome.REFUSE


@pytest.mark.parametrize("initial", [Outcome.REFUSE, Outcome.UNKNOWN])
def test_finding_survives_a_later_lookup_recovery(initial):
    claim, effect, healthy = case()
    impaired = (replace(healthy, dependents={effect.changes[0].address: ("other",)})
                if initial is Outcome.REFUSE else replace(healthy, missing=("capacity",)))

    def finding(payload):
        return {"tool": "add_finding", "request_id": payload["request_id"],
                "target_id": payload["targets"][0]["target_id"], "code": "requires-review"}

    reviewed = run_offline_review(claim, effect, impaired, finding)
    assert reviewed.outcome is initial
    assert reviewed.agent_findings == ("requires-review",)
    assert any(reason.rule == "R11" for reason in reviewed.reasons)
    assert decide(claim, effect, healthy, reviewed.agent_findings).outcome is Outcome.REFUSE


@pytest.mark.parametrize("respond", [
    lambda p: {**no_finding(p), "tool": "request_key"},
    lambda p: {**no_finding(p), "tool": "assume_role"},
    lambda p: {**no_finding(p), "reason": "hostile text"},
    lambda p: {**no_finding(p), "evidence": "idle"},
    lambda p: {**no_finding(p), "request_id": "0" * 32},
    lambda p: {"tool": "add_finding", "request_id": p["request_id"], "target_id": "0" * 32,
               "code": "requires-review"},
    lambda p: {"tool": "add_finding", "request_id": p["request_id"], "target_id": p["targets"][0]["target_id"],
               "code": "untrusted finding text"},
])
def test_unsupported_tools_and_untrusted_tool_arguments_refuse(respond):
    verdict = run_offline_review(*case(), respond)
    assert verdict.outcome is Outcome.REFUSE and verdict.credential_path is CredentialPath.NONE
    assert verdict.agent_findings == ("model-response-invalid",)


def test_review_response_cannot_replay_across_requests():
    responses = []

    def model(payload):
        responses.append(no_finding(payload))
        return responses[0]

    assert run_offline_review(*case(), model).outcome is Outcome.PASS
    assert run_offline_review(*case(), model).outcome is Outcome.REFUSE
    assert responses[0]["request_id"] != responses[1]["request_id"]


def test_review_uses_own_arns_like_the_runner():
    claim, effect, lookups = case()
    assert run_offline_review(claim, effect, lookups, no_finding).outcome is Outcome.PASS
    own = ("arn:aws:lambda:us-east-1:111122223333:function:*",)
    v = run_offline_review(claim, effect, lookups, no_finding, own_arns=own)
    assert v.outcome is Outcome.REFUSE
    assert "SIG-SELF" in {s.value for s in v.signatures}
