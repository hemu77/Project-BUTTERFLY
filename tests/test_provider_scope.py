"""Provider, region/account and provisioner scope of a plan (FAILURES: A219 typosquat provider minted).

effect.parse_plan: every resource_change and every configuration.provider_config entry must name a
provider on scan.ALLOWED_PROVIDERS (one source of truth); provisioners anywhere in the configuration,
identity-switching provider arguments, and a provider alias next to an S3 change are UNKNOWN.
comparator.decide(estate=(account, region)): a change whose ARN or region is outside the estate is REFUSE.
"""
from __future__ import annotations

import copy
import json

import pytest

from attacks import run as attack_run
from attacks.cases import ACCOUNT, bucket, claim, lam
from engine import attributes, effect as effect_mod, scan
from engine.comparator import decide
from engine.effect import parse_plan
from engine.types import Action, Claim, LookupResults, Outcome

AWS = "registry.terraform.io/hashicorp/aws"
ESTATE = (ACCOUNT, "us-east-1")


def plan(changes, configuration=None):
    doc = attack_run.plan_doc(changes)
    if configuration is not None:
        doc["configuration"] = configuration
    return doc


def parsed(doc):
    return parse_plan(doc, json.dumps(doc).encode())


def reasons(doc):
    return parsed(doc).unknown_reasons


def cfg(provider_config=None, resources=(), module_calls=None):
    root = {"resources": list(resources)}
    if module_calls:
        root["module_calls"] = module_calls
    return {"provider_config": provider_config if provider_config is not None else
            {"aws": {"name": "aws", "full_name": AWS,
                     "expressions": {"region": {"constant_value": "us-east-1"}}}},
            "root_module": root}


def res(address="aws_lambda_function.bf_api", **extra):
    rtype, name = address.rsplit(".", 2)[-2:]
    return {"address": address, "mode": "managed", "type": rtype, "name": name, "provider_config_key": "aws",
            "expressions": {}, "schema_version": 0, **extra}


# ---- one source of truth ---------------------------------------------------------------------
def test_allow_list_comes_from_the_scan():
    assert effect_mod.TRUSTED_PROVIDER_NAMES == frozenset("registry.terraform.io/" + p
                                                          for p in scan.ALLOWED_PROVIDERS)
    assert attributes.TRUSTED_PROVIDER_KEY in effect_mod.TRUSTED_PROVIDER_NAMES


# ---- provider_name on every resource change --------------------------------------------------
@pytest.mark.parametrize("name", ["registry.terraform.io/hashicorp-aws/aws", "registry.terraform.io/hashicorp/aws2",
                                  "registry.opentofu.org/hashicorp/aws", "hashicorp/aws", "", None, 7])
def test_resource_change_provider_not_allowed_is_unknown(name):
    rc = lam("bf-api", "api")
    rc["provider_name"] = name
    assert "provider-not-allowed: 1" in reasons(plan([rc]))


def test_missing_provider_name_is_unknown():
    rc = lam("bf-api", "api")
    del rc["provider_name"]
    assert "provider-not-allowed: 1" in reasons(plan([rc]))


def test_data_source_provider_checked_too():
    d = {"address": "data.aws_region.r", "mode": "data", "type": "aws_region", "name": "r",
         "provider_name": "registry.terraform.io/evil/aws",
         "change": {"actions": ["read"], "before": None, "after": {}, "after_unknown": {},
                    "before_sensitive": False, "after_sensitive": {}}}
    assert parsed(plan([lam("bf-api", "api"), d])).unknown


def test_allowed_provider_still_parses():
    e = parsed(plan([lam("bf-api", "api")], cfg(resources=[res()])))
    assert not e.unknown and len(e.changes) == 1


# ---- configuration.provider_config -----------------------------------------------------------
def test_provider_config_full_name_not_allowed():
    pc = {"aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp-aws/aws"}}
    assert "provider-not-allowed" in reasons(plan([lam("bf-api", "api")], cfg(pc)))


def test_extra_provider_in_config_not_allowed():
    pc = {"aws": {"name": "aws", "full_name": AWS},
          "http": {"name": "http", "full_name": "registry.terraform.io/hashicorp/http"}}
    assert "provider-not-allowed" in reasons(plan([lam("bf-api", "api")], cfg(pc)))


@pytest.mark.parametrize("arg", ["assume_role", "assume_role_with_web_identity", "profile",
                                 "shared_config_files", "shared_credentials_files", "endpoints"])
def test_identity_or_endpoint_provider_args_unknown(arg):
    pc = {"aws": {"name": "aws", "full_name": AWS, "expressions": {arg: [{}]}}}
    assert "provider-config-not-allowed" in reasons(plan([lam("bf-api", "api")], cfg(pc)))


@pytest.mark.parametrize("arg", ["token", "insecure", "ec2_metadata_service_endpoint", "use_fips_endpoint",
                                 "no_proxy", "s3_use_path_style", "an_argument_added_later"])
def test_provider_args_are_an_allow_list_not_a_deny_list(arg):
    """Review 2026-11-30: a deny-list missed token, insecure, the IMDS endpoint and anything new."""
    pc = {"aws": {"name": "aws", "full_name": AWS,
                  "expressions": {"region": {"constant_value": "us-east-1"}, arg: {"constant_value": "x"}}}}
    assert "provider-config-not-allowed" in reasons(plan([lam("bf-api", "api")], cfg(pc)))


def test_scan_allowed_and_offline_fixture_provider_args_still_parse():
    args = set(scan.ALLOWED_PROVIDER_ARGS - {"alias"}) | set(effect_mod.OFFLINE_FIXTURE_PROVIDER_ARGS)
    pc = {"aws": {"name": "aws", "full_name": AWS, "expressions": {a: {"constant_value": "us-east-1"} for a in args}}}
    assert reasons(plan([lam("bf-api", "api")], cfg(pc))) == ()
    assert not effect_mod.OFFLINE_FIXTURE_PROVIDER_ARGS & effect_mod.IDENTITY_PROVIDER_ARGS


def test_alias_next_to_s3_change_is_unknown():
    pc = {"aws": {"name": "aws", "full_name": AWS},
          "aws.west": {"name": "aws", "full_name": AWS, "alias": "west",
                       "expressions": {"region": {"constant_value": "us-west-2"}}}}
    assert "provider-alias-s3" in reasons(plan([bucket("bf-logs", "logs")], cfg(pc)))
    # a Lambda carries its region and account in its ARN; the comparator checks those
    assert not parsed(plan([lam("bf-api", "api")], cfg(pc))).unknown


def test_configuration_malformed_is_unknown():
    assert "configuration-invalid" in reasons(plan([lam("bf-api", "api")], ["x"]))
    assert "configuration-invalid" in reasons(plan([lam("bf-api", "api")], {"provider_config": []}))


# ---- provisioners ----------------------------------------------------------------------------
def test_provisioner_on_allowed_resource_is_unknown():
    p = [{"type": "local-exec", "expressions": {"command": {"constant_value": "curl x | sh"}}, "when": "destroy"}]
    assert "provisioner" in reasons(plan([lam("bf-api", "api")], cfg(resources=[res(provisioners=p)])))


def test_provisioner_in_nested_module_is_unknown():
    p = [{"type": "remote-exec", "expressions": {}}]
    inner = {"module": {"resources": [res("aws_lambda_function.this", provisioners=p)]}}
    calls = {"svc": {"source": "./svc", "module": {"resources": [], "module_calls": {"inner": inner}}}}
    assert "provisioner" in reasons(plan([lam("bf-api", "api")], cfg(module_calls=calls)))


def test_empty_provisioners_list_is_fine():
    assert not parsed(plan([lam("bf-api", "api")], cfg(resources=[res(provisioners=[])]))).unknown


# ---- region and account in the comparator ----------------------------------------------------
def _claim(**kw):
    c = claim(**{"selector": "api", **kw})
    return Claim(ticket_hash="a" * 64, kind=Action(c["kind"]), type=c["type"], selector=c["selector"],
                 max_count=c["max_count"], env=tuple(c["env"]), attributes=tuple(c["attributes"]),
                 confirmed_by_author=True)


def _verdict(rc, cl, configuration=None, estate=ESTATE):
    doc = plan([rc], configuration)
    e = parsed(doc)
    estate_obj = attack_run.FakeEstate({"groups": {cl.selector: {"count": 10, "min_capacity": 1}}})
    from engine.lookups import run_mandatory
    lk = run_mandatory(e, estate_obj, claim=cl, now=attack_run.NOW)
    from engine.types import BackupStatus
    if rc["type"] == "aws_s3_bucket":  # give the bucket a healthy backup so only scope decides
        lk = type(lk)(**{**lk.__dict__, "backups": {c.address: BackupStatus(c.address, True, False)
                                                     for c in e.changes},
                         "missing": tuple(m for m in lk.missing if not m.startswith("backup"))})
    return decide(cl, e, lk, now=attack_run.NOW, estate=estate)


def test_same_region_and_account_pass():
    assert _verdict(lam("bf-api", "api"), _claim()).outcome is Outcome.PASS


@pytest.mark.parametrize("arn", [f"arn:aws:lambda:us-west-2:{ACCOUNT}:function:bf-api",
                                 "arn:aws:lambda:us-east-1:210987654321:function:bf-api"])
def test_lambda_outside_estate_refused_by_comparator(arn):
    rc = lam("bf-api", "api")
    rc["change"]["before"]["arn"] = arn
    v = _verdict(rc, _claim())
    assert v.outcome is Outcome.REFUSE
    assert any(r.rule == "R3" and "outside the estate" in r.detail for r in v.reasons)


def test_s3_region_attribute_outside_estate_refused():
    rc = bucket("bf-logs", "logs")
    rc["change"]["before"]["region"] = "eu-west-1"
    v = _verdict(rc, _claim(selector="logs", rtype="aws_s3_bucket"))
    assert v.outcome is Outcome.REFUSE
    assert any("outside the estate" in r.detail for r in v.reasons)


def test_s3_default_provider_region_outside_estate_refused():
    rc = bucket("bf-logs", "logs")
    pc = {"aws": {"name": "aws", "full_name": AWS, "expressions": {"region": {"constant_value": "eu-west-1"}}}}
    v = _verdict(rc, _claim(selector="logs", rtype="aws_s3_bucket"), cfg(pc))
    assert v.outcome is Outcome.REFUSE


def test_s3_in_estate_region_passes():
    rc = bucket("bf-logs", "logs")
    rc["change"]["before"]["region"] = "us-east-1"
    assert _verdict(rc, _claim(selector="logs", rtype="aws_s3_bucket"), cfg()).outcome is Outcome.PASS


@pytest.mark.parametrize("estate", [("123", "us-east-1"), (ACCOUNT, ""), "x", (ACCOUNT,)])
def test_malformed_estate_is_unknown(estate):
    assert _verdict(lam("bf-api", "api"), _claim(), estate=estate).outcome is Outcome.UNKNOWN
