"""Acceptance tests for minter/policy.py (WP5). The policy IS the security boundary."""
import json
from dataclasses import replace

import pytest

from engine.types import (
    ROLE_INLINE_POLICY_MAX_CHARS,
    AttributeChange,
    SESSION_POLICY_MAX_CHARS,
    Action,
    Change,
    CredentialPath,
    EffectSet,
)
from minter import action_map
from minter.policy import (
    PolicyTooLarge,
    Unsupported,
    build_policy,
    credential_path_for,
    serialize,
)

ACCT, REGION = "111122223333", "us-east-1"
SB, SK = "butterfly-state", "tf/terraform.tfstate"
BFLY = ("arn:aws:iam::111122223333:role/butterfly-minter", "arn:aws:s3:::butterfly-ledger")
KW = dict(account_id=ACCT, region=REGION, state_bucket=SB, state_key=SK, butterfly_arns=BFLY)

SG_ARN = f"arn:aws:ec2:{REGION}:{ACCT}:security-group/sg-0abc1234def56789a"


def ac(*paths):
    return tuple(AttributeChange(p, 1, 2) for p in paths)


def lam(i, action=Action.DELETE, attrs=("timeout",)):
    n = f"w-{i:02d}"
    return Change(f"aws_lambda_function.w[{i}]", "aws_lambda_function", action, "test", "g", "primary",
                  f"arn:aws:lambda:{REGION}:{ACCT}:function:{n}", n,
                  ac(*attrs) if action is Action.UPDATE else ())


def eff(*changes, **kw):
    return EffectSet("ph123", tuple(changes), **kw)


def lambdas(n):
    return eff(*[lam(i) for i in range(n)])


def mixed():
    return eff(
        lam(1),
        Change("t", "aws_dynamodb_table", Action.UPDATE, "test", "g", None,
               f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders", "orders", ac("billing_mode")),
        Change("b", "aws_s3_bucket", Action.DELETE, "test", "g", None, "arn:aws:s3:::old-bucket", "old-bucket"),
        Change("sg", "aws_security_group", Action.UPDATE, "test", "g", None, SG_ARN, "sg", ac("ingress")),
        Change("lc", "aws_s3_bucket_lifecycle_configuration", Action.UPDATE, "test", "g", None,
               "arn:aws:s3:::old-bucket", "old-bucket", ac("rule[0].status")),
        Change("bp", "aws_s3_bucket_policy", Action.DELETE, "test", "g", None,
               "arn:aws:s3:::old-bucket", "old-bucket"),
    )


def allows(p):
    return [s for s in p["Statement"] if s["Effect"] == "Allow"]


def denies(p):
    return [s for s in p["Statement"] if s["Effect"] == "Deny"]


def as_list(x):
    return [x] if isinstance(x, str) else list(x)


# ---------- Example 3: three lambda deletes, exact policy ----------
def test_example3_exact_policy():
    got = build_policy(lambdas(3), **KW)
    arns = [f"arn:aws:lambda:{REGION}:{ACCT}:function:w-0{i}" for i in range(3)]
    assert got == {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["lambda:DeleteFunction", "lambda:GetFunctionCodeSigningConfig",
                        "lambda:GetFunctionConfiguration", "lambda:GetPolicy",
                        "lambda:GetRuntimeManagementConfig", "lambda:ListTags",
                        "lambda:ListVersionsByFunction"],
             "Resource": arns},
            {"Effect": "Deny", "Action": ["*"],
             "Resource": ["arn:aws:s3:::butterfly-state", "arn:aws:s3:::butterfly-state/*"]},
            {"Effect": "Deny",
             "Action": ["dynamodb:BatchGetItem", "dynamodb:GetItem", "dynamodb:GetRecords", "dynamodb:PartiQLSelect",
                        "dynamodb:Query", "dynamodb:Scan", "kinesis:GetRecords", "kms:Decrypt", "lambda:GetFunction",
                        "logs:FilterLogEvents", "logs:GetLogEvents", "s3:GetObject", "s3:GetObjectVersion",
                        "secretsmanager:GetSecretValue", "ssm:GetParameter*"],
             "Resource": ["*"]},
            {"Effect": "Deny", "Action": ["*"], "Resource": list(BFLY)},
            {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]},
        ],
    }


# ---------- shape ----------
@pytest.mark.parametrize("effect", [lambdas(1), lambdas(3), mixed()])
def test_valid_iam_shape(effect):
    p = build_policy(effect, enforce_size=False, **KW)
    assert p["Version"] == "2012-10-17"
    assert isinstance(p["Statement"], list) and p["Statement"]
    for s in p["Statement"]:
        assert s["Effect"] in ("Allow", "Deny")
        assert isinstance(s["Action"], list) and s["Action"]
        assert ("Resource" in s) != ("NotResource" in s)
        assert all(isinstance(r, str) and r for r in as_list(s.get("Resource", s.get("NotResource"))))
        if s["Effect"] == "Allow":
            assert "NotResource" not in s and "NotAction" not in s
        assert set(s) <= {"Effect", "Action", "Resource", "NotResource", "Condition", "Sid"}
    json.loads(serialize(p))


# ---------- no wildcard allow ----------
@pytest.mark.parametrize("effect", [lambdas(1), lambdas(10), mixed()])
def test_no_wildcard_action_in_allow(effect):
    p = build_policy(effect, enforce_size=False, **KW)
    for s in allows(p):
        for a in s["Action"]:
            assert a != "*" and "*" not in a, a


def test_no_wildcard_actions_in_action_map():
    for t in action_map.SUPPORTED_TYPES:
        for act in Action:
            try:
                acts = action_map.mutating_actions(t, act)
            except action_map.Unsupported:
                assert act in (Action.CREATE, Action.REPLACE) or (t, act) == ("aws_s3_bucket", Action.UPDATE)
                continue
            for a in acts:
                assert "*" not in a
        for a in action_map.read_actions(t):
            assert "*" not in a


def test_star_resource_only_for_allowlisted_actions():
    assert action_map.WILDCARD_RESOURCE_READS == frozenset({
        "ec2:DescribeSecurityGroupRules", "ec2:DescribeSecurityGroups"})
    p = build_policy(mixed(), enforce_size=False, **KW)
    for s in allows(p):
        if "*" in as_list(s["Resource"]):
            assert set(s["Action"]) <= action_map.WILDCARD_RESOURCE_READS
    # and the star statement exists for the SG plan
    assert any("*" in as_list(s["Resource"]) for s in allows(p))


def test_no_star_resource_when_plan_has_no_such_type():
    p = build_policy(lambdas(3), **KW)
    assert not any("*" in as_list(s["Resource"]) for s in allows(p))


def test_reads_scoped_to_plan_types_only():
    p = build_policy(lambdas(1), **KW)
    acts = {a for s in allows(p) for a in s["Action"]}
    assert not any(a.startswith(("dynamodb:", "ec2:")) for a in acts)


# ---------- deny list ----------
DENIED = ["s3:GetObject", "s3:GetObjectVersion", "secretsmanager:GetSecretValue", "ssm:GetParameter*",
          "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
          "logs:GetLogEvents", "logs:FilterLogEvents", "kinesis:GetRecords", "dynamodb:GetRecords",
          "kms:Decrypt", "lambda:GetFunction"]


def test_deny_data_reads_present():
    p = build_policy(lambdas(1), **KW)
    denied = {a for s in denies(p) for a in s["Action"]}
    assert set(DENIED) <= denied


def test_lambda_getfunction_never_allowed():
    for eff_ in (lambdas(3), mixed()):
        p = build_policy(eff_, enforce_size=False, **KW)
        assert "lambda:GetFunction" not in {a for s in allows(p) for a in s["Action"]}


def test_no_allowed_action_is_denied_data_read():
    p = build_policy(mixed(), enforce_size=False, **KW)
    for s in allows(p):
        for a in s["Action"]:
            assert a not in DENIED


# ---------- state backend ----------
def test_state_inputs_reject_wildcards():
    for bad in ({"state_key": "tf/*"}, {"state_bucket": "b*"}, {"state_key": ""}, {"account_id": "12"}):
        with pytest.raises(ValueError):
            build_policy(lambdas(1), **{**KW, **bad})


def test_workload_session_has_no_backend_access():
    policy = build_policy(lambdas(1), **KW)
    assert not any(a.startswith("s3:") for s in allows(policy) for a in s["Action"])
    assert any("s3:GetObject" in s["Action"] and s.get("Resource") == ["*"] for s in denies(policy))
    bucket = f"arn:aws:s3:::{SB}"
    assert any(s["Action"] == ["*"] and {bucket, bucket + "/*"} <= set(s["Resource"])
               for s in denies(policy) if "Resource" in s)


# ---------- butterfly + iam deny ----------
def test_butterfly_and_iam_denied():
    p = build_policy(lambdas(1), **KW)
    assert {"Effect": "Deny", "Action": ["*"], "Resource": list(BFLY)} in p["Statement"]
    assert {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]} in p["Statement"]


def test_empty_butterfly_arns_refused():
    with pytest.raises(ValueError):
        build_policy(lambdas(1), **{**KW, "butterfly_arns": ()})


# ---------- plan-supplied ARNs are untrusted ----------
@pytest.mark.parametrize("arn", [
    "*", f"arn:aws:lambda:{REGION}:{ACCT}:function:*", f"arn:aws:lambda:{REGION}:999999999999:function:w",
    f"arn:aws:lambda:eu-west-1:{ACCT}:function:w", "arn:aws:s3:::x", None,
])
def test_bad_lambda_arn_refused(arn):
    c = Change("a", "aws_lambda_function", Action.DELETE, "t", "g", None, arn, "w")
    with pytest.raises(ValueError):
        build_policy(eff(c), **KW)


def test_unknown_or_empty_effect_refused():
    with pytest.raises(ValueError):
        build_policy(eff(lam(1), unknown=True, unknown_reasons=("x",)), **KW)
    with pytest.raises(ValueError):
        build_policy(eff(), **KW)


# ---------- unsupported type ----------
def test_unsupported_type_keyerror():
    c = Change("r", "aws_iam_role", Action.DELETE, "t", "g", None, "arn:aws:iam::1:role/x", "x")
    with pytest.raises(KeyError):
        build_policy(eff(c), **KW)
    with pytest.raises(KeyError):
        action_map.mutating_actions("aws_instance", Action.DELETE)
    with pytest.raises(KeyError):
        action_map.read_actions("aws_instance")


def test_every_supported_type_has_delete_and_reads():
    assert set(action_map.SUPPORTED_TYPES) == {
        "aws_lambda_function", "aws_dynamodb_table", "aws_s3_bucket", "aws_security_group",
        "aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_policy"}
    for t in action_map.SUPPORTED_TYPES:
        assert action_map.mutating_actions(t, Action.DELETE)
        assert action_map.read_actions(t)


# ---------- creates and replaces: not in the v1 must tier ----------
CREATES = [
    Change("a", "aws_lambda_function", Action.CREATE, "t", "g", None, None, "w-new"),
    Change("t", "aws_dynamodb_table", Action.CREATE, "t", "g", None, None, "a"),
    Change("sg", "aws_security_group", Action.CREATE, "t", "g", None, None, "sg"),
    Change("b", "aws_s3_bucket", Action.CREATE, "t", "g", None, None, "new-bucket"),
    Change("lc", "aws_s3_bucket_lifecycle_configuration", Action.CREATE, "t", "g", None, "arn:aws:s3:::old-bucket", "old-bucket"),
    lam(2, Action.REPLACE),
    Change("sg", "aws_security_group", Action.REPLACE, "t", "g", None, SG_ARN, "sg"),
]


@pytest.mark.parametrize("c", CREATES, ids=lambda c: f"{c.type}-{c.action.value}")
def test_create_and_replace_refused(c):
    with pytest.raises(Unsupported):
        build_policy(eff(c), **KW)
    with pytest.raises(Unsupported):  # also when mixed with an allowed delete
        build_policy(eff(lam(1), c), **KW)
    with pytest.raises(Unsupported):
        action_map.mutating_actions(c.type, c.action)


def test_no_create_switch_exists():
    with pytest.raises(TypeError):
        build_policy(eff(CREATES[0]), allow_creates=True, **KW)


def test_s3_bucket_update_unsupported():
    """PutBucketTagging replaces the whole tag set (protected keys included): never minted in v1."""
    c = Change("b", "aws_s3_bucket", Action.UPDATE, "t", "g", None, "arn:aws:s3:::old-bucket", "old-bucket")
    with pytest.raises(Unsupported):
        build_policy(eff(c), **KW)
    for t in action_map.SUPPORTED_TYPES:
        for act in (Action.DELETE, Action.UPDATE):
            try:
                acts = action_map.mutating_actions(t, act)
            except Unsupported:
                continue
            assert "s3:PutBucketTagging" not in acts and "s3:DeleteBucketTagging" not in acts


def _all_generated_policies():
    sg_upd = Change("sg", "aws_security_group", Action.UPDATE, "t", "g", None, SG_ARN, "sg",
                    ac("ingress", "egress", "tags.owner"))
    sg_del = Change("sg", "aws_security_group", Action.DELETE, "t", "g", None, SG_ARN, "sg")
    tbl = lambda a: Change("t", "aws_dynamodb_table", a, "t", "g", None,
                           f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders", "orders",
                           ac("ttl", "billing_mode", "point_in_time_recovery", "tags.x") if a is Action.UPDATE else ())
    bkt = Change("b", "aws_s3_bucket", Action.DELETE, "t", "g", None, "arn:aws:s3:::old-bucket", "old-bucket")
    lc = Change("lc", "aws_s3_bucket_lifecycle_configuration", Action.UPDATE, "t", "g", None,
                "arn:aws:s3:::old-bucket", "old-bucket", ac("rule"))
    bp = Change("bp", "aws_s3_bucket_policy", Action.DELETE, "t", "g", None, "arn:aws:s3:::old-bucket", "old-bucket")
    effects = [lambdas(n) for n in (1, 3, 10, 11, 25, 40)]
    tables = [Change(f"t{i}", "aws_dynamodb_table", Action.UPDATE, "t", "g", None,
                     f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders-{i}", f"orders-{i}", ac("read_capacity"))
              for i in range(5)]  # Lambda updates are NEEDS-TWO in v1: no policy (FAILURES.md 2026-11-25)
    effects += [eff(*tables), mixed(), eff(sg_upd), eff(sg_del),
                eff(tbl(Action.DELETE)), eff(tbl(Action.UPDATE)), eff(bkt), eff(lc), eff(bp)]
    return [build_policy(e, enforce_size=False, **KW) for e in effects]


def test_no_wildcard_resource_for_any_non_wildcard_read_action():
    """Only the reads with no resource-level support may sit in an Allow with '*' in a Resource."""
    for p in _all_generated_policies():
        for s in allows(p):
            if any("*" in r for r in as_list(s["Resource"])):
                assert set(s["Action"]) <= action_map.WILDCARD_RESOURCE_READS, s
                assert as_list(s["Resource"]) == ["*"], s


@pytest.mark.parametrize("stmt", [
    {"Effect": "Allow", "Action": ["dynamodb:TagResource"], "Resource": ["arn:aws:dynamodb:us-east-1:1:table/a*"]},
    {"Effect": "Allow", "Action": ["ec2:CreateTags"], "Resource": ["*"]},
    {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups", "ec2:AuthorizeSecurityGroupIngress"],
     "Resource": ["*"]},
    {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups"], "Resource": ["arn:aws:ec2:*"]},
])
def test_wildcard_guard_refuses(stmt):
    from minter.policy import check_no_wildcard_grants

    with pytest.raises(ValueError):
        check_no_wildcard_grants({"Version": "2012-10-17", "Statement": [stmt]})


def test_wildcard_guard_accepts_generated():
    from minter.policy import check_no_wildcard_grants

    for p in _all_generated_policies():
        check_no_wildcard_grants(p)


def test_lambda_refresh_reads_are_configuration_only():
    reads = set(action_map.read_actions("aws_lambda_function"))
    assert {"lambda:GetFunctionConfiguration", "lambda:GetPolicy", "lambda:ListTags",
            "lambda:ListVersionsByFunction"} <= reads
    assert "lambda:GetFunction" not in reads  # code download URL: denied, see FAILURES.md 2026-11-22


def test_ten_lambda_deletes_fit_session_policy():
    assert len(serialize(build_policy(lambdas(10), **KW), CredentialPath.SESSION_POLICY)) <= SESSION_POLICY_MAX_CHARS


# ---------- size and credential path ----------
def test_credential_path_for():
    assert credential_path_for(1) == CredentialPath.SESSION_POLICY
    assert credential_path_for(10) == CredentialPath.SESSION_POLICY
    assert credential_path_for(11) == CredentialPath.PER_CHANGE_ROLE
    assert credential_path_for(40) == CredentialPath.PER_CHANGE_ROLE
    assert credential_path_for(0) == CredentialPath.NONE
    assert credential_path_for(41) == CredentialPath.NONE


def test_serialize_is_compact():
    s = serialize(build_policy(lambdas(1), **KW))
    assert ", " not in s and ": " not in s and "\n" not in s
    assert s == json.dumps(json.loads(s), separators=(",", ":"))


def test_session_path_too_large_raises():
    big = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": ["x:y"], "Resource": ["a" * 3000]}]}
    with pytest.raises(PolicyTooLarge):
        serialize(big, CredentialPath.SESSION_POLICY)
    serialize(big, CredentialPath.PER_CHANGE_ROLE)  # fits the role limit
    huge = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": ["x:y"], "Resource": ["a" * 11000]}]}
    with pytest.raises(PolicyTooLarge):
        serialize(huge, CredentialPath.PER_CHANGE_ROLE)


def test_build_policy_enforces_limit_for_its_path():
    p = build_policy(lambdas(40), **KW)
    assert len(serialize(p)) <= ROLE_INLINE_POLICY_MAX_CHARS
    for n in (1, 3, 10, 20, 40):
        try:
            p = build_policy(lambdas(n), **KW)
        except PolicyTooLarge:
            limit = SESSION_POLICY_MAX_CHARS if n <= 10 else ROLE_INLINE_POLICY_MAX_CHARS
            assert len(serialize(build_policy(lambdas(n), enforce_size=False, **KW))) > limit
        else:
            limit = SESSION_POLICY_MAX_CHARS if n <= 10 else ROLE_INLINE_POLICY_MAX_CHARS
            assert len(serialize(p)) <= limit


def test_over_forty_refused():
    with pytest.raises(ValueError):
        build_policy(lambdas(41), **KW)


def test_six_type_plan_exceeds_session_limit_and_is_refused():
    # measured: 2924 chars > 2048. Fails closed rather than truncating.
    with pytest.raises(PolicyTooLarge):
        build_policy(mixed(), **KW)


# ---------- CLI: python3 -m minter.policy ----------
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from minter import policy as policy_mod  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TAGS = {"group": "g", "env": "test", "role": "primary", "min_capacity": "1"}


def _rc(i, actions=("delete",), typ="aws_lambda_function", tags=None, arn=None, name=None, attr="timeout"):
    name = name or f"w-{i:02d}"
    before = {"function_name": name, "arn": arn or f"arn:aws:lambda:{REGION}:{ACCT}:function:{name}",
              "tags": dict(tags or TAGS), attr: 3}
    after = None if list(actions) == ["delete"] else {**before, attr: 5}
    return {"address": f"{typ}.w[{i}]", "mode": "managed", "type": typ, "name": "w",
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": list(actions), "before": before, "after": after, "after_unknown": {},
                       "before_sensitive": {}, "after_sensitive": {} if after else False}}


def _plan(tmp_path, rcs, name="plan.json"):
    f = tmp_path / name
    f.write_text(json.dumps({"format_version": "1.2", "resource_changes": rcs}))
    return f


def _claim(tmp_path, **kw):
    c = {"ticket_hash": "a" * 64, "kind": "delete", "type": "aws_lambda_function", "selector": "g",
         "max_count": 40, "env": ["test"], "attributes": [], "confirmed_by_author": True}
    c.update(kw)
    f = tmp_path / "claim.json"
    f.write_text(json.dumps(c))
    return f


def _cli(tmp_path, plan, claim, mode="session", extra=()):
    out = tmp_path / "policy.json"
    argv = ["--plan", str(plan), "--claim", str(claim), "--mode", mode, "--out", str(out),
            "--account-id", ACCT, "--state-bucket", SB, "--state-key", SK,
            "--butterfly-arn", BFLY[0], "--butterfly-arn", BFLY[1], *extra]
    return policy_mod.main(argv), out


def test_cli_session_policy_written_and_matches_builder(tmp_path, capsys):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(i) for i in range(3)]), _claim(tmp_path))
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    pol = json.loads(out.read_text())
    assert summary["chars"] == len(serialize(pol)) and summary["credential_path"] == "session_policy"
    assert summary["limit_chars"] == SESSION_POLICY_MAX_CHARS and summary["resources"] == 3
    arns = {f"arn:aws:lambda:{REGION}:{ACCT}:function:w-0{i}" for i in range(3)}
    assert set(allows(pol)[0]["Resource"]) == arns
    assert {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]} in pol["Statement"]


def test_cli_role_mode_for_20(tmp_path, capsys):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(i) for i in range(20)]), _claim(tmp_path), mode="role")
    assert rc == 0 and json.loads(capsys.readouterr().out)["credential_path"] == "per_change_role"


@pytest.mark.parametrize("n,mode", [(3, "role"), (20, "session")])
def test_cli_wrong_mode_refused(tmp_path, n, mode):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(i) for i in range(n)]), _claim(tmp_path), mode=mode)
    assert rc == policy_mod.EXIT_CLAIM and not out.exists()


def test_cli_too_large_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(policy_mod, "SESSION_POLICY_MAX_CHARS", 500)
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(i) for i in range(3)]), _claim(tmp_path))
    assert rc == policy_mod.EXIT_TOO_LARGE and not out.exists()
    assert "PolicyTooLarge" in capsys.readouterr().err


def test_cli_unknown_plan_refused(tmp_path):
    rc, out = _cli(tmp_path, ROOT / "tests" / "fixtures" / "plans" / "malformed_plan.json", _claim(tmp_path))
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()


def test_cli_iam_in_plan_is_unknown(tmp_path):
    iam = {"address": "aws_iam_role.x", "mode": "managed", "type": "aws_iam_role", "name": "x",
           "change": {"actions": ["no-op"], "before": {}, "after": {}, "after_unknown": {},
                      "before_sensitive": {}, "after_sensitive": {}}}
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(0), iam]), _claim(tmp_path))
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()


def test_cli_unsupported_type_refused(tmp_path):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(0, typ="aws_instance")]), _claim(tmp_path, type="aws_instance"))
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()


def test_cli_foreign_arn_refused(tmp_path):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(0, arn="arn:aws:lambda:us-east-1:999999999999:function:w-00")]),
                   _claim(tmp_path))
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()


@pytest.mark.parametrize("claim_kw", [
    {"kind": "update"}, {"type": "aws_dynamodb_table"}, {"env": ["prod"]}, {"selector": "other"},
    {"max_count": 2}, {"confirmed_by_author": False}, {"kind": "nonsense"},
])
def test_cli_claim_mismatch_refused(tmp_path, claim_kw):
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(i) for i in range(3)]), _claim(tmp_path, **claim_kw))
    assert rc == policy_mod.EXIT_CLAIM and not out.exists()


@pytest.mark.parametrize("extra,expected", [
    ({}, policy_mod.EXIT_CLAIM),
    ({"attribute_values": {"timeout": 5}}, policy_mod.EXIT_OK),
    ({"attribute_values": {"timeout": 9}}, policy_mod.EXIT_CLAIM),
    ({"attribute_values": {"timeout": "synthetic-value"}}, policy_mod.EXIT_CLAIM),
    ({"attribute_values": ["synthetic-value"]}, policy_mod.EXIT_CLAIM),
])
def test_cli_update_checks_exact_claim_values(tmp_path, capsys, extra, expected):
    # a table: a Lambda update is NEEDS-TWO in v1 (FAILURES.md 2026-11-25), tested below
    plan = _plan(tmp_path, [_rc(0, actions=("update",), typ="aws_dynamodb_table", attr="read_capacity",
                                arn=f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders", name="orders")])
    extra = {k: ({"read_capacity": v["timeout"]} if isinstance(v, dict) else v) for k, v in extra.items()}
    claim = _claim(tmp_path, kind="update", type="aws_dynamodb_table", attributes=["read_capacity"], **extra)
    code, out = _cli(tmp_path, plan, claim)
    assert code == expected and out.exists() == (expected == policy_mod.EXIT_OK)
    assert "synthetic-value" not in capsys.readouterr().err


def test_cli_exact_lambda_update_writes_no_policy(tmp_path):
    plan = _plan(tmp_path, [_rc(0, actions=("update",))])
    claim = _claim(tmp_path, kind="update", attributes=["timeout"], attribute_values={"timeout": 5})
    code, out = _cli(tmp_path, plan, claim)
    assert code == policy_mod.EXIT_UNKNOWN and not out.exists()


def test_cli_rejects_duplicate_claim_value_keys(tmp_path):
    plan = _plan(tmp_path, [_rc(0, actions=("update",))])
    claim = _claim(tmp_path, kind="update", attributes=["timeout"], attribute_values={"timeout": 5})
    claim.write_text(claim.read_text().replace('{"timeout": 5}', '{"timeout": 9, "timeout": 5}'))
    code, out = _cli(tmp_path, plan, claim)
    assert code == policy_mod.EXIT_USAGE and not out.exists()


def test_cli_create_claim_refused(tmp_path):
    rc_ = _rc(0, actions=("create",))
    rc_["change"]["before"] = None
    rc_["change"]["after"] = {"function_name": "w-new", "tags": TAGS, "timeout": 3}
    rc_["change"]["before_sensitive"] = False
    rc_["change"]["after_sensitive"] = {}
    rc, out = _cli(tmp_path, _plan(tmp_path, [rc_]), _claim(tmp_path, kind="create"))
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()


def test_cli_bad_inputs_refused(tmp_path):
    claim = _claim(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert _cli(tmp_path, bad, claim)[0] == policy_mod.EXIT_USAGE
    assert _cli(tmp_path, tmp_path / "missing.json", claim)[0] == policy_mod.EXIT_USAGE
    assert _cli(tmp_path, _plan(tmp_path, [_rc(0)]), bad)[0] == policy_mod.EXIT_USAGE
    assert _cli(tmp_path, _plan(tmp_path, []), claim)[0] == policy_mod.EXIT_UNKNOWN  # no changes
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(0)]), claim, extra=["--butterfly-arn", "*"])
    assert rc == policy_mod.EXIT_UNKNOWN and not out.exists()
    assert policy_mod.main(["--plan", "x"]) == policy_mod.EXIT_USAGE


def test_cli_engine_missing_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "engine.effect", None)  # import raises ImportError
    rc, out = _cli(tmp_path, _plan(tmp_path, [_rc(0)]), _claim(tmp_path))
    assert rc == policy_mod.EXIT_NO_ENGINE and not out.exists()
    assert "parse_plan is not available" in capsys.readouterr().err


def test_cli_runs_as_module(tmp_path):
    plan, claim = _plan(tmp_path, [_rc(0)]), _claim(tmp_path)
    out = tmp_path / "p.json"
    r = subprocess.run([sys.executable, "-m", "minter.policy", "--plan", str(plan), "--claim", str(claim),
                        "--mode", "session", "--out", str(out), "--account-id", ACCT, "--state-bucket", SB,
                        "--state-key", SK, "--butterfly-arn", BFLY[0]], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["chars"] == len(serialize(json.loads(out.read_text())))
    r = subprocess.run([sys.executable, "-m", "minter.policy", "--plan", str(plan), "--claim", str(claim),
                        "--mode", "role", "--out", str(tmp_path / "q.json"), "--account-id", ACCT,
                        "--state-bucket", SB, "--state-key", SK, "--butterfly-arn", BFLY[0]],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode != 0 and not (tmp_path / "q.json").exists()



# ---------- update grants follow the changed attributes ----------
def _update_actions(change):
    p = build_policy(eff(change), **KW)
    return {a for s in allows(p) for a in s["Action"] if not a.startswith("s3:")} - set(
        action_map.read_actions(change.type))


def _mapped(change):
    """The attribute mapping alone: for Lambda it is the ceiling, never a grant (NEEDS-TWO in v1)."""
    return set(action_map.mapped_update_actions(change.type, change.changed_attributes))


LAMBDA_ALL_UPDATE = {"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:TagResource",
                     "lambda:UntagResource", "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency"}


@pytest.mark.parametrize("attrs,expected", [
    (("tags.owner",), {"lambda:TagResource", "lambda:UntagResource"}),
    (("tags.owner", "tags_all.owner"), {"lambda:TagResource", "lambda:UntagResource"}),
    (("timeout",), {"lambda:UpdateFunctionConfiguration"}),
    (("environment[0].variables.X",), {"lambda:UpdateFunctionConfiguration"}),
    (("source_code_hash",), {"lambda:UpdateFunctionCode"}),
    (("filename", "source_code_hash", "last_modified"), {"lambda:UpdateFunctionCode"}),
    (("image_uri",), {"lambda:UpdateFunctionCode"}),
    (("architectures",), {"lambda:UpdateFunctionCode"}),
    (("reserved_concurrent_executions",), {"lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency"}),
    (("memory_size", "s3_key"), {"lambda:UpdateFunctionConfiguration", "lambda:UpdateFunctionCode"}),
])
def test_lambda_update_maps_only_what_attributes_need_and_is_never_granted(attrs, expected):
    assert _mapped(lam(1, Action.UPDATE, attrs)) == expected
    with pytest.raises(Unsupported, match="lambda:GetFunction"):  # NEEDS-TWO (FAILURES.md 2026-11-25)
        build_policy(eff(lam(1, Action.UPDATE, attrs)), **KW)


def test_tags_only_lambda_update_maps_no_code_or_config_update():
    got = _mapped(lam(1, Action.UPDATE, ("tags.owner",)))
    assert "lambda:UpdateFunctionCode" not in got and "lambda:UpdateFunctionConfiguration" not in got


def test_lambda_update_is_unsupported_even_beside_a_valid_delete():
    with pytest.raises(Unsupported, match="NEEDS-TWO"):
        build_policy(eff(lam(0), lam(1, Action.UPDATE, ("timeout",))), **KW)
    with pytest.raises(Unsupported):
        action_map.update_actions("aws_lambda_function", ac("timeout"))
    # the ceiling the deploy role and boundary allow is unchanged, so no IAM change is needed
    assert "lambda:UpdateFunctionConfiguration" in action_map.mutating_actions("aws_lambda_function", Action.UPDATE)
    assert build_policy(eff(lam(0)), **KW)  # Lambda delete stays must tier


def test_only_lambda_updates_need_a_denied_read():
    from engine.types import UPDATE_NEEDS_DENIED_READ
    from minter.policy import DENY_DATA_READS

    assert UPDATE_NEEDS_DENIED_READ == {"aws_lambda_function": "lambda:GetFunction"}
    assert set(UPDATE_NEEDS_DENIED_READ.values()) <= set(DENY_DATA_READS)


@pytest.mark.parametrize("attrs,expected", [
    (("ttl",), {"dynamodb:UpdateTimeToLive"}),
    (("ttl[0].enabled",), {"dynamodb:UpdateTimeToLive"}),
    (("point_in_time_recovery",), {"dynamodb:UpdateContinuousBackups"}),
    (("billing_mode", "read_capacity"), {"dynamodb:UpdateTable"}),
    (("global_secondary_index",), {"dynamodb:UpdateTable"}),
    (("tags.owner",), {"dynamodb:TagResource", "dynamodb:UntagResource"}),
])
def test_dynamodb_update_grants_only_what_attributes_need(attrs, expected):
    c = Change("t", "aws_dynamodb_table", Action.UPDATE, "t", "g", None,
               f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders", "orders", ac(*attrs))
    assert _update_actions(c) == expected


@pytest.mark.parametrize("attrs,expected", [
    (("ingress",), {"ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
                    "ec2:UpdateSecurityGroupRuleDescriptionsIngress"}),
    (("egress[0].cidr_blocks",), {"ec2:AuthorizeSecurityGroupEgress", "ec2:RevokeSecurityGroupEgress",
                                  "ec2:UpdateSecurityGroupRuleDescriptionsEgress"}),
    (("tags.owner",), {"ec2:CreateTags", "ec2:DeleteTags"}),
])
def test_security_group_update_grants_only_what_attributes_need(attrs, expected):
    c = Change("sg", "aws_security_group", Action.UPDATE, "t", "g", None, SG_ARN, "sg", ac(*attrs))
    assert _update_actions(c) == expected


@pytest.mark.parametrize("type_,attrs", [
    ("aws_lambda_function", ("role",)),  # needs iam:PassRole
    ("aws_lambda_function", ("code_signing_config_arn",)),
    ("aws_lambda_function", ("no_such_attribute",)),
    ("aws_lambda_function", ()),  # an update that changes nothing visible
    ("aws_lambda_function", ("tags.env",)),  # protected tag key: NEEDS-TWO, no v1 apply path
    ("aws_lambda_function", ("tags_all.min_capacity",)),
    ("aws_dynamodb_table", ("replica",)),
    ("aws_dynamodb_table", ("tags.group",)),
    ("aws_security_group", ("tags.role",)),
    ("aws_security_group", ("unknown_attr",)),
])
def test_unmapped_or_protected_update_attribute_unsupported(type_, attrs):
    arn = {"aws_lambda_function": f"arn:aws:lambda:{REGION}:{ACCT}:function:w",
           "aws_dynamodb_table": f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders",
           "aws_security_group": SG_ARN}[type_]
    c = Change("x", type_, Action.UPDATE, "t", "g", None, arn, "w", ac(*attrs))
    with pytest.raises(Unsupported):
        build_policy(eff(c), **KW)


def test_whole_tags_map_change_touching_protected_key_unsupported():
    c = Change("x", "aws_lambda_function", Action.UPDATE, "t", "g", None,
               f"arn:aws:lambda:{REGION}:{ACCT}:function:w", "w",
               (AttributeChange("tags", None, {"env": "prod", "owner": "a"}),))
    with pytest.raises(Unsupported):
        build_policy(eff(c), **KW)
    ok = Change("x", "aws_lambda_function", Action.UPDATE, "t", "g", None,
                f"arn:aws:lambda:{REGION}:{ACCT}:function:w", "w",
                (AttributeChange("tags", None, {"owner": "a"}),))
    assert _mapped(ok) == {"lambda:TagResource", "lambda:UntagResource"}
    table = Change("t", "aws_dynamodb_table", Action.UPDATE, "t", "g", None,
                   f"arn:aws:dynamodb:{REGION}:{ACCT}:table/orders", "orders",
                   (AttributeChange("tags", None, {"env": "prod", "owner": "a"}),))
    with pytest.raises(Unsupported):
        build_policy(eff(table), **KW)
    table_ok = replace(table, changed_attributes=(AttributeChange("tags", None, {"owner": "a"}),))
    assert _update_actions(table_ok) == {"dynamodb:TagResource", "dynamodb:UntagResource"}


def test_update_union_equals_ceiling_set():
    """mutating_actions(type, UPDATE) is the union of every attribute's actions (the ceiling)."""
    for t, m in action_map.UPDATE_ATTRIBUTE_ACTIONS.items():
        assert set(action_map.mutating_actions(t, Action.UPDATE)) == {a for acts in m.values() for a in acts}


# ---- Butterfly's own resources (FAILURES.md 2026-11-25, attack A20) ----
def test_no_allow_on_a_butterfly_arn_pattern():
    # name does not carry the prefix: only the configured butterfly_arns pattern identifies it
    own = Change("aws_s3_bucket.ledger", "aws_s3_bucket", Action.DELETE, "test", "g", None,
                 "arn:aws:s3:::butterfly-ledger", "ledger-alias")
    with pytest.raises(ValueError, match="Butterfly"):
        build_policy(eff(lam(1), own), **KW)


def test_no_allow_on_a_glob_matched_butterfly_arn():
    kw = {**KW, "butterfly_arns": (f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-*",)}
    own = Change("aws_lambda_function.m", "aws_lambda_function", Action.DELETE, "test", "g", "worker",
                 f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-minter", "butterfly-minter")
    with pytest.raises(ValueError, match="Butterfly"):
        build_policy(eff(own), **kw)


def test_no_allow_on_a_prefixed_name_outside_the_configured_patterns():
    own = Change("aws_dynamodb_table.t", "aws_dynamodb_table", Action.DELETE, "test", "g", None,
                 f"arn:aws:dynamodb:{REGION}:{ACCT}:table/butterfly-ledger", "butterfly-ledger")
    with pytest.raises(ValueError, match="Butterfly"):
        build_policy(eff(own), **KW)


def test_butterfly_guard_near_miss_still_builds():
    other = Change("aws_lambda_function.m", "aws_lambda_function", Action.DELETE, "test", "g", "worker",
                   f"arn:aws:lambda:{REGION}:{ACCT}:function:my-butterfly-fn", "my-butterfly-fn")
    build_policy(eff(other), **{**KW, "butterfly_arns": (f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-*",)})


@pytest.mark.parametrize("arn", ["arn:aws:s3:::bf-spike-a-111122223333"])
def test_no_allow_on_the_state_bucket(arn):
    # gate.py's runtime values: the state bucket carries no butterfly- prefix
    kw = {**KW, "state_bucket": "bf-spike-a-111122223333",
          "butterfly_arns": (f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-*",)}
    state = Change("aws_s3_bucket.s", "aws_s3_bucket", Action.DELETE, "test", "g", None, arn,
                   "bf-spike-a-111122223333")
    with pytest.raises(ValueError, match="Butterfly"):
        build_policy(eff(state), **kw)


def test_check_not_butterfly_covers_state_bucket_objects():
    from minter.policy import check_not_butterfly
    obj = Change("aws_s3_bucket_policy.p", "aws_s3_bucket_policy", Action.DELETE, "test", "g", None,
                 "arn:aws:s3:::trusted-state/some/key", "trusted-state")
    with pytest.raises(ValueError, match="Butterfly"):
        check_not_butterfly(eff(obj), ("arn:aws:s3:::butterfly-*",), "trusted-state")
