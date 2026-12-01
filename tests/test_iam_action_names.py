"""Every IAM action string Butterfly writes is a real IAM action name (FAILURES.md 2026-11-28).

The first live Access Analyzer run found API operation names used as IAM actions
(dynamodb:ExecuteStatement, dynamodb:BatchExecuteStatement, dynamodb:TransactGetItems,
s3:DeleteBucketTagging). IAM ignores an unknown action, so in a Deny it silently denies nothing.
The allow-list tests/fixtures/iam_actions.json is copied from the AWS Service Authorization Reference
(machine-readable form; source URLs inside the file). No test here makes an AWS call.
"""
from __future__ import annotations

import fnmatch
import json
import re
import shutil
from pathlib import Path

import pytest

from minter import action_map
from scripts import validate_policies as vp

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "iam_actions.json"
TF = shutil.which("terraform")


def _valid() -> dict[str, list[str]]:
    data = json.loads(FIXTURE.read_text())
    assert data["_source"]["urls"], "allow-list must cite its source"
    return data["actions"]


VALID = _valid()
_LOWER = {svc: {a.lower() for a in acts} for svc, acts in VALID.items()}


def action_problem(action: object) -> str | None:
    """None if `action` is "*", a known action, or a wildcard matching at least one known action of
    its service. IAM action names are case-insensitive, so the comparison is too."""
    if action == "*":
        return None
    if not isinstance(action, str) or not re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9*?]+", action):
        return "malformed"
    svc, name = action.split(":", 1)
    if svc not in _LOWER:
        return f"service {svc!r} is not in the allow-list (add it from the Service Authorization Reference)"
    name = name.lower()
    if "*" in name or "?" in name:
        return None if any(fnmatch.fnmatchcase(a, name) for a in _LOWER[svc]) else "wildcard matches no action"
    return None if name in _LOWER[svc] else "not an IAM action"


def _actions(doc: dict) -> list[str]:
    out = []
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    for s in stmts:
        for k in ("Action", "NotAction"):
            v = s.get(k, [])
            out += [v] if isinstance(v, str) else list(v)
    return out


def _action_map_actions() -> set[str]:
    acts: set[str] = set()
    for t in action_map.SUPPORTED_TYPES:
        acts |= set(action_map.read_actions(t))
        acts |= set(action_map._RAW[t][0])
    for amap in action_map.UPDATE_ATTRIBUTE_ACTIONS.values():
        for v in amap.values():
            acts |= set(v)
    return acts


@pytest.fixture(scope="module")
def rendered():
    if TF is None:
        pytest.skip("terraform not installed")
    try:
        return vp.collect()
    except vp.RenderError as e:
        if "init" in str(e):
            pytest.skip("cannot download the AWS provider (no network)")
        raise


# ---- the checker itself
@pytest.mark.parametrize("bad", ["dynamodb:ExecuteStatement", "dynamodb:BatchExecuteStatement",
                                 "dynamodb:TransactGetItems", "dynamodb:TransactWriteItems",
                                 "s3:DeleteBucketTagging", "s3:Nope*", "nosuchsvc:Get", "", None, "s3"])
def test_checker_rejects_operation_names_and_junk(bad):
    assert action_problem(bad) is not None


@pytest.mark.parametrize("good", ["*", "iam:*", "s3:GetObject*", "ssm:GetParameter*", "sts:AssumeRole*",
                                  "dynamodb:PartiQLSelect", "dynamodb:GetItem", "s3:PutBucketTagging",
                                  "s3:getobject"])
def test_checker_accepts_actions_and_wildcards(good):
    assert action_problem(good) is None


def test_allow_list_has_the_reference_mappings():
    """The replacements this fix relies on exist; the operation names do not."""
    assert {"PartiQLSelect", "PartiQLInsert", "PartiQLUpdate", "PartiQLDelete", "GetItem"} <= set(VALID["dynamodb"])
    assert not {"ExecuteStatement", "BatchExecuteStatement", "TransactGetItems"} & set(VALID["dynamodb"])
    assert "PutBucketTagging" in VALID["s3"] and "DeleteBucketTagging" not in VALID["s3"]


# ---- every policy Butterfly writes
def test_every_rendered_policy_uses_only_valid_actions(rendered):
    assert len(rendered) == 25  # + eval-role trust and invoke policies (scripts/eval_role_policy.py)
    bad = sorted({(e["id"], a, p) for e in rendered for a in _actions(e["document"])
                  if (p := action_problem(a))})
    assert not bad, bad


def test_action_map_uses_only_valid_actions():
    bad = sorted((a, p) for a in _action_map_actions() if (p := action_problem(a)))
    assert not bad, bad


def test_minter_data_read_deny_uses_only_valid_actions():
    from minter.policy import DENY_DATA_READS

    assert not [(a, p) for a in DENY_DATA_READS if (p := action_problem(a))]


def test_spike_hand_written_policies_use_only_valid_actions():
    """Single-line policy JSON in the Spike A scripts (not part of the validate_policies inventory)."""
    found = 0
    for sh in sorted((ROOT / "spikes" / "spike_a").glob("*.sh")):
        for line in sh.read_text().splitlines():
            i = line.find('{"Version":"2012-10-17"')
            if i < 0:
                continue
            doc, _ = json.JSONDecoder().raw_decode(line[i:])
            found += 1
            bad = [(sh.name, a, p) for a in _actions(doc) if (p := action_problem(a))]
            assert not bad, bad
    assert found >= 5


# ---- the data-read deny covers PartiQL reads
def _denied_unconditionally(doc: dict) -> list[str]:
    return [a for s in doc["Statement"] if s.get("Effect") == "Deny" and "Condition" not in s
            and s.get("Resource") in ("*", ["*"])
            for a in ([s["Action"]] if isinstance(s.get("Action"), str) else s.get("Action", []))]


def _covers(patterns: list[str], action: str) -> bool:
    return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)


def test_minter_data_read_deny_covers_partiql_select():
    from minter.policy import DENY_DATA_READS

    # PartiQLSelect: ExecuteStatement/BatchExecuteStatement/ExecuteTransaction reads.
    # GetItem: also authorizes TransactGetItems.
    for a in ("dynamodb:PartiQLSelect", "dynamodb:GetItem", "dynamodb:BatchGetItem"):
        assert _covers(list(DENY_DATA_READS), a), a


@pytest.mark.parametrize("key", ["infra:aws_iam_policy.boundary:policy", "infra:aws_iam_role_policy.deploy:policy",
                                 'infra:aws_iam_role_policy.readonly["plan"]:policy',
                                 'infra:aws_iam_role_policy.readonly["developer"]:policy'])
def test_rendered_data_read_deny_covers_partiql_select(rendered, key):
    doc = {e["id"]: e["document"] for e in rendered}[key]
    denied = _denied_unconditionally(doc)
    for a in ("dynamodb:PartiQLSelect", "dynamodb:GetItem"):
        assert _covers(denied, a), (key, a)


def test_minted_policies_deny_partiql_select(rendered):
    minted = [e for e in rendered if e["source"] in ("replay", "attack")
              or (e["source"] == "spike-a" and "trust" not in e["id"])]
    assert len(minted) == 8
    for e in minted:
        assert _covers(_denied_unconditionally(e["document"]), "dynamodb:PartiQLSelect"), e["id"]


# ---- ARN-typed condition keys use ARN operators (Access Analyzer STRING_LIKE_OPERATOR_WITH_ARN_CONDITION_KEYS)
ARN_KEYS = {"iam:permissionsboundary", "aws:principalarn", "aws:sourcearn"}


def test_no_string_like_operator_on_arn_condition_keys(rendered):
    bad = []
    for e in rendered:
        stmts = e["document"]["Statement"]
        for s in stmts if isinstance(stmts, list) else [stmts]:
            for op, kv in (s.get("Condition") or {}).items():
                base = op.split(":")[-1].removesuffix("IfExists")
                if base in ("StringLike", "StringNotLike") and ARN_KEYS & {k.lower() for k in kv}:
                    bad.append((e["id"], s.get("Sid"), op))
    assert not bad, bad


def test_scp_create_change_role_requires_boundary_by_arn_operator():
    doc = json.loads((ROOT / "infra" / "org" / "scp_workload.json").read_text())
    s = next(s for s in doc["Statement"] if s["Sid"] == "DenyCreateChangeRoleWithoutBoundary")
    # ArnNotLike, like StringNotLike, is true when the key is absent: a CreateRole with no boundary is denied.
    assert s == {"Sid": "DenyCreateChangeRoleWithoutBoundary", "Effect": "Deny", "Action": "iam:CreateRole",
                 "Resource": "arn:aws:iam::*:role/butterfly-chg-*",
                 "Condition": {"ArnNotLike": {"iam:PermissionsBoundary":
                                              "arn:aws:iam::*:policy/butterfly-chg-boundary"}}}
