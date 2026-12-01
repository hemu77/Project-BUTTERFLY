"""Formal check of every minted policy with IAM Access Analyzer custom policy checks, before any key.

Two kinds of check, on the exact policy string the minter is about to issue:
  CheckNoNewAccess        newPolicyDocument=the session policy, existingPolicyDocument=a CEILING built
                          here independently of the builder: only the plan's exact ARNs, and per ARN
                          only the reads of its type plus the mutating actions the confirmed claim's
                          kind (delete) or named attributes (update) can need (minter/action_map.py).
                          No Condition, no Deny. Must be PASS.
  CheckAccessNotGranted   crown jewels, one `access` entry per call (the API's maximum), at most 100
                          actions and 100 resources per entry (split above that):
                            iam          iam:* and the escalation actions, sts:AssumeRole, on any resource
                            state-bucket any action on the Terraform state bucket and its objects
                            butterfly-resources  any action on Butterfly's own ARN patterns, the dogfood
                                         log bucket and the minter's own principal
                            data-reads   broad data reads (s3:GetObject, dynamodb:GetItem/Scan/Query,
                                         secretsmanager:GetSecretValue, kms:Decrypt, ...) on any resource
                          Each must be PASS.

Fail closed: no ceiling (claim and plan disagree, bad ARN, unmapped attribute), an unusable policy or
protected ARN, a FAIL, any service error (throttling included; botocore's own retries are the only
retries), any exception, or a response whose `result` is not exactly PASS or FAIL: FormalCheckFailed,
and the caller mints nothing. Each check leaves one record {check, result, reasons}; result is PASS,
FAIL or ERROR; for ERROR the reason is the AWS error code or the exception class, never its message.

Parameter names, the one-entry `access` list and the 100/100/2048 limits are from the botocore service
model (accessanalyzer, botocore 1.44.9) and the API reference, read 2026-12-01:
https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckAccessNotGranted.html
https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_Access.html
https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html
Wildcards in a checked resource are allowed only in the resource ID part (API_Access); a protected
ARN with one elsewhere is refused here rather than sent. Each call is billed ($0.0020 per custom
policy check call, https://aws.amazon.com/iam/access-analyzer/pricing/): a passing mint is 5 calls.
IAM: the caller needs access-analyzer:CheckNoNewAccess and access-analyzer:CheckAccessNotGranted
(read-only, no resource types: Resource "*").
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

from engine.claims import claim_path, top_path
from engine.signatures import butterfly_arn_patterns, dogfood_bucket_name
from engine.types import Action, Claim, EffectSet
from minter.action_map import (
    UPDATE_ATTRIBUTE_ACTIONS, WILDCARD_RESOURCE_READS, mutating_actions, read_actions,
)
from minter.policy import DENY_DATA_READS, _check_scalar, _exact_arn

# The live mint path (spikes/spike_a/gate.py) runs the check unless the operator passes --no-aa-check.
AA_CHECK_DEFAULT_ON = True

POLICY_TYPE = "IDENTITY_POLICY"
MAX_ACCESS_ENTRIES = 1  # CheckAccessNotGranted `access`: 0..1 items
MAX_ACTIONS = 100  # Access.actions
MAX_RESOURCES = 100  # Access.resources
MAX_RESOURCE_CHARS = 2048  # each resource string
MAX_REASONS = 20
MAX_REASON_CHARS = 500

NO_NEW_ACCESS = "CheckNoNewAccess:ceiling"
ACCESS_NOT_GRANTED = "CheckAccessNotGranted:"

IAM_ACTIONS = (
    "iam:*",
    # spelled out too, so a FAIL names them even if the service treats the wildcard differently
    "iam:AddUserToGroup", "iam:AttachGroupPolicy", "iam:AttachRolePolicy", "iam:AttachUserPolicy",
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:CreatePolicyVersion", "iam:CreateRole",
    "iam:CreateUser", "iam:DeleteRolePermissionsBoundary", "iam:PassRole", "iam:PutGroupPolicy",
    "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:PutUserPolicy", "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy", "iam:UpdateLoginProfile",
    "sts:AssumeRole",
)
DATA_READ_ACTIONS = tuple(sorted(
    {a for a in DENY_DATA_READS if "*" not in a}
    | {"ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",  # DENY_DATA_READS: ssm:GetParameter*
       "s3:GetObject", "dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query",
       "secretsmanager:GetSecretValue", "kms:Decrypt"}))

_ARN = re.compile(r"arn:aws:([a-z0-9-]+):([a-z0-9-]*):(\d{12}|):(.+)", re.S)


class FormalCheckFailed(Exception):
    """A check did not PASS. `records` holds every check run so far (the last one is the cause)."""

    def __init__(self, records: list[dict]):
        super().__init__("formal policy check failed")
        self.records = records


def _record(check: str, result: str, reasons: Iterable[str] = ()) -> dict:
    return {"check": check, "result": result, "reasons": [r[:MAX_REASON_CHARS] for r in reasons][:MAX_REASONS]}


# ---------------------------------------------------------------- the ceiling
def ceiling_policy(claim: Claim, effect: EffectSet, *, account_id: str, region: str) -> dict:
    """The most a key for this confirmed claim and plan may ever allow. ValueError when the claim and
    the plan disagree or anything cannot be mapped exactly (the caller refuses)."""
    _check_scalar("account_id", account_id, r"\d{12}")
    _check_scalar("region", region, r"[a-z]{2}-[a-z]+-\d")
    if not isinstance(claim, Claim) or claim.confirmed_by_author is not True:
        raise ValueError("claim is not confirmed by its author")
    if not isinstance(effect, EffectSet) or effect.unknown or not effect.changes:
        raise ValueError("EffectSet is UNKNOWN or empty")
    if len(effect.changes) > claim.max_count:
        raise ValueError(f"plan touches {len(effect.changes)} resources, claim allows {claim.max_count}")
    if claim.kind is Action.DELETE:
        claimed = set(mutating_actions(claim.type, Action.DELETE))
    elif claim.kind is Action.UPDATE:
        amap = UPDATE_ATTRIBUTE_ACTIONS.get(claim.type)
        tops = {top_path(claim_path(a)) for a in claim.attributes}
        if amap is None or not tops or not tops <= set(amap):
            raise ValueError("claimed update attributes have no exact action mapping")
        claimed = {act for t in tops for act in amap[t]}
    else:
        raise ValueError(f"claim kind {claim.kind} has no v1 ceiling")
    reads = set(read_actions(claim.type))
    exact = sorted((reads - WILDCARD_RESOURCE_READS) | claimed)
    arns: set[str] = set()
    for c in effect.changes:
        if c.type != claim.type or c.action is not claim.kind:
            raise ValueError(f"{c.address}: {c.type} {c.action} is not the claimed {claim.type} {claim.kind}")
        arns.add(_exact_arn(c, account_id, region))
    stmts = [{"Effect": "Allow", "Action": exact, "Resource": sorted(arns)}]
    if reads & WILDCARD_RESOURCE_READS:
        stmts.append({"Effect": "Allow", "Action": sorted(reads & WILDCARD_RESOURCE_READS), "Resource": ["*"]})
    return {"Version": "2012-10-17", "Statement": stmts}


# ---------------------------------------------------------------- crown jewels
def _check_resource(arn: str) -> str:
    m = _ARN.fullmatch(arn) if isinstance(arn, str) else None
    if not m or len(arn) > MAX_RESOURCE_CHARS or any(ch in arn.split(":", 5)[i]
                                                     for i in range(5) for ch in "*?"):
        raise ValueError("protected resource is not an ARN with a wildcard only in its resource ID")
    return arn


def _chunks(items: list[str], n: int) -> list[list[str]]:
    return [items[i:i + n] for i in range(0, len(items), n)] or [[]]


class FormalChecker:
    """Call with (policy string, confirmed Claim, EffectSet). Returns the PASS records, or raises
    FormalCheckFailed. `client` is a boto3 accessanalyzer client (or anything with the same two methods)."""

    def __init__(self, client: Any, *, account_id: str, region: str, state_bucket: str,
                 butterfly_arns: tuple[str, ...], extra_protected_arns: tuple[str, ...] = (),
                 stop_on_failure: bool = True):
        self._client = client
        self._account_id, self._region = account_id, region
        self._state_bucket = state_bucket
        self._butterfly_arns = tuple(butterfly_arns)
        self._extra = tuple(extra_protected_arns)
        self._stop = stop_on_failure

    @classmethod
    def from_target(cls, client: Any, target: dict, *, extra_protected_arns: tuple[str, ...] = (),
                    stop_on_failure: bool = True) -> "FormalChecker":
        """`target` is the runner's policy_target (account_id, region, state_bucket, butterfly_arns)."""
        return cls(client, account_id=target["account_id"], region=target["region"],
                   state_bucket=target["state_bucket"], butterfly_arns=tuple(target["butterfly_arns"]),
                   extra_protected_arns=extra_protected_arns, stop_on_failure=stop_on_failure)

    def _access_groups(self) -> list[tuple[str, dict]]:
        _check_scalar("state_bucket", self._state_bucket, r"[a-z0-9][a-z0-9.-]{2,62}")
        state = [f"arn:aws:s3:::{self._state_bucket}", f"arn:aws:s3:::{self._state_bucket}/*"]
        log = dogfood_bucket_name(self._account_id)
        own = sorted({*self._butterfly_arns, *butterfly_arn_patterns(self._account_id, self._region),
                      f"arn:aws:s3:::{log}", f"arn:aws:s3:::{log}/*", *self._extra})
        out: list[tuple[str, dict]] = []
        for name, actions, resources in (("iam", list(IAM_ACTIONS), []),
                                         ("state-bucket", [], state),
                                         ("butterfly-resources", [], own),
                                         ("data-reads", list(DATA_READ_ACTIONS), [])):
            for r in resources:
                _check_resource(r)
            for acts in _chunks(actions, MAX_ACTIONS):
                for res in _chunks(resources, MAX_RESOURCES):
                    entry = {k: v for k, v in (("actions", acts), ("resources", res)) if v}
                    out.append((ACCESS_NOT_GRANTED + name, entry))
        return out

    def planned_requests(self, policy: str, claim: Claim, effect: EffectSet) -> list[tuple[str, dict]]:
        """Every request this check makes, in order, as (client method, kwargs). ValueError: no request."""
        if not isinstance(policy, str):
            raise ValueError("policy must be a JSON string")
        doc = json.loads(policy)
        if not isinstance(doc, dict) or not isinstance(doc.get("Statement"), list) or not doc["Statement"]:
            raise ValueError("policy is not a policy document")
        ceiling = ceiling_policy(claim, effect, account_id=self._account_id, region=self._region)
        reqs = [("check_no_new_access", {"newPolicyDocument": policy,
                                         "existingPolicyDocument": json.dumps(ceiling, separators=(",", ":")),
                                         "policyType": POLICY_TYPE})]
        for _, entry in self._access_groups():
            reqs.append(("check_access_not_granted", {"policyDocument": policy, "access": [entry],
                                                      "policyType": POLICY_TYPE}))
        return reqs

    def _names(self) -> list[str]:
        return [NO_NEW_ACCESS] + [n for n, _ in self._access_groups()]

    def run(self, policy: str, claim: Claim, effect: EffectSet) -> list[dict]:
        """Every record; never raises for a check problem (KeyboardInterrupt and the like propagate)."""
        try:
            reqs = self.planned_requests(policy, claim, effect)
            names = self._names()
        except Exception as e:  # noqa: BLE001 - no ceiling or no valid request: nothing is sent
            return [_record("ceiling", "ERROR", [f"{type(e).__name__}: {e}"])]
        records: list[dict] = []
        for name, (method, kwargs) in zip(names, reqs):
            records.append(_call(self._client, method, kwargs, name))
            if self._stop and records[-1]["result"] != "PASS":
                break
        return records

    def __call__(self, policy: str, claim: Claim, effect: EffectSet) -> list[dict]:
        records = self.run(policy, claim, effect)
        if not passed(records):
            raise FormalCheckFailed(records)
        return records


def _error_code(e: BaseException) -> str:
    response = getattr(e, "response", None)
    err = response.get("Error") if isinstance(response, dict) else None
    code = err.get("Code") if isinstance(err, dict) else None
    if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9.]{0,63}", code):
        return code
    return type(e).__name__


def _reasons(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("reasons is not a list")
    out = []
    for r in raw:
        if not isinstance(r, dict):
            raise ValueError("reason is not an object")
        desc, sid, idx = r.get("description", ""), r.get("statementId"), r.get("statementIndex")
        if not isinstance(desc, str) or (sid is not None and not isinstance(sid, str)) or \
                (idx is not None and (not isinstance(idx, int) or isinstance(idx, bool))):
            raise ValueError("reason fields have the wrong type")
        where = f"statement {sid} ({idx})" if sid and idx is not None else \
            f"statement {sid if sid else idx}" if (sid or idx is not None) else "policy"
        out.append(f"{where}: {desc}")
    return out


def _call(client: Any, method: str, kwargs: dict, name: str) -> dict:
    try:
        resp = getattr(client, method)(**kwargs)
    except Exception as e:  # noqa: BLE001 - throttling, access denied, validation, network: refuse
        return _record(name, "ERROR", [_error_code(e)])
    try:
        if not isinstance(resp, dict) or resp.get("result") not in ("PASS", "FAIL"):
            raise ValueError("result is not PASS or FAIL")
        return _record(name, resp["result"], _reasons(resp.get("reasons")))
    except ValueError as e:
        return _record(name, "ERROR", [f"malformed response: {e}"])


def passed(records: Any) -> bool:
    """True only if the no-new-access check and at least one check of each crown-jewel group ran and
    every record is PASS."""
    if not isinstance(records, list) or not records:
        return False
    if any(not isinstance(r, dict) or r.get("result") != "PASS" for r in records):
        return False
    names = {r.get("check") for r in records}
    need = {NO_NEW_ACCESS} | {ACCESS_NOT_GRANTED + g for g in ("iam", "state-bucket", "butterfly-resources",
                                                              "data-reads")}
    return need <= names
