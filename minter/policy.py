"""Turn an approved EffectSet into the IAM policy document for the minted key (WP5).

The policy is the security boundary: exact mutating actions on exact plan ARNs, exact reads, data-read
denies, the state backend, and denies on Butterfly's own resources and all of IAM. Every plan-supplied
value is untrusted: ARNs must match a strict per-type pattern for this account and region.

CLI (Spike A, runner dry runs):
    python3 -m minter.policy --plan PLAN.json --claim CLAIM.json --mode session|role --out POLICY.json \
        --account-id 123456789012 --state-bucket B --state-key K --butterfly-arn ARN [--butterfly-arn ARN ...]
PLAN.json is `terraform show -json <planfile>` output. Prints one JSON line with the size. Exit 0 only when
a policy was written; any refusal (UNKNOWN effect, claim mismatch, PolicyTooLarge, bad input, engine
missing) exits non-zero and writes nothing. The claim check here is a consistency guard, not a verdict:
the minter still recomputes the verdict with the comparator before minting.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from engine import claims
from engine.signatures import is_butterfly_resource, own_resource_patterns
from engine.types import (
    PER_CHANGE_ROLE_MAX_RESOURCES,
    ROLE_INLINE_POLICY_MAX_CHARS,
    SESSION_POLICY_MAX_CHARS,
    SESSION_POLICY_MAX_RESOURCES,
    Action,
    Change,
    CredentialPath,
    EffectSet,
)
from minter.action_map import WILDCARD_RESOURCE_READS, Unsupported, mutating_actions, read_actions, update_actions
from minter.tag_conditions import restrict_tag_actions


# Workload credentials have no state access. The runner's backend role owns state and locking.
# This is the MINIMUM list (it must fit the 2,048-char session policy). The Terraform list in
# infra/modules/iam_workload/variables.tf (data_read_deny_actions) must cover every entry here;
# tests/test_infra.py::test_terraform_data_read_deny_covers_policy_list enforces it.
DENY_DATA_READS = (
    "dynamodb:BatchGetItem", "dynamodb:GetItem",  # GetItem also authorizes the TransactGetItems operation
    "dynamodb:GetRecords", "dynamodb:PartiQLSelect",  # PartiQLSelect: ExecuteStatement/BatchExecuteStatement SELECT
    "dynamodb:Query", "dynamodb:Scan",
    "kinesis:GetRecords", "kms:Decrypt", "lambda:GetFunction",  # GetFunction returns a code download URL
    "logs:FilterLogEvents", "logs:GetLogEvents", "s3:GetObject", "s3:GetObjectVersion",
    "secretsmanager:GetSecretValue", "ssm:GetParameter*",
)


class PolicyTooLarge(Exception):
    pass


def credential_path_for(count: int) -> CredentialPath:
    if count < 1 or count > PER_CHANGE_ROLE_MAX_RESOURCES:
        return CredentialPath.NONE
    if count <= SESSION_POLICY_MAX_RESOURCES:
        return CredentialPath.SESSION_POLICY
    return CredentialPath.PER_CHANGE_ROLE


def serialize(policy: dict, path: CredentialPath | None = None) -> str:
    s = json.dumps(policy, separators=(",", ":"))
    limit = {CredentialPath.SESSION_POLICY: SESSION_POLICY_MAX_CHARS,
             CredentialPath.PER_CHANGE_ROLE: ROLE_INLINE_POLICY_MAX_CHARS}.get(path)
    if path is not None and limit is None:
        raise PolicyTooLarge(f"no policy may be issued on credential path {path}")
    if limit is not None and len(s) > limit:
        raise PolicyTooLarge(f"policy is {len(s)} chars, limit {limit} for {path.value}")
    return s


def _arn_pattern(type_: str, account_id: str, region: str) -> re.Pattern:
    a, r = re.escape(account_id), re.escape(region)
    return re.compile({
        "aws_lambda_function": rf"arn:aws:lambda:{r}:{a}:function:[A-Za-z0-9_-]{{1,64}}",
        "aws_dynamodb_table": rf"arn:aws:dynamodb:{r}:{a}:table/[A-Za-z0-9_.-]{{3,255}}",
        "aws_security_group": rf"arn:aws:ec2:{r}:{a}:security-group/sg-[0-9a-f]{{8,17}}",
        "aws_s3_bucket": r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{2,62}",
        "aws_s3_bucket_lifecycle_configuration": r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{2,62}",
        "aws_s3_bucket_policy": r"arn:aws:s3:::[a-z0-9][a-z0-9.-]{2,62}",
    }[type_])


def _exact_arn(c: Change, account_id: str, region: str) -> str:
    if not c.arn or not _arn_pattern(c.type, account_id, region).fullmatch(c.arn):
        raise ValueError(f"{c.address}: ARN {c.arn!r} is not a valid {c.type} ARN for this account/region")
    return c.arn


def _check_scalar(name: str, v: str, pattern: str) -> None:
    if not isinstance(v, str) or not re.fullmatch(pattern, v):
        raise ValueError(f"invalid {name}: {v!r}")


_TRUST_PRINCIPAL = re.compile(r"arn:aws:iam::\d{12}:(role|user)/[A-Za-z0-9+=,.@_/-]{1,512}")


def change_role_trust_policy(principal_arn: str) -> dict:
    """Trust policy of a per-change role: only the one exact runner principal may assume it. The one
    definition gate.py writes and scripts/validate_policies.py validates. ValueError for anything
    but an exact IAM role or user ARN (no wildcard, no account root)."""
    if not isinstance(principal_arn, str) or not _TRUST_PRINCIPAL.fullmatch(principal_arn):
        raise ValueError("per-change role trust needs one exact IAM role or user ARN")
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": principal_arn}, "Action": "sts:AssumeRole"}]}


def check_no_wildcard_grants(policy: dict) -> None:
    """Refuse any Allow that puts '*' in a Resource, unless every action in it is a read with no
    resource-level support (WILDCARD_RESOURCE_READS) and the Resource is exactly ["*"]."""
    for s in policy["Statement"]:
        if s.get("Effect") != "Allow":
            continue
        if "NotResource" in s or "NotAction" in s:
            raise ValueError("Allow with NotResource/NotAction")
        res = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        if any("*" in a for a in acts):
            raise ValueError(f"wildcard action in Allow: {acts}")
        if any("*" in r for r in res) and (res != ["*"] or not set(acts) <= WILDCARD_RESOURCE_READS):
            raise ValueError(f"wildcard resource in Allow for {sorted(acts)}")


def check_not_butterfly(effect: EffectSet, butterfly_arns: tuple[str, ...], state_bucket: str) -> None:
    """Refuse before any Allow is written on one of Butterfly's own resources (defence in depth behind
    the comparator's SIG-SELF): the prefix rule, the configured patterns and the state bucket."""
    own = own_resource_patterns(tuple(butterfly_arns), state_bucket)
    for c in effect.changes:
        if is_butterfly_resource(c, own):
            raise ValueError(f"{c.address}: Butterfly's own resource; no key is ever minted for it")


def build_policy(effect: EffectSet, *, account_id: str, region: str, state_bucket: str, state_key: str,
                 butterfly_arns: tuple[str, ...], enforce_size: bool = True) -> dict:
    """Must tier: DELETE and UPDATE only, every grant on an exact ARN from the plan. CREATE and
    REPLACE raise Unsupported (no switch: see minter/README.md for the should-tier design)."""
    _check_scalar("account_id", account_id, r"\d{12}")
    _check_scalar("region", region, r"[a-z]{2}-[a-z]+-\d")
    _check_scalar("state_bucket", state_bucket, r"[a-z0-9][a-z0-9.-]{2,62}")
    _check_scalar("state_key", state_key, r"[A-Za-z0-9_./=-]{1,900}")
    if not butterfly_arns or any(not a or a == "*" for a in butterfly_arns):
        raise ValueError("butterfly_arns must be a non-empty tuple of ARNs")
    if effect.unknown:
        raise ValueError(f"EffectSet is UNKNOWN: {effect.unknown_reasons}")
    if not effect.changes:
        raise ValueError("EffectSet has no changes")
    for c in effect.changes:
        if c.action not in (Action.DELETE, Action.UPDATE):
            raise Unsupported(f"{c.address}: {c.action.value} is not in the v1 must tier (delete/update only)")
    check_not_butterfly(effect, tuple(butterfly_arns), state_bucket)
    count = len(effect.changes)
    path = credential_path_for(count)
    if path is CredentialPath.NONE:
        raise ValueError(f"{count} resources: no credential path")

    grants: dict[tuple[str, ...], set[str]] = defaultdict(set)  # actions -> exact resources
    star_reads: set[str] = set()
    for c in effect.changes:
        reads = set(read_actions(c.type))  # KeyError for an unsupported type
        if c.action is Action.UPDATE:  # only what the changed attributes need
            muts = update_actions(c.type, c.changed_attributes)
        else:
            muts = mutating_actions(c.type, c.action)
        arn = _exact_arn(c, account_id, region)
        star_reads |= reads & WILDCARD_RESOURCE_READS
        grants[tuple(sorted((reads - WILDCARD_RESOURCE_READS) | set(muts)))].add(arn)

    stmts: list[dict] = []
    for acts, res in sorted(grants.items()):
        stmts.append({"Effect": "Allow", "Action": list(acts), "Resource": sorted(res)})
    if star_reads:
        # only actions with no resource-level support (WILDCARD_RESOURCE_READS)
        stmts.append({"Effect": "Allow", "Action": sorted(star_reads), "Resource": ["*"]})
    stmts = restrict_tag_actions(stmts, effect)  # aws:TagKeys on every tagging grant (A310)

    state_bucket_arn = f"arn:aws:s3:::{state_bucket}"
    stmts += [
        {"Effect": "Deny", "Action": ["*"], "Resource": [state_bucket_arn, state_bucket_arn + "/*"]},
        {"Effect": "Deny", "Action": sorted(DENY_DATA_READS), "Resource": ["*"]},
        {"Effect": "Deny", "Action": ["*"], "Resource": list(butterfly_arns)},
        {"Effect": "Deny", "Action": ["iam:*"], "Resource": ["*"]},
    ]
    policy = {"Version": "2012-10-17", "Statement": stmts}
    check_no_wildcard_grants(policy)
    if enforce_size:
        serialize(policy, path)
    return policy


# ---- CLI ------------------------------------------------------------------------------------

EXIT_OK, EXIT_USAGE, EXIT_UNKNOWN, EXIT_TOO_LARGE, EXIT_CLAIM, EXIT_NO_ENGINE = 0, 2, 3, 4, 5, 6
_MODES = {"session": CredentialPath.SESSION_POLICY, "role": CredentialPath.PER_CHANGE_ROLE}
_CLAIM_SCHEMA = Path(__file__).resolve().parents[1] / "contracts" / "claim.schema.json"


class _Refuse(Exception):
    def __init__(self, code: int, msg: str) -> None:
        super().__init__(msg)
        self.code = code


def _load_claim(path: str) -> dict:
    from jsonschema import Draft202012Validator

    def unique_object(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate claim key")
        return obj

    try:
        claim = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except (OSError, ValueError) as e:
        raise _Refuse(EXIT_USAGE, f"cannot read claim: {type(e).__name__}") from None
    if not Draft202012Validator(json.loads(_CLAIM_SCHEMA.read_text())).is_valid(claim):
        raise _Refuse(EXIT_CLAIM, "claim does not match contracts/claim.schema.json")
    if claim["confirmed_by_author"] is not True:
        raise _Refuse(EXIT_CLAIM, "claim is not confirmed by its author")
    return claim


def _check_claim(effect: EffectSet, claim: dict) -> None:
    """Check scope, named attributes and confirmed update values before building a policy."""
    if len(effect.changes) > claim["max_count"]:
        raise _Refuse(EXIT_CLAIM, f"plan touches {len(effect.changes)} resources, claim allows {claim['max_count']}")
    named = frozenset(map(claims.claim_path, claim["attributes"]))
    try:
        expected = claims.attribute_values(claim["attributes"], claim.get("attribute_values"))
    except (TypeError, ValueError):
        raise _Refuse(EXIT_CLAIM, "claim has invalid attribute_values") from None
    for c in effect.changes:
        if c.action.value != claim["kind"]:
            raise _Refuse(EXIT_CLAIM, f"{c.address}: action {c.action.value} is not the claimed {claim['kind']}")
        if c.type != claim["type"]:
            raise _Refuse(EXIT_CLAIM, f"{c.address}: type {c.type} is not the claimed {claim['type']}")
        if c.env not in claim["env"]:
            raise _Refuse(EXIT_CLAIM, f"{c.address}: env tag is not in the claimed env")
        if c.group != claim["selector"]:
            raise _Refuse(EXIT_CLAIM, f"{c.address}: group tag is not the claimed selector")
        if c.action is Action.UPDATE:
            for attr in c.changed_attributes:
                problem = claims.attribute_problem(c, attr, named, expected)
                if problem:
                    raise _Refuse(EXIT_CLAIM, f"{c.address}: {problem[1]}: {attr.path}")


def _write_atomic(path: str, text: str) -> None:
    out = Path(path)
    fd, tmp = tempfile.mkstemp(dir=out.parent if str(out.parent) else ".", prefix=".policy-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _run(a: argparse.Namespace) -> dict:
    try:
        from engine.effect import parse_plan
    except ImportError as e:
        raise _Refuse(EXIT_NO_ENGINE, f"engine.effect.parse_plan is not available ({e}); "
                                      "cannot build an EffectSet, refusing") from None
    claim = _load_claim(a.claim)
    try:
        plan_bytes = Path(a.plan).read_bytes()
        plan_json = json.loads(plan_bytes)
    except (OSError, ValueError) as e:
        raise _Refuse(EXIT_USAGE, f"cannot read plan JSON: {type(e).__name__}") from None
    effect = parse_plan(plan_json, plan_bytes)
    if effect.unknown:
        raise _Refuse(EXIT_UNKNOWN, "EffectSet is UNKNOWN: " + "; ".join(effect.unknown_reasons))
    if not effect.changes:
        raise _Refuse(EXIT_UNKNOWN, "plan has no changes")
    _check_claim(effect, claim)
    path = credential_path_for(len(effect.changes))
    if path is not _MODES[a.mode]:
        raise _Refuse(EXIT_CLAIM, f"{len(effect.changes)} resources need credential path {path.value}, "
                                  f"not --mode {a.mode}")
    policy = build_policy(
        effect, account_id=a.account_id, region=a.region, state_bucket=a.state_bucket,
        state_key=a.state_key, butterfly_arns=tuple(a.butterfly_arn),
    )
    text = serialize(policy, path)  # raises PolicyTooLarge
    _write_atomic(a.out, text + "\n")
    limit = SESSION_POLICY_MAX_CHARS if path is CredentialPath.SESSION_POLICY else ROLE_INLINE_POLICY_MAX_CHARS
    return {"out": a.out, "credential_path": path.value, "resources": len(effect.changes), "chars": len(text),
            "limit_chars": limit, "percent_of_limit": round(100 * len(text) / limit, 1),
            "plan_json_sha256": effect.plan_hash}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python3 -m minter.policy", description="Preview a policy from plan JSON "
                                "and a claim. Output does not authorize deploy credentials or apply.")
    p.add_argument("--plan", required=True, help="`terraform show -json PLANFILE` output")
    p.add_argument("--claim", required=True, help="claim JSON (contracts/claim.schema.json)")
    p.add_argument("--mode", required=True, choices=sorted(_MODES))
    p.add_argument("--out", required=True)
    p.add_argument("--account-id", required=True)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--state-bucket", required=True)
    p.add_argument("--state-key", required=True)
    p.add_argument("--butterfly-arn", action="append", required=True,
                   help="ARN pattern of Butterfly's own resources (repeat); every action is denied on these")
    try:
        a = p.parse_args(argv)
    except SystemExit as e:  # argparse exits 2 on bad usage, 0 on --help
        return EXIT_USAGE if e.code else EXIT_OK
    try:
        summary = _run(a)
    except _Refuse as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return e.code
    except PolicyTooLarge as e:
        print(f"REFUSED: PolicyTooLarge: {e}", file=sys.stderr)
        return EXIT_TOO_LARGE
    except (ValueError, KeyError) as e:  # unsupported type/action, untrusted ARN or input
        print(f"REFUSED: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_UNKNOWN
    except Exception as e:  # fail closed on anything unforeseen
        print(f"REFUSED: unexpected {type(e).__name__}", file=sys.stderr)
        return EXIT_UNKNOWN
    print(json.dumps(summary, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
