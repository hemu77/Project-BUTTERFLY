"""Identity consistency of one planned change's prior state (attacks A307, A312).

The comparator judges a change by its name and tags; the policy builder grants on its ARN. Both come
from the plan's prior state, so they must describe one resource:
- before.arn must be exactly the ARN the resource's own fields imply (name, id, service, resource
  type), in a known partition whose region fits it, with a 12-digit account; derived ARN fields
  (Lambda qualified_arn/invoke_arn, DynamoDB stream_arn, security group owner_id) must agree.
- tags and tags_all must agree on every protected key, under every spelling (engine.tagkeys), and a
  map may hold only one spelling of each protected key. tags_all is what AWS holds; ABAC reads it.
Configured account and region are pinned later by minter.policy; this module checks only that the
plan is self-consistent. problem() returns a fixed reason code (never a plan value) or None; the
effect parser turns a code into UNKNOWN. Pure, never raises.

ARN format and partitions (aws, aws-cn, aws-us-gov): IAM User Guide, "Identify AWS resources with
Amazon Resource Names (ARNs)", https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from engine import tagkeys

_ARN = re.compile(r"arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]+):([a-z0-9-]*):([0-9]*):(.+)", re.S)
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d")


def _region_fits(partition: str, region: str) -> bool:
    if not _REGION.fullmatch(region):
        return False
    if partition == "aws-cn":
        return region.startswith("cn-")
    if partition == "aws-us-gov":
        return region.startswith("us-gov-")
    return not region.startswith(("cn-", "us-gov-"))


def _str(before: Mapping, key: str) -> str | None:
    v = before.get(key)
    return v if isinstance(v, str) and v else None


def _arn_problem(rtype: str, before: Mapping) -> str | None:
    if rtype not in _EXPECT:
        return None
    arn = before.get("arn")
    if arn is None:
        return None  # the policy builder refuses a missing ARN; nothing to compare here
    m = _ARN.fullmatch(arn) if isinstance(arn, str) else None
    if not m:
        return "identity-arn-malformed"
    partition, service, region, account, resource = m.groups()
    want = _EXPECT[rtype](before)
    if want is None:
        return "identity-name-missing"
    w_service, w_resource, regional, w_id = want
    if service != w_service or resource != w_resource:
        return "identity-arn-name-mismatch"
    if regional:
        if not _region_fits(partition, region) or not re.fullmatch(r"\d{12}", account):
            return "identity-arn-scope-invalid"
    elif region or account:
        return "identity-arn-scope-invalid"
    rid = before.get("id")
    if rid is not None and rid != w_id:
        return "identity-id-mismatch"
    for key, ok in _DERIVED.get(rtype, ()):
        v = before.get(key)
        if v is not None and v != "" and not (isinstance(v, str) and ok(v, arn, account)):  # "": none
            return "identity-derived-arn-mismatch"
    return None


def _name(b):
    """The name the effect parser gives the change (engine.effect.NAME_KEYS order): the comparator and
    SIG-SELF judge this name, so the ARN must carry it."""
    return next((v for k in ("function_name", "name", "bucket") if (v := _str(b, k))), None)


def _lambda(b):
    n = _name(b)
    return n and ("lambda", f"function:{n}", True, n)


def _table(b):
    n = _name(b)
    return n and ("dynamodb", f"table/{n}", True, n)


def _bucket(b):
    n = _name(b)
    return n and ("s3", n, False, n)


def _sg(b):
    n = _str(b, "id")
    return n and ("ec2", f"security-group/{n}", True, n)


_EXPECT = {"aws_lambda_function": _lambda, "aws_dynamodb_table": _table, "aws_s3_bucket": _bucket,
           "aws_security_group": _sg}
_DERIVED = {
    "aws_lambda_function": (
        ("qualified_arn", lambda v, arn, acct: v.startswith(arn + ":") and ":" not in v[len(arn) + 1:]),
        ("invoke_arn", lambda v, arn, acct: v.endswith(f"/functions/{arn}/invocations")),
    ),
    "aws_dynamodb_table": (("stream_arn", lambda v, arn, acct: v.startswith(arn + "/stream/")),),
    "aws_security_group": (("owner_id", lambda v, arn, acct: v == acct),),
}


def _tags_problem(before: Mapping, before_sensitive: Any) -> str | None:
    tags, tags_all = before.get("tags"), before.get("tags_all")
    if tags_all is None:
        maps = [tags]
    elif not isinstance(tags_all, Mapping):
        return "identity-tags-all-invalid"
    elif isinstance(before_sensitive, Mapping) and before_sensitive.get("tags_all") not in (None, False, {}):
        return "identity-tags-all-sensitive"
    else:
        maps = [tags, tags_all]
    keys: dict[str, set[str]] = {}
    values: dict[str, set[str]] = {}
    for m in maps:
        if not isinstance(m, Mapping):
            continue
        for p, raw in tagkeys.spellings(m).items():
            keys.setdefault(p, set()).update(raw)
            values.setdefault(p, set()).update(repr(m[k]) for k in raw)
    if any(len(v) > 1 for v in keys.values()):
        return "identity-tag-spellings"
    if any(len(v) > 1 for v in values.values()):
        return "identity-tags-disagree"
    return None


def problem(rtype: Any, before: Any, before_sensitive: Any) -> str | None:
    """Fixed reason code when the prior state does not describe one resource, else None."""
    try:
        if not isinstance(rtype, str) or not isinstance(before, Mapping):
            return None  # the parser's own checks handle these
        return _arn_problem(rtype, before) or _tags_problem(before, before_sensitive)
    except Exception:
        return "identity-internal-error"
