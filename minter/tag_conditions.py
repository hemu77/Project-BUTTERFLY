"""aws:TagKeys on every minted tagging grant (follow-up to attack A310).

A tagging action granted on an exact ARN still lets the key holder set or remove ANY key there,
protected spellings included (the deploy role's protected-key deny is a case-sensitive
ForAnyValue:StringEquals). Each Allow that carries a tagging action is therefore split: the tagging
actions move to statements of their own, one per set of changed keys, with
  "ForAllValues:StringEquals": {"aws:TagKeys": [the exact keys this plan changes on that resource]}
  "Null": {"aws:TagKeys": "false"}   (ForAllValues alone is true when the request has no keys)
Condition support: Service Authorization Reference, list_awslambda and list_amazondynamodb
(TagResource and UntagResource list aws:TagKeys); EC2 User Guide, "Grant permission to tag Amazon EC2
resources during creation": aws:RequestTag and aws:TagKeys apply to ec2:CreateTags and ec2:DeleteTags.
https://docs.aws.amazon.com/service-authorization/latest/reference/list_awslambda.html
https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html
https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/supported-iam-actions-tagging.html
Fails closed (ValueError) when a resource's changed keys cannot be listed exactly.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable, Mapping

from engine.types import AttributeChange, EffectSet

TAG_ACTIONS = frozenset({"lambda:TagResource", "lambda:UntagResource", "dynamodb:TagResource",
                         "dynamodb:UntagResource", "ec2:CreateTags", "ec2:DeleteTags"})
_KEYED = re.compile(r"(?:tags_all|tags)\.(.+)", re.S)


def changed_tag_keys(changes: Iterable[AttributeChange]) -> tuple[str, ...]:
    """Exact tag keys added, changed or removed by these attribute changes (tags and tags_all)."""
    keys: set[str] = set()
    for ch in changes:
        path = ch.path
        if not isinstance(path, str) or not (path in ("tags", "tags_all") or path.startswith(("tags.", "tags_all.",
                                                                                              "tags[", "tags_all["))):
            continue
        if ch.known_after_apply:
            raise ValueError("tag change unknown until apply")
        if path in ("tags", "tags_all"):
            b, a = ch.before, ch.after
            if not isinstance(b, (Mapping, type(None))) or not isinstance(a, (Mapping, type(None))):
                raise ValueError("tag map not comparable")
            b, a = b or {}, a or {}
            keys |= {k for k in set(b) | set(a) if (k in b) != (k in a) or b.get(k) != a.get(k)}
            continue
        m = _KEYED.fullmatch(path)
        if not m or not m.group(1):
            raise ValueError("tag path not understood")
        keys.add(m.group(1))
    return tuple(sorted(keys))


def restrict_tag_actions(statements: list[dict], effect: EffectSet) -> list[dict]:
    """Return the statements with every tagging action conditioned on aws:TagKeys."""
    by_arn = {c.arn: changed_tag_keys(c.changed_attributes) for c in effect.changes if c.arn}
    out: list[dict] = []
    for s in statements:
        acts = set(s.get("Action", ()))
        tag = acts & TAG_ACTIONS
        if s.get("Effect") != "Allow" or not tag:
            out.append(s)
            continue
        if "Condition" in s:
            raise ValueError("tagging grant already conditioned")
        rest = sorted(acts - tag)
        if rest:
            out.append({**s, "Action": rest})
        groups: dict[tuple[str, ...], list[str]] = defaultdict(list)
        for arn in s["Resource"]:
            keys = by_arn.get(arn)
            if not keys:
                raise ValueError("tagging grant on a resource with no changed tag key")
            groups[keys].append(arn)
        for keys, arns in sorted(groups.items()):
            out.append({"Effect": "Allow", "Action": sorted(tag), "Resource": sorted(arns),
                        "Condition": {"ForAllValues:StringEquals": {"aws:TagKeys": list(keys)},
                                      "Null": {"aws:TagKeys": "false"}}})
    return out
