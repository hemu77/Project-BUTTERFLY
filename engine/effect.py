"""Parse `terraform show -json <planfile>` output into an EffectSet (WP3).

Pure and deterministic. Any structure we do not understand yields EffectSet(unknown=True, ...);
parse_plan never raises. UNKNOWN is a refusal downstream (fail closed).

Diff rules (documented because the comparator depends on them):
- Maps (e.g. tags, environment variables) recurse per key: `tags.owner`.
- Lists containing blocks (dicts) recurse per index: `ingress[0].cidr_blocks`.
- Lists of scalars are leaves: compared and reported whole (sets have no stable index).
- Values are compared exactly: null, [] and {} are different values. A container that differs
  but yields no change below it (e.g. null -> {}) is reported at the container's own path.
- An `after_unknown` True at a path yields known_after_apply=True with after=None and the
  before value kept. A key present in before but absent from after (and not unknown) is
  reported as after=None.
- Create: every non-null top-level attribute of `after`, plus every top-level attribute with any
  unknown inside it. An attribute with any unknown inside is known_after_apply=True, after=None.
- An update that shows no attribute change at all is UNKNOWN (something changed that we cannot see).

Sensitive values: `before_sensitive` / `after_sensitive` mark sensitive subtrees. A reported change
whose before (after) side contains anything sensitive keeps its path, and that side becomes the
string "(sensitive)". A subtree marked sensitive as a whole is a leaf: its keys are not reported.
Sensitive tags, names or ARNs make the plan UNKNOWN (the comparator needs those values).

unknown_reasons are fixed codes with counts ("type-out-of-scope: 2"). They never contain plan
values, addresses, types or tag keys: the plan is built from agent-written code and is hostile text.

tags_all: a `tags_all` change may be dropped (when ignore_fn allows it) only if `tags` shows the
identical change at the same relative path, compared on the RAW values before redaction, and
neither side of either change is sensitive. Anything else (provider default_tags, an unknown
merge, sensitive tags) is always reported.

Scope: allow-list. Any resource change (any action, including no-op) whose type is not in
attributes.SUPPORTED_TYPES makes the plan UNKNOWN, as does a data source read whose type is not on
the scan's allow-list. `reversible` is therefore only ever decided for supported types.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Optional

from engine.attributes import IDENT, is_out_of_scope
from engine.identity import problem as identity_problem
from engine.scan import ALLOWED_DATA_TYPES
from engine.types import Action, AttributeChange, Change, EffectSet

# Delete or replace of these types destroys data that cannot be restored by re-applying.
IRREVERSIBLE_TYPES = frozenset({
    "aws_dynamodb_table",
    "aws_s3_bucket",
    "aws_db_instance",
    "aws_ebs_volume",
    "aws_efs_file_system",
})

NAME_KEYS = ("function_name", "name", "bucket")
SKIP_ACTIONS = (["no-op"], ["read"])
SENSITIVE = "(sensitive)"
TAG_KEYS = ("env", "group", "role")

IgnoreFn = Callable[[str, str], bool]


class _Malformed(Exception):
    """Carries a fixed reason code, never a plan value."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _action(actions: list) -> Action:
    if actions == ["delete"]:
        return Action.DELETE
    if actions == ["update"]:
        return Action.UPDATE
    if actions == ["create"]:
        return Action.CREATE
    if actions in (["delete", "create"], ["create", "delete"]):
        return Action.REPLACE
    raise _Malformed("actions-unsupported")


def _canon(v: Any) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _has_true(u: Any) -> bool:
    if u is True:
        return True
    if isinstance(u, dict):
        return any(_has_true(x) for x in u.values())
    if isinstance(u, list):
        return any(_has_true(x) for x in u)
    return False


def _check_mask(m: Any, code: str) -> None:
    """A sensitivity / unknown mask is bool, or a dict / list of masks. Anything else is malformed."""
    if isinstance(m, bool):
        return
    if isinstance(m, dict):
        for v in m.values():
            _check_mask(v, code)
    elif isinstance(m, list):
        for v in m:
            _check_mask(v, code)
    else:
        raise _Malformed(code)


def _sub(mask: Any, key: Any) -> Any:
    if mask is True:
        return True
    if isinstance(mask, dict):
        return mask.get(key, False)
    if isinstance(mask, list) and isinstance(key, int):
        return mask[key] if key < len(mask) else False
    return False


def _is_block_list(*vals: Any) -> bool:
    if not all(v is None or isinstance(v, list) for v in vals):
        return False
    return any(isinstance(e, dict) for v in vals if v for e in v)


# raw change: (path, before, after, known_after_apply, before_mask, after_mask)
Raw = tuple[str, Any, Any, bool, Any, Any]


def _diff(path: str, before: Any, after: Any, unk: Any, bs: Any, as_: Any, out: list[Raw]) -> None:
    if unk is True:
        out.append((path, before, None, True, bs, as_))
        return
    start = len(out)
    whole_sensitive = bs is True or as_ is True
    if not whole_sensitive and (isinstance(before, dict) or isinstance(after, dict)) and \
            (before is None or isinstance(before, dict)) and (after is None or isinstance(after, dict)) and \
            (unk is None or isinstance(unk, dict)):
        b, a, u = before or {}, after or {}, unk or {}
        for k in set(b) | set(a) | set(u):
            _diff(f"{path}.{k}" if path else k, b.get(k), a.get(k), u.get(k), _sub(bs, k), _sub(as_, k), out)
    elif not whole_sensitive and _is_block_list(before, after) and \
            (unk is None or unk is False or isinstance(unk, list)):
        b, a = before or [], after or []
        ul = unk if isinstance(unk, list) else []
        for i in range(max(len(b), len(a), len(ul))):
            _diff(f"{path}[{i}]", b[i] if i < len(b) else None, a[i] if i < len(a) else None,
                  ul[i] if i < len(ul) else None, _sub(bs, i), _sub(as_, i), out)
    elif _has_true(unk):
        out.append((path, before, None, True, bs, as_))
        return
    if len(out) == start and _canon(before) != _canon(after):
        out.append((path, before, after, False, bs, as_))


def _redact(value: Any, mask: Any) -> Any:
    return SENSITIVE if _has_true(mask) else value


def _check_tags(res: dict, mask: Any) -> Any:
    tags = res.get("tags")
    if tags is None:
        return None
    if not isinstance(tags, dict):
        raise _Malformed("tags-invalid")
    if _has_true(_sub(mask, "tags")):
        raise _Malformed("tags-sensitive")
    for v in tags.values():
        if v is not None and not isinstance(v, str):
            raise _Malformed("tags-invalid")
    return tags


def _tag(tags: Optional[dict], key: str) -> Optional[str]:
    return None if tags is None else tags.get(key)


def _tags_mirror(path: str) -> Optional[str]:
    if path == "tags_all":
        return "tags"
    if path.startswith("tags_all.") or path.startswith("tags_all["):
        return "tags" + path[len("tags_all"):]
    return None


def _parse_one(rc: dict, ignore_fn: Optional[IgnoreFn]) -> Optional[Change]:
    address, typ, mode = rc.get("address"), rc.get("type"), rc.get("mode", "managed")
    if not isinstance(address, str) or not address:
        raise _Malformed("address-invalid")
    if not isinstance(typ, str) or not typ:
        raise _Malformed("type-invalid")
    if mode == "data":
        if typ not in ALLOWED_DATA_TYPES:
            raise _Malformed("data-source-not-allowed")
        return None
    if mode != "managed":
        raise _Malformed("mode-invalid")
    if is_out_of_scope(typ):
        raise _Malformed("type-out-of-scope")
    ch = rc.get("change")
    if not isinstance(ch, dict):
        raise _Malformed("change-invalid")
    actions = ch.get("actions")
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise _Malformed("actions-invalid")
    if ch.get("importing") is not None:
        raise _Malformed("import-unsupported")
    if actions in SKIP_ACTIONS:
        return None
    action = _action(actions)
    before, after, unk = ch.get("before"), ch.get("after"), ch.get("after_unknown", {})
    if action is not Action.CREATE and not isinstance(before, dict):
        raise _Malformed("before-invalid")
    if action is not Action.DELETE:
        if not isinstance(after, dict):
            raise _Malformed("after-invalid")
        if not isinstance(unk, dict):
            raise _Malformed("after-unknown-invalid")
    for top in (before, after, unk):
        if isinstance(top, dict) and not all(isinstance(k, str) and IDENT.fullmatch(k) for k in top):
            raise _Malformed("attribute-name-invalid")
    if "before_sensitive" not in ch or "after_sensitive" not in ch:
        raise _Malformed("sensitivity-markers-missing")
    bs, as_ = ch["before_sensitive"], ch["after_sensitive"]
    _check_mask(bs, "sensitivity-markers-invalid")
    _check_mask(as_, "sensitivity-markers-invalid")
    if action is not Action.DELETE:
        _check_mask(unk, "after-unknown-invalid")

    src, src_mask = (after, as_) if action is Action.CREATE else (before, bs)
    tags = _check_tags(src, src_mask)
    if action is not Action.CREATE and (code := identity_problem(typ, before, bs)):  # A307, A312
        raise _Malformed(code)

    raw: list[Raw] = []
    if action is Action.CREATE:
        for k in set(after) | set(unk):
            if _has_true(unk.get(k)):
                raw.append((k, None, None, True, False, _sub(as_, k)))
            elif after.get(k) is not None:
                raw.append((k, None, after[k], False, False, _sub(as_, k)))
    elif action is not Action.DELETE:
        _diff("", before, after, unk, bs, as_, raw)
        if action is Action.UPDATE and not raw:
            raise _Malformed("update-without-visible-change")

    by_path = {r[0]: r for r in raw}
    if len(by_path) != len(raw):
        raise _Malformed("attribute-path-collision")

    def mirrored(r: Raw) -> bool:
        """tags_all change r has an identical, non-sensitive change in tags (raw values, pre-redaction)."""
        m = by_path.get(_tags_mirror(r[0]) or "")
        if m is None:
            return False
        if any(_has_true(x) for x in (r[4], r[5], m[4], m[5])):
            return False
        return r[3] == m[3] and _canon(r[1]) == _canon(m[1]) and _canon(r[2]) == _canon(m[2])

    found: list[AttributeChange] = []
    for r in raw:
        path, b, a, known, bm, am = r
        droppable = _tags_mirror(path) is None or mirrored(r)
        if droppable and ignore_fn is not None and ignore_fn(typ, path):
            continue
        found.append(AttributeChange(path=path, before=_redact(b, bm), after=_redact(a, am),
                                     known_after_apply=known))
    found.sort(key=lambda c: c.path)

    name_key = next((k for k in NAME_KEYS if isinstance(src.get(k), str)), None)
    if name_key is not None and _has_true(_sub(src_mask, name_key)):
        raise _Malformed("name-sensitive")
    arn = before.get("arn") if action is not Action.CREATE else None
    if arn is not None and _has_true(_sub(bs, "arn")):
        raise _Malformed("arn-sensitive")
    return Change(
        address=address, type=typ, action=action,
        env=_tag(tags, "env"), group=_tag(tags, "group"), role=_tag(tags, "role"),
        arn=arn if isinstance(arn, str) else None, name=src[name_key] if name_key else None,
        changed_attributes=tuple(found),
        reversible=not (action in (Action.DELETE, Action.REPLACE) and typ in IRREVERSIBLE_TYPES),
    )


def _plan_level_reasons(plan_json: dict) -> list[str]:
    reasons = []
    if plan_json.get("errored") is not None and plan_json.get("errored") is not False:
        reasons.append("plan-errored")
    if plan_json.get("complete") is not None and plan_json.get("complete") is not True:
        reasons.append("plan-incomplete")
    if plan_json.get("deferred_changes"):
        reasons.append("plan-deferred-changes")
    return reasons


def parse_plan(plan_json: dict, plan_bytes: bytes, ignore_fn: Optional[IgnoreFn] = None) -> EffectSet:
    """Turn `terraform show -json` output into an EffectSet. Never raises."""
    reasons: list[str] = []
    counts: dict[str, int] = {}
    plan_hash = ""
    changes: list[Change] = []
    try:
        if isinstance(plan_bytes, (bytes, bytearray)):
            plan_hash = hashlib.sha256(bytes(plan_bytes)).hexdigest()
        else:
            reasons.append("plan-bytes-invalid")
        if not isinstance(plan_json, dict):
            reasons.append("plan-invalid")
        elif not isinstance(plan_json.get("resource_changes"), list):
            reasons.append("resource-changes-invalid")
        else:
            reasons.extend(_plan_level_reasons(plan_json))
            seen: set[str] = set()
            for rc in plan_json["resource_changes"]:
                try:
                    if not isinstance(rc, dict):
                        raise _Malformed("entry-invalid")
                    c = _parse_one(rc, ignore_fn)
                    if rc.get("mode", "managed") == "managed":
                        if rc["address"] in seen:
                            raise _Malformed("duplicate-address")
                        seen.add(rc["address"])
                    if c is not None:
                        changes.append(c)
                except _Malformed as e:
                    counts[e.code] = counts.get(e.code, 0) + 1
                except Exception:  # ignore_fn or anything unforeseen: fail closed, no values
                    counts["internal-error"] = counts.get("internal-error", 0) + 1
        if not reasons and not counts:
            changes.sort(key=lambda c: c.address)
            return EffectSet(plan_hash=plan_hash, changes=tuple(changes))
    except Exception:
        reasons.append("internal-error")
    reasons.extend(f"{code}: {n}" for code, n in counts.items())
    return EffectSet(plan_hash=plan_hash, changes=(), unknown=True, unknown_reasons=tuple(sorted(reasons)))
