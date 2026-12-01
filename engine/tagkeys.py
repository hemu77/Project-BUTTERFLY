"""Protected tag keys under every spelling AWS lets coexist (attacks A310, A311).

AWS tag keys are case-sensitive and may contain spaces, so `env`, `Env` and `env ` are three keys on
one resource, but "Key names are not case sensitive in policy conditions": aws:ResourceTag/env matches
`Env` too (IAM User Guide, "Controlling access to AWS resources using tags",
https://docs.aws.amazon.com/IAM/latest/UserGuide/access_tags.html). A key is therefore treated as
protected when it normalises to a PROTECTED_TAG_KEYS entry: Unicode NFKC, then whitespace, format
(Cf) and control (Cc) characters, '_' and '-' removed, then casefold. Wider than AWS on purpose: a
look-alike is a false NEEDS-TWO, never a silent protected change. Pure, never raises.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Mapping

from engine.types import PROTECTED_TAG_KEYS


def norm(key: Any) -> str | None:
    """Normalised form of a tag key, or None for a non-string."""
    if not isinstance(key, str):
        return None
    k = unicodedata.normalize("NFKC", key)
    k = "".join(ch for ch in k if not ch.isspace() and ch not in "_-"
                and unicodedata.category(ch) not in ("Cf", "Cc"))
    return k.casefold()


_PROTECTED = {norm(k): k for k in PROTECTED_TAG_KEYS}


def protected_name(key: Any) -> str | None:
    """The PROTECTED_TAG_KEYS entry this key is a spelling of, or None."""
    n = norm(key)
    return _PROTECTED.get(n) if n else None


def changed_protected(before: Any, after: Any) -> list[str]:
    """Protected names any spelling of which is added, removed or changed between two tag maps.
    A side that is not a map (and not None) counts as touching every protected key."""
    if not isinstance(before, (Mapping, type(None))) or not isinstance(after, (Mapping, type(None))):
        return list(PROTECTED_TAG_KEYS)
    b, a = before or {}, after or {}
    hit = {protected_name(k) for k in set(b) | set(a) if (k in b) != (k in a) or b.get(k) != a.get(k)}
    return sorted(hit - {None})


def spellings(tags: Any) -> dict[str, set[str]]:
    """Protected name -> the raw keys in this map that spell it."""
    out: dict[str, set[str]] = {}
    if isinstance(tags, Mapping):
        for k in tags:
            p = protected_name(k)
            if p:
                out.setdefault(p, set()).add(k)
    return out


_KEY_PATH = re.compile(r"(?:tags_all|tags)(?:\.(.+)|\[[\"'](.*)[\"']\])", re.S)


def variants_created(path: str, before: Any, after: Any) -> list[str]:
    """Protected names for which this tag change leaves a second spelling (a key that is not the
    canonical one) with a value: the shape of an ABAC case-variant attack. REFUSE, not NEEDS-TWO."""
    if not isinstance(path, str):
        return []
    if path in ("tags", "tags_all"):
        if not isinstance(after, Mapping):
            return []
        b = before if isinstance(before, Mapping) else {}
        return sorted({p for p, keys in spellings(after).items()
                       if any(k != p and (k not in b or b.get(k) != after.get(k)) for k in keys)})
    m = _KEY_PATH.fullmatch(path)
    if not m or after is None:
        return []
    key = m.group(1) if m.group(1) is not None else m.group(2)
    p = protected_name(key)
    return [p] if p and key != p else []
