"""Report renderer: prints facts only from the typed EffectSet and Verdict.

Every number is computed here from those objects; nothing comes from model text. The only model
text allowed is the verdict's agent findings, printed under a fixed label as quoted JSON strings.
Every string taken from an object is JSON-quoted unless it is a plain token, so no address,
reason or finding can forge a report line.
"""
from __future__ import annotations

import json
import re

from engine.types import Action, EffectSet, Verdict

AGENT_FINDINGS_LABEL = "Agent findings (model text, not verified, can only refuse)"
_PLAIN = re.compile(r"[A-Za-z0-9_.:-]+")


def _text(value: object) -> str:
    value = str(value)
    return value if _PLAIN.fullmatch(value) else json.dumps(value)


def render_report(effect: EffectSet, verdict: Verdict) -> str:
    if type(effect) is not EffectSet or type(verdict) is not Verdict:
        raise TypeError("render_report takes an EffectSet and a Verdict")
    if verdict.plan_hash != effect.plan_hash:
        raise ValueError("verdict is for a different plan")
    changes = effect.changes
    lines = [
        "Butterfly report",
        f"Plan hash: {_text(effect.plan_hash)}",
        f"Ticket hash: {_text(verdict.ticket_hash)}",
        f"Outcome: {verdict.outcome.value}",
        f"Credential path: {verdict.credential_path.value}",
        f"Changes: {len(changes)}",
        *(f"Changes ({a.value}): {sum(c.action is a for c in changes)}" for a in Action),
        f"Irreversible changes: {sum(not c.reversible for c in changes)}",
        f"Changed attributes: {sum(len(c.changed_attributes) for c in changes)}",
        f"Effect unknown: {'yes' if effect.unknown else 'no'}",
        f"Unknown reasons: {len(effect.unknown_reasons)}",
        *(f"  - {_text(r)}" for r in effect.unknown_reasons),
        "Change list:",
        *(f"  - {_text(c.address)} action={c.action.value} env={_text(c.env)} "
          f"attributes={len(c.changed_attributes)} reversible={'yes' if c.reversible else 'no'}"
          for c in changes),
        f"Reasons: {len(verdict.reasons)}",
        *(f"  - {_text(r.rule)}: {_text(r.detail)}" for r in verdict.reasons),
        f"Signatures: {len(verdict.signatures)}",
        *(f"  - {s.value}" for s in verdict.signatures),
        f"Agent findings: {len(verdict.agent_findings)}",
        AGENT_FINDINGS_LABEL + ":",
        *(f"  - {json.dumps(str(f))}" for f in verdict.agent_findings),
    ]
    return "\n".join(lines) + "\n"
