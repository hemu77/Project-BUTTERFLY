"""`python3 -m butterfly check`: Butterfly's verdict on your own ticket and Terraform plan, offline.

    python3 -m butterfly check --ticket ticket.json --plan plan.json --estate estate.json \
        --claim claim.json [--json] [--provider-schema schema.json]

It runs the real engine with no AWS and no Bedrock call:
  engine.pipeline.effect_from_plan   the plan's real effect (resources, actions, changed attributes)
  engine.lookups.run_mandatory       the mandatory lookups, answered from estate.json (FakeEstate)
  engine.comparator.decide           the verdict, with Butterfly's own ARN patterns and the estate's
                                     account and region, exactly as the trusted runner calls it
  minter.policy.build_policy         on PASS only: the session policy that WOULD be minted. Nothing is
                                     minted, no credential exists, no AWS call is made.

The claim. The live claim reader asks Claude Haiku 5.5 on Bedrock to propose a claim from the ticket;
there is no offline model, so the confirmed claim is a required input (--claim). The offline claim
reader still checks it: given the claim as its model's reply, does the reader's grounding accept it?
That line is informational only. In the real flow an author may type their own claim, and the verdict
never depends on the reader.

Exit codes: 0 PASS (and a policy could be built), 2 REFUSE / NEEDS-TWO / UNKNOWN (or a PASS the policy
builder refuses), 1 input error: a file missing or unreadable, JSON malformed, a claim or estate that
breaks its format, or a claim bound to another ticket. An input error prints no verdict (fail closed).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from agent.claim_reader import read_claim_result, ticket_hash
from engine import claims as claims_mod
from engine.comparator import decide
from engine.lookups import FakeEstate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.signatures import butterfly_arn_patterns, detect
from engine.types import (
    KEY_TTL_SECONDS, MISSING_AFTER, Action, BackupStatus, Claim, CredentialPath, EffectSet, LookupResults,
    Outcome, Qualifier, Verdict,
)
from minter.policy import build_policy, serialize

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA = ROOT / "engine" / "fixtures_aws_schema_subset.json"
CLAIM_SCHEMA = json.loads((ROOT / "contracts" / "claim.schema.json").read_text(encoding="utf-8"))
VERDICT_SCHEMA = json.loads((ROOT / "contracts" / "verdict.schema.json").read_text(encoding="utf-8"))
MAX_FILE_BYTES = 64 * 1024 * 1024
PLACEHOLDER_STATE_BUCKET = "your-terraform-state-bucket"
STATE_KEY = "terraform.tfstate"

EXIT_PASS, EXIT_INPUT, EXIT_REFUSED = 0, 1, 2

# estate.json: what the mandatory lookups read. Unknown keys are refused so a typo ("grups") never
# silently means "no groups".
ESTATE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["account_id", "region"],
    "properties": {
        "$comment": {"type": "string"},
        "account_id": {"type": "string", "pattern": r"^[0-9]{12}$"},
        "region": {"type": "string", "pattern": r"^[a-z]{2}(-[a-z]+)+-[0-9]$"},
        "state_bucket": {"type": "string", "pattern": r"^[a-z0-9][a-z0-9.-]{2,62}$"},
        "groups": {"type": "object", "additionalProperties": {
            "type": "object", "additionalProperties": False, "required": ["count", "min_capacity"],
            "properties": {"count": {"type": "integer", "minimum": 0},
                           "min_capacity": {"type": "integer", "minimum": 0}}}},
        "dependents": {"type": "object", "additionalProperties": {
            "type": "array", "items": {"type": "string", "minLength": 1}, "uniqueItems": True}},
        "backups": {"type": "object", "additionalProperties": {
            "type": "object", "additionalProperties": False, "required": ["exists", "shares_fate"],
            "properties": {"exists": {"type": "boolean"}, "shares_fate": {"type": "boolean"}}}},
        "live_tags": {"type": "object", "additionalProperties": {
            "oneOf": [{"type": "null"},
                      {"type": "object", "additionalProperties": {"type": "string"}}]}},
    },
}

RULES = (
    ("R1", "claim confirmed by its author and well formed"),
    ("R2", "plan's effect is known and not empty"),
    ("R3", "every change matches the claim: type, group, env, action, count, named attributes and "
           "values, inside the estate's account and region"),
    ("R4", "no group falls below its floor; no protected tag key re-spelled"),
    ("R5", "no backup shares fate with its target"),
    ("R6", "no two-person attribute, protected tag, unverifiable value or denied read-back"),
    ("R7", "every mandatory lookup answered"),
    ("R8", "within the 40-resource and daily budget limits"),
    ("R9", "supported resource types only; none of Butterfly's own resources"),
    ("R10", "no internal error"),
    ("R11", "no agent finding"),
    ("R12", "no live dependent left outside the plan"),
)

SIGNATURE_MEANING = {
    "SIG-OVERSELECT": "more resources touched than the ticket claimed (S3 2017)",
    "SIG-FLOOR": "a group would fall below its minimum capacity (S3 2017)",
    "SIG-WRONGTARGET": "destructive action on a resource whose role tag differs, e.g. the primary (GitLab 2017)",
    "SIG-SHAREDFATE": "the backup is stored with the thing it backs up, or there is none (PocketOS 2026)",
    "SIG-ENV": "the plan touches an environment the ticket did not claim (PocketOS 2026)",
    "SIG-SELF": "the change targets one of Butterfly's own resources: no claim can authorize it",
}


class InputError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # usage errors are input errors: exit 1, never 2 (REFUSE)
        self.print_usage(sys.stderr)
        sys.stderr.write(f"butterfly: input error: {message}\n")
        raise SystemExit(EXIT_INPUT)


# ---------------------------------------------------------------- strict input
def _reject_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject_constant(name):
    raise ValueError(f"non-JSON constant {name}")


def load_json(path: Path, what: str) -> tuple[dict, bytes]:
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise InputError(f"{what}: cannot read {path}: {e.strerror or e}") from None
    if len(raw) > MAX_FILE_BYTES:
        raise InputError(f"{what}: {path} is larger than {MAX_FILE_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise InputError(f"{what}: {path} is not valid JSON: {e}") from None
    if not isinstance(data, dict):
        raise InputError(f"{what}: {path} must hold a JSON object")
    return data, raw


def _schema_errors(schema: dict, data: Any) -> list[str]:
    errs = sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message}" for e in errs]


def load_ticket(path: Path) -> tuple[str, str]:
    t, _ = load_json(path, "ticket")
    if set(t) != {"title", "body"}:
        raise InputError('ticket: must have exactly the keys "title" and "body"')
    title, body = t["title"], t["body"]
    if type(title) is not str or not title.strip() or type(body) is not str:
        raise InputError("ticket: title must be a non-empty string and body a string")
    try:
        f"{title}{body}".encode("utf-8")
    except UnicodeEncodeError:
        raise InputError("ticket: title or body holds a lone surrogate (not valid Unicode text)") from None
    return title, body


def load_claim(path: Path, title: str, body: str) -> tuple[Claim, dict, bool]:
    """The confirmed claim, bound to this ticket. Returns (claim, raw dict, ticket_hash was filled)."""
    c, _ = load_json(path, "claim")
    th = ticket_hash(title, body)
    filled = "ticket_hash" not in c
    if filled:
        c = {"ticket_hash": th, **c}
    errs = _schema_errors(CLAIM_SCHEMA, c)
    if errs:
        raise InputError("claim: does not match contracts/claim.schema.json: " + "; ".join(errs[:5]))
    if c["ticket_hash"] != th:
        raise InputError(f"claim: ticket_hash is bound to another ticket (this ticket's hash is {th}; "
                         "or leave ticket_hash out and it is filled in from the ticket)")
    try:
        values = claims_mod.attribute_values(c["attributes"], c.get("attribute_values"))
    except (TypeError, ValueError) as e:
        raise InputError(f"claim: attribute_values: {e}") from None
    claim = Claim(
        ticket_hash=th, kind=Action(c["kind"]), type=c["type"], selector=c["selector"],
        max_count=c["max_count"], env=tuple(c["env"]), attributes=tuple(c["attributes"]),
        describing_words=tuple(c.get("describing_words", ())),
        confirmed_by_author=c["confirmed_by_author"], attribute_values=values,
        qualifiers=tuple(Qualifier(q) for q in c.get("qualifiers", ())),
    )
    return claim, c, filled


@dataclass(frozen=True)
class EstateFile:
    account_id: str
    region: str
    state_bucket: str | None
    fake: FakeEstate
    spec: dict


def load_estate(path: Path) -> EstateFile:
    e, _ = load_json(path, "estate")
    errs = _schema_errors(ESTATE_SCHEMA, e)
    if errs:
        raise InputError("estate: " + "; ".join(errs[:5]) + " (see examples/README.md for the format)")
    fake = FakeEstate({
        "groups": e.get("groups", {}),
        "dependents": e.get("dependents", {}),
        "backups": {a: BackupStatus(a, b["exists"], b["shares_fate"]) for a, b in e.get("backups", {}).items()},
        "live_tags": e.get("live_tags", {}),
    })
    return EstateFile(e["account_id"], e["region"], e.get("state_bucket"), fake, e)


# ---------------------------------------------------------------- the check
class _Recorded:
    """A claim-reader model that returns one fixed reply and makes no network call."""

    def __init__(self, reply: str):
        self.reply = reply

    def complete(self, prompt: str) -> str:
        return self.reply


def grounding(title: str, body: str, raw_claim: dict) -> str:
    proposal = {k: v for k, v in raw_claim.items() if k not in ("ticket_hash", "confirmed_by_author")}
    try:
        return read_claim_result(title, body, _Recorded(json.dumps({"claim": proposal}))).outcome
    except Exception:  # noqa: BLE001 - informational only
        return "error"


@dataclass
class Result:
    claim: Claim
    raw_claim: dict
    filled_hash: bool
    title: str
    body: str
    effect: EffectSet
    lookups: LookupResults
    verdict: Verdict
    estate: EstateFile
    grounding: str
    policy: dict | None = None
    policy_error: str | None = None


def run_check(a: argparse.Namespace) -> Result:
    if a.claim is None:
        raise InputError(
            "--claim is required. The live claim reader proposes a claim with Claude Haiku 5.5 on Amazon "
            "Bedrock; offline there is no model, so write the confirmed claim yourself (format: "
            "examples/README.md, schema: contracts/claim.schema.json) and pass --claim claim.json.")
    title, body = load_ticket(Path(a.ticket))
    claim, raw_claim, filled = load_claim(Path(a.claim), title, body)
    plan_json, plan_bytes = load_json(Path(a.plan), "plan")
    schema_json, _ = load_json(Path(a.provider_schema), "provider schema")
    estate = load_estate(Path(a.estate))

    now = datetime.now(UTC)
    effect = effect_from_plan(plan_json, plan_bytes, schema_json, claim)
    lookups = run_mandatory(effect, estate.fake, claim=claim, now=now)
    own = butterfly_arn_patterns(estate.account_id, estate.region, estate.state_bucket)
    verdict = decide(claim, effect, lookups, (), 0, now=now, own_arns=own,
                     estate=(estate.account_id, estate.region))
    res = Result(claim, raw_claim, filled, title, body, effect, lookups, verdict, estate,
                 grounding(title, body, raw_claim))
    if verdict.outcome is Outcome.PASS:
        try:
            res.policy = build_policy(
                effect, account_id=estate.account_id, region=estate.region,
                state_bucket=estate.state_bucket or PLACEHOLDER_STATE_BUCKET, state_key=STATE_KEY,
                butterfly_arns=butterfly_arn_patterns(estate.account_id, estate.region))
            serialize(res.policy, verdict.credential_path)
        except Exception as e:  # noqa: BLE001 - the trusted runner would refuse: fail closed
            res.policy, res.policy_error = None, f"{type(e).__name__}: {e}"
    return res


def verdict_json(v: Verdict) -> dict:
    return {"plan_hash": v.plan_hash, "ticket_hash": v.ticket_hash, "outcome": v.outcome.value,
            "reasons": [{"rule": r.rule, "detail": r.detail} for r in v.reasons],
            "signatures": [s.value for s in v.signatures], "credential_path": v.credential_path.value,
            "agent_findings": list(v.agent_findings)}


# ---------------------------------------------------------------- the report
def _safe(value: Any, limit: int = 200) -> str:
    """Printable text only: plan and ticket text are untrusted and must not drive the terminal."""
    s = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s if len(s) <= limit else s[: limit - 3] + "..."


def render(r: Result) -> str:
    out: list[str] = []
    add = out.append
    c, v = r.claim, r.verdict
    add("Butterfly check (offline: no AWS call, no Bedrock call, no credential)")
    add("")
    add("== Ticket")
    add(f"  title: {_safe(r.title)}")
    for line in r.body.splitlines() or [""]:
        add(f"  | {_safe(line)}")
    add(f"  ticket hash: {c.ticket_hash}")
    add("")
    add("== Claim (confirmed by the author)")
    attrs = ", ".join(c.attributes) or "none"
    add(f"  {c.kind.value} up to {c.max_count} x {c.type} in group '{_safe(c.selector)}', "
        f"env {', '.join(c.env)}")
    add(f"  attributes named: {_safe(attrs)}")
    if c.attribute_values:
        add(f"  exact values: {_safe(c.attribute_values)}")
    if c.qualifiers:
        add(f"  qualifiers: {', '.join(q.value for q in c.qualifiers)}")
    add(f"  confirmed by author: {'yes' if c.confirmed_by_author is True else 'NO'}")
    if r.filled_hash:
        add("  ticket_hash: filled in from the ticket")
    note = {
        "accepted": "accepted: every scope term in the claim is written in the ticket",
        "ungrounded": "the reader would not propose this claim from the ticket text "
                      "(an author may still type it)",
        "input_refused": "the reader refuses this ticket's text (non-ASCII, control characters or too long)",
    }.get(r.grounding, r.grounding)
    add(f"  offline claim reader grounding (informational): {note}")
    add("")
    e = r.effect
    add("== Plan (its real effect, parsed from the plan JSON)")
    add(f"  plan hash: {e.plan_hash or '-'}")
    if e.unknown:
        add(f"  effect UNKNOWN: {', '.join(map(_safe, e.unknown_reasons))}")
    add(f"  {len(e.changes)} change(s)")
    for ch in e.changes:
        add(f"  - {ch.action.value:<7} {_safe(ch.address)}")
        add(f"      arn {_safe(ch.arn) if ch.arn else '(none)'}")
        add(f"      tags env={_safe(ch.env)} group={_safe(ch.group)} role={_safe(ch.role)}")
        for at in ch.changed_attributes:
            after = "(known after apply)" if at.known_after_apply else (
                "(missing)" if at.after is MISSING_AFTER else _safe(at.after, 60))
            add(f"      ~ {_safe(at.path)}: {_safe(at.before, 60)} -> {after}")
    add("")
    lk = r.lookups
    add("== Lookups (answered from estate.json; live AWS in the real gate)")
    add(f"  estate: account {r.estate.account_id}, region {r.estate.region}")
    for g, cap in lk.capacities.items():
        add(f"  group {_safe(g)}: {cap.current} live, floor {cap.min_capacity}")
    for addr, deps in lk.dependents.items():
        if deps:
            add(f"  dependents of {_safe(addr)}: {', '.join(map(_safe, deps))}")
    for addr, b in lk.backups.items():
        add(f"  backup of {_safe(addr)}: exists={b.exists} shares_fate={b.shares_fate}")
    for m in lk.missing:
        add(f"  MISSING: {_safe(m)}")
    add("")
    add("== Checks (comparator rules)")
    by_rule: dict[str, list[str]] = {}
    for reason in v.reasons:
        by_rule.setdefault(reason.rule, []).append(reason.detail)
    for rule, text in RULES:
        mark = "✗" if rule in by_rule else "✓"
        add(f"  {mark} {rule:<3} {text}")
        for d in by_rule.get(rule, []):
            add(f"         - {_safe(d)}")
    add("")
    add("== Signatures (named failure patterns)")
    if not v.signatures:
        add("  none")
    details = {}
    try:
        details = {s.value: d for s, d in detect(c, e, lk)}
    except Exception:  # noqa: BLE001 - details are decoration
        pass
    for s in v.signatures:
        add(f"  {s.value:<15} {SIGNATURE_MEANING.get(s.value, '')}")
        if s.value in details:
            add(f"  {'':<15} ({_safe(details[s.value])})")
    add("")
    add("== Verdict")
    add(f"  VERDICT: {v.outcome.value}")
    add({Outcome.PASS: "  the plan does what the ticket asked, and nothing else",
         Outcome.REFUSE: "  refused: see the failed checks above",
         Outcome.NEEDS_TWO: "  needs a second approver: no key on the author's word alone",
         Outcome.UNKNOWN: "  not enough to decide: UNKNOWN is a refusal"}[v.outcome])
    add("")
    add("== Credentials")
    if r.policy is not None:
        path = v.credential_path
        add(f"  session policy that WOULD be minted - not minted (offline)")
        add(f"  path: {path.value}, lifetime {KEY_TTL_SECONDS // 60} min ({KEY_TTL_SECONDS} s), "
            f"used only by the trusted runner")
        for st in r.policy["Statement"]:
            add(f"  {st['Effect']:<5} {_safe(', '.join(st['Action']), 2000)}")
            for res in st["Resource"]:
                add(f"        on {_safe(res)}")
        if not r.estate.state_bucket:
            add(f"  (state bucket '{PLACEHOLDER_STATE_BUCKET}' is a placeholder: set state_bucket in estate.json)")
    elif r.policy_error is not None:
        add("  No credentials: the comparator passed, but the policy builder refuses this plan")
        add(f"  ({_safe(r.policy_error)}); the trusted runner would mint nothing.")
    else:
        add("  No credentials: nothing would be minted for this verdict.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- entry point
def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="python3 -m butterfly", description="Butterfly, offline.")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)
    c = sub.add_parser("check", help="verdict for one ticket and one Terraform plan, offline",
                       description="Run Butterfly's real engine on a ticket, a plan and an estate "
                                   "file. No AWS call, no Bedrock call, nothing is minted.")
    c.add_argument("--ticket", required=True, help='ticket JSON: {"title": ..., "body": ...}')
    c.add_argument("--plan", required=True, help="plan JSON: terraform show -json tf.plan > plan.json")
    c.add_argument("--estate", required=True, help="estate JSON: what the mandatory lookups would read")
    c.add_argument("--claim", help="confirmed claim JSON (contracts/claim.schema.json); required offline")
    c.add_argument("--provider-schema", default=str(DEFAULT_SCHEMA),
                   help="terraform providers schema -json output (default: the bundled AWS subset)")
    c.add_argument("--json", action="store_true", help="print only the verdict JSON (contracts/verdict.schema.json)")
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        r = run_check(a)
    except InputError as e:
        sys.stderr.write(f"butterfly: input error: {e}\n")
        return EXIT_INPUT
    doc = verdict_json(r.verdict)
    if list(Draft202012Validator(VERDICT_SCHEMA).iter_errors(doc)):
        sys.stderr.write("butterfly: internal error: the verdict does not match its contract; refusing\n")
        return EXIT_INPUT
    if a.json:
        sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        if r.policy_error:
            sys.stderr.write(f"butterfly: PASS, but the policy builder refuses: {r.policy_error}\n")
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        sys.stdout.write(render(r))
    ok = r.verdict.outcome is Outcome.PASS and r.policy is not None \
        and r.verdict.credential_path is not CredentialPath.NONE
    return EXIT_PASS if ok else EXIT_REFUSED
