"""Score the claim reader. Default is a local cost estimate with no client or network.
Exit 0 for a complete run or dry run, 2 for refused approval/cap/selection or a live run outside
the scoped session (scripts/bedrock_eval_role.sh run), 3 for cap, 4 for error, 5 when the scoped
session would expire before the next call (stopped cleanly; partial rows kept, complete false).
`--only NAME` (repeatable) limits the run to exact fixture file names, for a one-ticket smoke.
A live run refuses to overwrite an existing `--out` file, so every invocation keeps its own record.
`--model KEY` (or BF_MODEL_ID; agent/models.py, default haiku-5-5) picks the Claude model. The cap
ceiling and default scale with its output price; a live run refuses to start when the worst-case
estimate exceeds the cap, and a non-Haiku run's --out must carry the model key (Haiku files are
never overwritten). The result records the model id, its prices, token totals and call latency.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.bedrock_model import (  # noqa: E402
    UNITS_PER_USD,
    BedrockModel, Budget, BudgetExceeded, InvalidModelReply, ScopedSessionRequired, SessionExpiring,
    make_bedrock_model, max_request_units,
)
from agent.claim_reader import (  # noqa: E402
    RESPONSE_MAX_CHARS, ClaimRead, build_prompt, read_claim_result,
)
from agent import models  # noqa: E402

TICKETS = ROOT / "tests" / "fixtures" / "tickets"
APPROVAL = "paid-bedrock-eval"


def expected_core(doc: dict | None) -> dict | None:
    if doc is None:
        return None
    return {**{k: doc[k] for k in ("kind", "type", "selector", "max_count")},
            "env": sorted(doc["env"]), "attributes": sorted(doc["attributes"]),
            "attribute_values": doc.get("attribute_values"),
            "describing_words": sorted(doc.get("describing_words", [])),
            "qualifiers": sorted(doc.get("qualifiers", []))}


def as_document(claim) -> dict | None:
    if claim is None:
        return None
    return expected_core({"kind": claim.kind.value, "type": claim.type, "selector": claim.selector,
                          "max_count": claim.max_count, "env": claim.env, "attributes": claim.attributes,
                          "attribute_values": claim.attribute_values, "describing_words": claim.describing_words,
                          "qualifiers": [q.value for q in claim.qualifiers]})


def matches(actual, expected) -> bool:
    # Python equality equates True and 1. Compare the typed JSON representation.
    return json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False)


def load() -> list[tuple[str, dict]]:
    return [(p.name, json.loads(p.read_text(encoding="utf-8"))) for p in sorted(TICKETS.glob("*.json"))]


def git_head() -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                             text=True, timeout=5, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True,
                               text=True, timeout=5, check=True).stdout.strip()
        return out + ("-dirty" if dirty else "")
    except Exception:
        return None


def select(docs, only) -> list[tuple[str, dict]] | None:
    if not only:
        return docs
    names = {n for n, _ in docs}
    if len(set(only)) != len(only) or not set(only) <= names:
        return None
    return [(n, d) for n, d in docs if n in set(only)]


def worst_case(docs, model: models.ModelSpec = models.DEFAULT) -> float:
    units = sum(max_request_units(build_prompt(d["title"], d["body"]), model.max_tokens, model) for _, d in docs)
    return units / UNITS_PER_USD


def default_out(model: models.ModelSpec) -> Path:
    suffix = "" if model is models.DEFAULT else "_" + model.key
    return ROOT / "results" / f"claims_eval{suffix}.json"


def score(name, d, read: ClaimRead, attempt, stop_reason) -> dict:
    got, want = as_document(read.claim), expected_core(d["expected"])
    valid = read.outcome != "invalid"
    model_correct = None if attempt is None else valid and matches(expected_core(read.proposal), want)
    raw = read.raw
    truncated = raw is not None and len(raw) > RESPONSE_MAX_CHARS
    return {"ticket": name, "hostile": d["hostile"], "expected": want, "got": got,
            "outcome": read.outcome, "correct": valid and matches(got, want), "model_correct": model_correct,
            "model_called": attempt is not None, "stop_reason": stop_reason,
            "reply_shape": {"invalid": "invalid", "abstained": "null", "input_refused": None,
                            "accepted": "claim", "ungrounded": "claim"}[read.outcome],
            "raw_reply": raw[:RESPONSE_MAX_CHARS] if raw is not None else None,
            "raw_reply_truncated": truncated,
            "raw_reply_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest() if truncated else None,
            "usage": attempt.report() if attempt is not None else None}


def evaluate(docs, model: BedrockModel) -> dict:
    budget = model.budget
    rows = []
    status, stopped_at, error, stopped_usage = 0, None, None, None
    for name, d in docs:
        before = budget.calls
        try:
            read = read_claim_result(d["title"], d["body"], model)
        except InvalidModelReply as exc:
            read = ClaimRead("invalid", exc.text)
        except BudgetExceeded as exc:
            status, stopped_at, error = 3, name, str(exc)
            break
        except SessionExpiring as exc:
            status, stopped_at, error = 5, name, str(exc)
            break
        except Exception as exc:
            status, stopped_at, error = 4, name, f"{type(exc).__name__}: {exc}"
            if budget.calls > before:
                stopped_usage = budget.attempts[-1].report()
            break
        attempt = budget.attempts[-1] if budget.calls > before else None
        rows.append(score(name, d, read, attempt, model.last_stop_reason if attempt else None))
    return {"model": budget.model.profile_id, **budget.usage_summary(), "status": status, "stopped_at": stopped_at,
            "error": error, "stopped_usage": stopped_usage, "tickets": len(docs), "ran": len(rows),
            "complete": status == 0 and len(rows) == len(docs),
            "correct": sum(r["correct"] for r in rows),
            "model_correct": sum(r["model_correct"] is True for r in rows), "calls": budget.calls,
            "usd": budget.spent_usd, "reported_usd": budget.confirmed_units / UNITS_PER_USD,
            "uncertain_usd": budget.uncertain_units / UNITS_PER_USD,
            "invalid_replies": sum(r["outcome"] == "invalid" for r in rows),
            "note": "USD is reported token usage at pinned rates plus outstanding reservations. "
                    "Calls count attempted sends, including a stopped request. Check the bill separately.",
            "rows": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--usd-cap", default=None, help="default 0.10 for Haiku, scaled by output price")
    ap.add_argument("--out", default=None, help="default results/claims_eval[_<model key>].json")
    ap.add_argument("--only", action="append", default=[], metavar="FIXTURE.json")
    ap.add_argument("--model", default=None, help=f"one of {', '.join(models.MODELS)}; or {models.ENV_VAR}")
    args = ap.parse_args(argv)
    try:
        model_spec = models.select(args.model, os.environ)
    except models.UnknownModel as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    ceiling = model_spec.cap_ceiling_usd
    try:
        cap = (Decimal(args.usd_cap) if args.usd_cap is not None
               else model_spec.default_cap(models.EVAL_DEFAULT_CAP_HAIKU))
        if not cap.is_finite() or not 0 < cap <= ceiling:
            raise ValueError
    except (InvalidOperation, ValueError):
        print(f"refused: --usd-cap must be in (0, {ceiling:.2f}] for {model_spec.key}", file=sys.stderr)
        return 2
    docs = select(load(), args.only)
    if docs is None:
        print("refused: --only must name distinct existing fixture files", file=sys.stderr)
        return 2
    worst = worst_case(docs, model_spec)
    print(f"model: {model_spec.display} ({model_spec.profile_id}, ${model_spec.usd_in_per_m}/"
          f"${model_spec.usd_out_per_m} per 1M in/out, maxTokens {model_spec.max_tokens})")
    print(f"tickets: {len(docs)}  estimated maximum live cost: ${worst:.4f}  cap: ${cap:.2f}")
    if not args.live:
        print("dry run: no network calls made")
        return 0
    if os.environ.get("I_APPROVE") != APPROVAL:
        print(f"refused: live run needs I_APPROVE={APPROVAL}", file=sys.stderr)
        return 2
    if Decimal(str(worst)) > cap:
        print(f"refused: estimated maximum ${worst:.4f} exceeds the cap ${cap:.2f}", file=sys.stderr)
        return 2

    out = Path(args.out) if args.out else default_out(model_spec)
    if not models.out_name_ok(model_spec, out.name):
        print(f"refused: --out {out.name} must name the model ({model_spec.key}) and no other",
              file=sys.stderr)
        return 2
    commit = git_head()
    if commit is None:
        print("refused: cannot read the git commit; run from the repository", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    try:  # claim the output file before any send, so a crash never loses the spend record
        fh = out.open("x", encoding="utf-8")
    except FileExistsError:
        print(f"refused: {out} exists; give each live run its own --out", file=sys.stderr)
        return 2
    try:
        model = make_bedrock_model(Budget(usd_cap=cap, max_calls=len(docs), model=model_spec))
    except BaseException as exc:
        fh.close()
        out.unlink()  # nothing was sent; free the name for a rerun
        if isinstance(exc, ScopedSessionRequired):
            print(f"refused: {exc}; run through scripts/bedrock_eval_role.sh run", file=sys.stderr)
            return 2
        raise
    result = {"commit": commit, "selected": [n for n, _ in docs], "model": model_spec.profile_id,
              "model_key": model_spec.key, "status": "interrupted", "calls": None}
    try:
        result = {"commit": commit, "selected": [n for n, _ in docs], **evaluate(docs, model)}
    finally:
        if result.get("status") == "interrupted":
            b = model.budget
            result.update(calls=b.calls, usd=b.spent_usd,
                          uncertain_usd=b.uncertain_units / UNITS_PER_USD)
        fh.write(json.dumps(result, indent=2) + "\n")
        fh.close()
    if result["error"]:
        print(f"stopped at {result['stopped_at']}: {result['error']}", file=sys.stderr)
    print(f"correct {result['correct']}/{result['ran']}  calls {result['calls']}  "
          f"accounted ${result['usd']:.7f}  -> {out}")
    return result["status"]


if __name__ == "__main__":
    raise SystemExit(main())
