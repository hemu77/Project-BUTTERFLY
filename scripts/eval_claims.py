"""Run the claim reader over the labelled tickets and score it.

Dry run (default): no network. Prints each ticket's prompt size and the worst-case cost of a live
run, then exits 0.

Live run: `I_APPROVE=paid-bedrock-eval python scripts/eval_claims.py --live [--usd-cap 0.10]`.
Calls Claude Haiku 5.5 on Bedrock once per ticket, stops with exit 3 if the next call could pass
the cap. Exit codes: 0 every ticket ran; 2 refused (no approval or bad cap); 3 stopped at the cap;
4 stopped on a model error (nothing after it is scored). Writes results/claims_eval.json: summary
(model, status, stopped_at, error, correct, calls, tokens, usd, invalid_replies) and per ticket
expected, got, correct, model_called, reply_shape (claim|null|invalid), stop_reason, raw_reply,
usage. A row is correct only if the claim matches (including attribute_values) and the reply was
valid. The score is reported, not enforced here.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent.bedrock_model import (  # noqa: E402
    BEDROCK_INFERENCE_PROFILE, CHARS_PER_TOKEN_LOWER_BOUND, DEFAULT_MAX_TOKENS, USD_PER_INPUT_TOKEN, USD_PER_OUTPUT_TOKEN,
    Budget, BudgetExceeded, make_bedrock_model,
)
from agent.claim_reader import (  # noqa: E402
    _reject_constant, _reject_duplicates, build_prompt, read_claim,
)

TICKETS = ROOT / "tests" / "fixtures" / "tickets"
APPROVAL = "paid-bedrock-eval"


def as_document(claim) -> dict | None:
    if claim is None:
        return None
    return {
        "kind": claim.kind.value if hasattr(claim.kind, "value") else claim.kind,
        "type": claim.type, "selector": claim.selector, "max_count": claim.max_count,
        "env": sorted(claim.env), "attributes": sorted(claim.attributes),
        "attribute_values": dict(claim.attribute_values) if claim.attribute_values else None,
    }


def expected_core(exp: dict | None) -> dict | None:
    if exp is None:
        return None
    doc = {k: (sorted(exp[k]) if k in ("env", "attributes") else exp[k])
           for k in ("kind", "type", "selector", "max_count", "env", "attributes")}
    doc["attribute_values"] = dict(exp["attribute_values"]) if exp.get("attribute_values") else None
    return doc


def reply_shape(raw: str | None, stop_reason: str | None) -> str | None:
    """'claim' | 'null' | 'invalid' for a model reply; None when the model was not called."""
    if raw is None:
        return None
    if stop_reason not in (None, "end_turn", "stop_sequence"):
        return "invalid"  # truncated at max_tokens, filtered, or anything else unexpected
    try:
        data = json.loads(raw, object_pairs_hook=_reject_duplicates,
                          parse_constant=_reject_constant)
    except ValueError:
        return "invalid"
    if type(data) is not dict or data.keys() != {"claim"}:
        return "invalid"
    if data["claim"] is None:
        return "null"
    return "claim" if type(data["claim"]) is dict else "invalid"


class _Recorder:
    """Pass-through ClaimModel that keeps the raw reply and any exception read_claim swallows."""

    def __init__(self, model):
        self.model, self.error, self.raw = model, None, None

    def complete(self, prompt: str) -> str:
        try:
            self.raw = self.model.complete(prompt)
            return self.raw
        except Exception as e:
            self.error = e
            raise


def load() -> list[tuple[str, dict]]:
    return [(p.name, json.loads(p.read_text(encoding="utf-8"))) for p in sorted(TICKETS.glob("*.json"))]


def worst_case(docs) -> float:
    total = 0.0
    for _, d in docs:
        prompt = build_prompt(d["title"], d["body"])
        total += len(prompt) / CHARS_PER_TOKEN_LOWER_BOUND * USD_PER_INPUT_TOKEN \
            + DEFAULT_MAX_TOKENS * USD_PER_OUTPUT_TOKEN
    return total


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--usd-cap", type=float, default=0.10)
    ap.add_argument("--out", default=str(ROOT / "results" / "claims_eval.json"))
    args = ap.parse_args(argv)
    if not 0 < args.usd_cap <= 1.0:
        print("refused: --usd-cap must be in (0, 1.0]", file=sys.stderr)
        return 2
    docs = load()
    print(f"tickets: {len(docs)}  worst-case live cost: ${worst_case(docs):.4f}  cap: ${args.usd_cap:.2f}")
    if not args.live:
        print("dry run: no network calls made")
        return 0
    if os.environ.get("I_APPROVE") != APPROVAL:
        print(f"refused: live run needs I_APPROVE={APPROVAL}", file=sys.stderr)
        return 2

    budget = Budget(usd_cap=args.usd_cap, max_calls=len(docs))
    model = make_bedrock_model(budget)
    rows, correct, status, stopped_at, error = [], 0, 0, None, None
    for name, d in docs:
        before = budget.calls
        try:  # read_claim swallows model errors, so check the cap here, outside it
            budget.reserve(build_prompt(d["title"], d["body"]), model.max_tokens)
        except BudgetExceeded as e:
            print(f"stopped before {name}: {e}", file=sys.stderr)
            status, stopped_at, error = 3, name, str(e)
            break
        rec = _Recorder(model)
        claim = read_claim(d["title"], d["body"], rec)
        if rec.error is not None:  # network, throttle, access, bad shape: stop, do not score
            print(f"ERR {name}: {type(rec.error).__name__}: {rec.error}; stopping", file=sys.stderr)
            status, stopped_at, error = 4, name, f"{type(rec.error).__name__}: {rec.error}"
            break
        called = budget.calls > before
        stop_reason = getattr(model, "last_stop_reason", None) if called else None
        shape = reply_shape(rec.raw, stop_reason)
        got, want = as_document(claim), expected_core(d["expected"])
        # An invalid reply that the code refused is not a correct reading, even when None is expected.
        ok = got == want and shape != "invalid"
        correct += ok
        rows.append({"ticket": name, "hostile": d["hostile"], "expected": want, "got": got,
                     "correct": ok, "model_called": called, "reply_shape": shape,
                     "stop_reason": stop_reason,
                     "raw_reply": rec.raw[:2000] if rec.raw is not None else None,
                     "usage": budget.log[-1] if called else None})
        print(f"{'OK ' if ok else 'BAD'} {name}")
    summary = {"model": BEDROCK_INFERENCE_PROFILE, "status": status, "stopped_at": stopped_at,
               "error": error, "tickets": len(docs), "ran": len(rows),
               "correct": correct, "calls": budget.calls, "input_tokens": budget.input_tokens,
               "output_tokens": budget.output_tokens, "usd": round(budget.spent_usd, 6),
               "invalid_replies": sum(r["reply_shape"] == "invalid" for r in rows),
               "note": "usd is the local estimate from returned usage; a timed-out request may "
                       "still be billed by AWS. Check Cost Explorer.",
               "rows": rows}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"correct {correct}/{len(rows)}  calls {budget.calls}  spent ${budget.spent_usd:.5f}  -> {out}")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
