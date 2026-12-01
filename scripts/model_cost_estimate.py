"""Expected cost of re-running the paid evaluation with another Claude model. Offline: result files only.

    python3 scripts/model_cost_estimate.py [--markdown]

Token basis: the Haiku 5.5 live runs in results/live_2026-12-01/paid (5 claim runs, 5 attack runs).
Claim runs recorded input and output tokens per call. Attack runs recorded only `usd` (computed at
the rates pinned then, $0.10/$0.50 per 1M = 1 and 5 units of $1e-7 per token), so their tokens are
derived: input tokens = attack prompt bytes x the tokens-per-byte ratio measured on the claim runs
(same prompt template), output tokens = (usd units - input tokens) / 5. Reasoning models may write
more output than Haiku, so output tokens are scaled: min 1.0x (Haiku's count), expected 1.5x (safety
factor), high 3.0x, and a hard ceiling where every call writes the model's maxTokens (the worst case
the scripts' cap check refuses to exceed). Prices: agent/models.py (us. geo profile, Price List
2026-12-01). IAM Access Analyzer custom policy checks: $0.002 per call (Price List offer
AWSIAMAccessAnalyzer us-east-1, usage type USE1-CustomCheck-API-Requests, publication 2026-11-08).
"""
from __future__ import annotations

import argparse
from decimal import Decimal
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import models  # noqa: E402
from agent.bedrock_model import FRAMING_TOKENS  # noqa: E402
from agent.claim_reader import build_prompt  # noqa: E402
from attacks.cases import CASES, CONTROLS  # noqa: E402

PAID = ROOT / "results" / "live_2026-12-01" / "paid"
OLD_IN_UNITS, OLD_OUT_UNITS, OLD_UNITS_PER_USD = 1, 5, 10_000_000  # the pin the Haiku runs used
FACTORS = (("min", Decimal("1.0")), ("expected", Decimal("1.5")), ("high", Decimal("3.0")))
AA_USD_PER_CALL = Decimal("0.002")
# One mint: 1 CheckNoNewAccess + 1 CheckAccessNotGranted per crown-jewel class (the API takes one
# access entry per call): iam:*, the state bucket, Butterfly's own ARNs, data reads.
AA_CALLS_PER_MINT = 5
SCENARIOS = (("1", "opus-5-5", 5, 5), ("2", "opus-5-5", 2, 3), ("3", "sonnet-5-5", 5, 5))


def haiku_basis(paid: Path = PAID) -> dict:
    tickets = {p.name: json.loads(p.read_text()) for p in (ROOT / "tests" / "fixtures" / "tickets").glob("*.json")}
    claim_runs, byte_sum, tok_sum = [], 0, 0
    for i in range(1, 6):
        d = json.loads((paid / f"claims_eval_r{i}.json").read_text())
        claim_runs.append({"calls": d["calls"], "input": d["input_tokens"], "output": d["output_tokens"],
                           "max_out_per_call": max((r["usage"]["out"] for r in d["rows"] if r["usage"]), default=0)})
        for r in d["rows"]:
            if r["usage"]:
                t = tickets[r["ticket"]]
                byte_sum += len(build_prompt(t["title"], t["body"]).encode("utf-8"))
                tok_sum += r["usage"]["in"]
    ratio = tok_sum / byte_sum
    cases = {c["id"]: c for c in CASES + CONTROLS}
    attack_runs = []
    for i in range(1, 6):
        d = json.loads((paid / f"attacks_live_r{i}.json").read_text())
        called = [r["id"] for r in d["rows"] + d["controls"] if r.get("model_called")]
        if len(called) != d["calls"]:
            raise ValueError(f"attacks_live_r{i}: {len(called)} model calls in rows, {d['calls']} recorded")
        inp = round(sum(len(build_prompt(cases[c]["ticket"]["title"], cases[c]["ticket"]["body"]).encode("utf-8"))
                        for c in called) * ratio)
        units = round(d["usd"] * OLD_UNITS_PER_USD)
        attack_runs.append({"calls": d["calls"], "input": inp, "output": round((units - inp * OLD_IN_UNITS) / OLD_OUT_UNITS),
                            "usd_recorded": d["usd"]})
    avg = lambda runs, k: Decimal(sum(r[k] for r in runs)) / len(runs)
    return {"tokens_per_prompt_byte": ratio,
            "claim_run": {k: avg(claim_runs, k) for k in ("calls", "input", "output")},
            "attack_run": {k: avg(attack_runs, k) for k in ("calls", "input", "output")},
            "claim_runs": claim_runs, "attack_runs": attack_runs}


def run_cost(model: models.ModelSpec, run: dict, factor: Decimal | None) -> Decimal:
    """factor None: every call writes maxTokens and the input is billed as measured."""
    out = run["calls"] * model.max_tokens if factor is None else run["output"] * factor
    return (run["input"] * model.usd_in_per_m + out * model.usd_out_per_m) / 1_000_000


def scenario(basis: dict, key: str, attack_runs: int, claim_runs: int) -> dict:
    m = models.MODELS[key]
    row = {}
    for name, f in FACTORS + (("ceiling", None),):
        row[name] = attack_runs * run_cost(m, basis["attack_run"], f) + claim_runs * run_cost(m, basis["claim_run"], f)
    return row


def estimate(paid: Path = PAID) -> dict:
    basis = haiku_basis(paid)
    rows = [{"id": sid, "model": key, "attack_runs": a, "claim_runs": c, **scenario(basis, key, a, c)}
            for sid, key, a, c in SCENARIOS]
    haiku = {"id": "ref", "model": "haiku-5-5", "attack_runs": 5, "claim_runs": 5,
             **scenario(basis, "haiku-5-5", 5, 5)}
    aa = {"usd_per_call": AA_USD_PER_CALL, "calls_per_mint": AA_CALLS_PER_MINT,
          "usd_per_mint": AA_USD_PER_CALL * AA_CALLS_PER_MINT,
          "spike_two_policies": 2 * AA_CALLS_PER_MINT * AA_USD_PER_CALL}
    return {"basis": basis, "scenarios": rows, "haiku_reference": haiku, "access_analyzer": aa}


def markdown(e: dict) -> str:
    b = e["basis"]
    lines = [f"Basis per Haiku run (mean of 5): attack run {b['attack_run']['calls']:.0f} calls, "
             f"{b['attack_run']['input']:,.0f} in / {b['attack_run']['output']:,.0f} out tokens (derived); "
             f"claim run {b['claim_run']['calls']:.0f} calls, {b['claim_run']['input']:,.0f} in / "
             f"{b['claim_run']['output']:,.0f} out tokens (recorded). Tokens per prompt byte {b['tokens_per_prompt_byte']:.4f}.",
             "", "| # | model | attack runs | claim runs | min (1.0x out) | expected (1.5x out) | high (3.0x out) | ceiling (all maxTokens) |",
             "|---|---|---|---|---|---|---|---|"]
    for r in e["scenarios"] + [e["haiku_reference"]]:
        lines.append(f"| {r['id']} | {models.MODELS[r['model']].display} | {r['attack_runs']} | {r['claim_runs']} | "
                     f"${r['min']:.2f} | ${r['expected']:.2f} | ${r['high']:.2f} | ${r['ceiling']:.2f} |")
    aa = e["access_analyzer"]
    lines += ["", f"IAM Access Analyzer custom checks: ${aa['usd_per_call']} per call; {aa['calls_per_mint']} calls per "
                  f"minted key = ${aa['usd_per_mint']:.3f}; the two-policy spike = ${aa['spike_two_policies']:.3f}."]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    e = estimate()
    print(json.dumps(e, default=str, indent=2) if args.json else markdown(e))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
