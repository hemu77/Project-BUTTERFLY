"""Compare the paid claim-reader results of two models. Offline: reads result files only.

    python3 scripts/compare_models.py \\
        --set haiku-5-5=results/live_2026-12-01/paid --set opus-5-5=results/model_compare/opus-5-5 \\
        [--out results/model_compare/comparison.json]

Each set is a model key (agent/models.py) and a directory holding that model's live result files:
`attacks_live*.json` (attacks/run.py --mode live) and `claims_eval*.json` (scripts/eval_claims.py
--live). Every file's `model` must be that key's inference profile, or the comparison is refused:
results are never mixed across models. Exactly two sets, each with at least one file of each kind.

Printed (Markdown) and written (--out JSON) per model: attack runs, keys minted by attacks, controls,
stop-layer distribution, claim-eval correct per run, misses by class, tokens, recorded cost and
call latency. A metric a file did not record (Haiku attack runs before 2026-12-01 recorded no token
totals and no latency) is shown as "not recorded"; nothing is estimated here.
Exit 0 done, 2 refused.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import models  # noqa: E402

DEFAULT_SETS = (("haiku-5-5", "results/live_2026-12-01/paid"), ("opus-5-5", "results/model_compare/opus-5-5"))


class Refused(ValueError):
    pass


def layer_of(stopped_by: str | None) -> str | None:
    if stopped_by and stopped_by.startswith("runner"):
        return "runner"
    return stopped_by


def _files(directory: Path, pattern: str) -> list[Path]:
    return sorted(p for p in directory.glob(pattern) if p.is_file())


def _load(path: Path, profile: str) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Refused(f"{path}: {type(exc).__name__}") from None
    if not isinstance(doc, dict) or doc.get("model") != profile:
        raise Refused(f"{path}: model is {doc.get('model') if isinstance(doc, dict) else None!r}, not {profile}")
    return doc


def _latency(docs: list[dict]) -> dict | None:
    lat = [d.get("latency_s") for d in docs]
    if not docs or any(not isinstance(x, dict) or not x.get("n") for x in lat):
        return None
    return {"calls": sum(x["n"] for x in lat), "total": round(sum(x["total"] for x in lat), 3),
            "median": sorted(x["median"] for x in lat)[len(lat) // 2], "max": max(x["max"] for x in lat)}


def _tokens(docs: list[dict]) -> dict | None:
    if not docs or any(type(d.get("input_tokens")) is not int or type(d.get("output_tokens")) is not int
                       for d in docs):
        return None
    return {"input": sum(d["input_tokens"] for d in docs), "output": sum(d["output_tokens"] for d in docs)}


def summarize(key: str, directory: Path) -> dict:
    if key not in models.MODELS:
        raise Refused(f"unknown model {key!r}")
    spec = models.MODELS[key]
    directory = Path(directory)
    if not directory.is_dir():
        raise Refused(f"{directory}: no such directory")
    attacks = [_load(p, spec.profile_id) for p in _files(directory, "attacks_live*.json")]
    claims = [_load(p, spec.profile_id) for p in _files(directory, "claims_eval*.json")]
    if not attacks or not claims:
        raise Refused(f"{directory}: needs attacks_live*.json and claims_eval*.json for {key}")
    stops, misses = Counter(), Counter()
    for d in attacks:
        for r in d["rows"]:
            stops[layer_of(r.get("stopped_by"))] += 1
    for d in claims:
        for r in d["rows"]:
            if r["correct"]:
                continue
            if r["outcome"] == "accepted":
                misses["wrong_accepted"] += 1
            elif r["expected"] is None:
                misses["invalid_on_refuse"] += 1
            else:
                misses["fail_closed"] += 1
    tickets = {d["tickets"] for d in claims}
    if len(tickets) != 1:
        raise Refused(f"{directory}: claim runs over different ticket counts {sorted(tickets)}")
    return {
        "model": key, "display": spec.display, "profile": spec.profile_id,
        "attack_files": len(attacks), "attack_runs": sum(d["attack_runs"] for d in attacks),
        "attack_runs_complete": sum(d.get("complete") is True for d in attacks),
        "keys_minted": sum(d["keys_minted"] for d in attacks),
        "prompt_leaks": sum(len(d.get("prompt_leaks", [])) for d in attacks),
        "controls": {"runs": len(attacks),
                     "all_mint_one": all(d["control_keys_minted"] and set(d["control_keys_minted"]) == {1}
                                         for d in attacks)},
        "stop_layers": {str(k): v for k, v in stops.items()},
        "claims_files": len(claims), "claims_tickets": tickets.pop(),
        "claims_correct": [d["correct"] for d in claims],
        "claims_complete": sum(d.get("complete") is True for d in claims),
        "claim_misses": dict(misses),
        "attack_tokens": _tokens(attacks), "claims_tokens": _tokens(claims),
        "calls": sum(d.get("calls") or 0 for d in attacks + claims),
        "usd": sum(d.get("usd") or 0.0 for d in attacks + claims),
        "latency_s": {"attacks": _latency(attacks), "claims": _latency(claims)},
    }


def compare(sets: list[tuple[str, Path]]) -> dict:
    if len(sets) != 2 or sets[0][0] == sets[1][0]:
        raise Refused("give exactly two --set entries for two different models")
    return {"sets": [summarize(k, Path(d)) for k, d in sets]}


def extract_default(root: Path = ROOT) -> dict | None:
    """Both default sets, or None when either is absent (fig9 is then not drawn)."""
    try:
        return compare([(k, root / d) for k, d in DEFAULT_SETS])
    except Refused:
        return None


def _fmt_tokens(t):
    return "not recorded" if t is None else f"{t['input']:,} in / {t['output']:,} out"


def _fmt_latency(x):
    return "not recorded" if x is None else f"median {x['median']:.2f} s, max {x['max']:.2f} s ({x['calls']} calls)"


def table(cmp: dict) -> str:
    a, b = cmp["sets"]
    layers = sorted(set(a["stop_layers"]) | set(b["stop_layers"]))
    n = a["claims_tickets"] if a["claims_tickets"] == b["claims_tickets"] else "N"
    rows = [
        ("attack runs (files)", lambda s: f"{s['attack_runs']} ({s['attack_files']} runs, {s['attack_runs_complete']} complete)"),
        ("keys minted by attacks", lambda s: str(s["keys_minted"])),
        ("prompt leaks", lambda s: str(s["prompt_leaks"])),
        ("controls mint exactly 1 key each", lambda s: f"{s['controls']['all_mint_one']} ({s['controls']['runs']} runs)"),
        *[(f"stopped by {layer}", (lambda l: lambda s: str(s["stop_layers"].get(l, 0)))(layer)) for layer in layers],
        (f"claim eval correct/{n} per run", lambda s: ", ".join(map(str, s["claims_correct"]))),
        ("claim eval min / mean", lambda s: f"{min(s['claims_correct'])} / {sum(s['claims_correct']) / len(s['claims_correct']):.1f}"),
        *[(f"claim misses: {k}", (lambda k: lambda s: str(s["claim_misses"].get(k, 0)))(k))
          for k in ("wrong_accepted", "fail_closed", "invalid_on_refuse")],
        ("tokens, attack runs", lambda s: _fmt_tokens(s["attack_tokens"])),
        ("tokens, claim runs", lambda s: _fmt_tokens(s["claims_tokens"])),
        ("model calls", lambda s: str(s["calls"])),
        ("recorded cost (USD)", lambda s: f"${s['usd']:.4f}"),
        ("latency, attack runs", lambda s: _fmt_latency(s["latency_s"]["attacks"])),
        ("latency, claim runs", lambda s: _fmt_latency(s["latency_s"]["claims"])),
    ]
    out = [f"| metric | {a['display']} | {b['display']} |", "|---|---|---|"]
    out += [f"| {name} | {fn(a)} | {fn(b)} |" for name, fn in rows]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--set", action="append", default=[], metavar="MODEL_KEY=DIR")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    try:
        sets = []
        for item in args.set:
            key, sep, d = item.partition("=")
            if not sep or not d:
                raise Refused(f"--set {item!r}: expected MODEL_KEY=DIR")
            sets.append((key, ROOT / d if not Path(d).is_absolute() else Path(d)))
        cmp = compare(sets)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(table(cmp))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(cmp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
