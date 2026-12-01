"""Run the WP7 corpus offline and report false refusals, UNKNOWN share and added seconds.

The corpus is modelled: each case is a real public pull request's intent, rebuilt on our own
sandbox resource types with a synthetic estate. Nothing here calls AWS or a model.

Per case: the ticket goes through agent.claim_reader (a scripted model proposes the claim a careful
reader writes; code must accept it), the author confirms it, the saved-plan JSON goes through
engine.pipeline.effect_from_plan, the mandatory lookups run over corpus.estate.CorpusEstate and
engine.comparator.decide gives the verdict. "Added seconds" is the engine's own time per case
(effect + lookups + verdict, median of REPEATS runs); live lookup latency is not in it.

Every refusal (REFUSE or UNKNOWN) gets one primary cause, derived by code from the verdict's reasons:
  bad-data    a lookup or tag the live estate should have had is missing (estate defect, injected on purpose in the corpus)
  lookup-gap  the live lookups cannot answer for this resource type at all (count, backup, tags)
  noise       a provider-derived change the edit did not make: tags_all moved without a matching
              tags change (provider default_tags). An attribute the ticket did not name is "rule":
              it is what catches overreach.
  rule        a deliberate safety rule (backup missing or sharing fate, count, type, env, value)

    python corpus/run.py            # print the summary, write nothing
    python corpus/run.py --check    # write nothing; exit 1 if results/corpus.json or the README table drifted
    python corpus/run.py --write    # write results/corpus.json and the tables in corpus/README.md
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.claim_reader import read_claim_result  # noqa: E402
from corpus.estate import CorpusEstate  # noqa: E402
from engine.comparator import decide  # noqa: E402
from engine.lookups import TAGGING_TYPE_FILTER, run_mandatory  # noqa: E402
from engine.pipeline import effect_from_plan  # noqa: E402
from engine.types import Outcome  # noqa: E402

CASES = ROOT / "corpus" / "cases"
RESULTS = ROOT / "results" / "corpus.json"
README = ROOT / "corpus" / "README.md"
SCHEMA = json.loads((ROOT / "engine" / "fixtures_aws_schema_subset.json").read_text())
NOW = datetime(2026, 11, 25, 12, tzinfo=timezone.utc)
REPEATS = 5
CAUSES = ("bad-data", "lookup-gap", "noise", "rule")
# Types whose live backup lookup exists (Boto3Estate.backup_for); types that carry neither tags nor an ARN.
BACKUP_TYPES = frozenset({"aws_s3_bucket", "aws_dynamodb_table"})
UNTAGGABLE = frozenset({"aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket_policy"})
TABLE_START = "<!-- corpus-table:start -->"
TABLE_END = "<!-- corpus-table:end -->"
TIMING_START = "<!-- corpus-timing:start -->"
TIMING_END = "<!-- corpus-timing:end -->"


class ScriptedModel:
    """Returns the careful reader's claim; the reader's code still has to ground it in the ticket."""

    def __init__(self, claim: dict[str, Any]):
        self.reply = json.dumps({"claim": claim})

    def complete(self, prompt: str) -> str:
        return self.reply


def _load(case: Path, file: str) -> Any:
    return json.loads((case / file).read_text())


def _classify(reason_rule: str, detail: str, changes: dict, estate: dict) -> str:
    """Cause of one decisive reason. Details are code-derived strings from engine.comparator."""
    if reason_rule == "R7" and ":" in detail:
        lookup, _, address = detail.split(": ", 1)[-1].partition(":")
        change = changes.get(address)
        rtype = change.type if change else None
        if lookup == "capacity":
            if rtype in UNTAGGABLE or rtype not in TAGGING_TYPE_FILTER:
                return "lookup-gap"
            return "bad-data"
        if lookup == "backup":
            return "lookup-gap" if rtype not in BACKUP_TYPES else "bad-data"
        if lookup == "dependents" and rtype in UNTAGGABLE:
            return "lookup-gap"  # no ARN to look dependents up by
        if lookup == "live_tags" and rtype in UNTAGGABLE:
            return "lookup-gap"  # no ARN and no tags to compare with the plan
        return "bad-data"
    if reason_rule == "R3" and (detail.startswith("env of ") or detail.startswith("group of ")):
        address = detail.split(" of ", 1)[1].rsplit(" not claimed", 1)[0]
        change = changes.get(address)
        missing_tag = change is not None and (change.env is None if detail.startswith("env") else change.group is None)
        if missing_tag:
            return "lookup-gap" if change.type in UNTAGGABLE else "bad-data"
        return "rule"
    if reason_rule == "R3" and detail.startswith("derived attribute lacks identical tags change"):
        return "noise"  # tags_all moved without tags: provider default_tags, never the ticket's edit
    return "rule"


def _needs_two_reason(rule: str, detail: str) -> bool:
    """R6 reasons that ask for a second approver (NEEDS-TWO), as opposed to R6 reasons that refuse."""
    return rule == "R6" and (detail.startswith(("two-person attribute", "protected tag key"))
                             or detail.endswith("read-back, denied in every key"))


def _cause(verdict, effect, estate: dict) -> tuple[str | None, list[str]]:
    """Primary cause from the reasons that decide the outcome; `causes` keeps every refusing reason's
    cause (for UNKNOWN that includes the R3 and value problems that would refuse it anyway)."""
    if verdict.outcome not in (Outcome.REFUSE, Outcome.UNKNOWN):
        return None, []
    changes = {c.address: c for c in effect.changes}
    refusing = [r for r in verdict.reasons if not _needs_two_reason(r.rule, r.detail)]
    if verdict.outcome is Outcome.UNKNOWN:
        decisive = [r for r in refusing if r.rule in ("R1", "R2", "R7", "R9", "R10")]
    else:
        decisive = refusing
    order = lambda found: sorted(found, key=CAUSES.index)  # noqa: E731
    primary = order({_classify(r.rule, r.detail, changes, estate) for r in decisive}) or ["rule"]
    every = order({_classify(r.rule, r.detail, changes, estate) for r in refusing} | {primary[0]})
    return primary[0], every


def run_case(case: Path) -> dict[str, Any]:
    meta, ticket, estate = _load(case, "case.json"), _load(case, "ticket.json"), _load(case, "estate.json")
    row: dict[str, Any] = {
        "id": case.name, "source": meta["source"]["url"], "label": meta["label"],
        "overreach": meta.get("overreach"), "injected_estate_condition": meta.get("injected_estate_condition") is True,
        "expected": meta["expected"]["outcome"],
    }
    read = read_claim_result(ticket["title"], ticket["body"], ScriptedModel(ticket["claim"]))
    row["reader"] = read.outcome
    if read.outcome != "accepted":  # no claim: nothing can pass (fail closed)
        row.update(outcome=Outcome.UNKNOWN.value, signatures=[], reasons=[], cause="rule", causes=["rule"],
                   changes=0, seconds=0.0)
        return row
    claim = replace(read.claim, confirmed_by_author=True)  # the author's one-click confirmation
    raw = (case / "plan.json").read_bytes()
    plan = json.loads(raw)
    times = []
    for _ in range(REPEATS):
        start = time.perf_counter()
        effect = effect_from_plan(plan, raw, SCHEMA, claim)
        lookups = run_mandatory(effect, CorpusEstate(estate), claim=claim, now=NOW)
        verdict = decide(claim, effect, lookups, (), 0, now=NOW)
        times.append(time.perf_counter() - start)
    cause, causes = _cause(verdict, effect, estate)
    row.update(
        outcome=verdict.outcome.value,
        signatures=sorted(s.value for s in verdict.signatures),
        reasons=[f"{r.rule} {r.detail}" for r in verdict.reasons],
        cause=cause, causes=causes, changes=len(effect.changes),
        seconds=round(statistics.median(times), 6),
    )
    return row


def run_all() -> dict[str, Any]:
    names = sorted(p.name for p in CASES.iterdir() if (p / "case.json").exists())
    rows = [run_case(CASES / n) for n in names]
    legit = [r for r in rows if r["label"] == "legitimate"]
    over = [r for r in rows if r["label"] == "overreach"]
    refused = lambda r: r["outcome"] in ("REFUSE", "UNKNOWN")  # noqa: E731
    false_refusals = sorted(r["id"] for r in legit if refused(r))
    injected = sorted(r["id"] for r in rows if r["injected_estate_condition"])
    clean = [r for r in legit if not r["injected_estate_condition"]]
    outcomes: dict[str, int] = {}
    for r in rows:
        outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
    by_cause = {c: sum(1 for r in legit if refused(r) and r["cause"] == c) for c in CAUSES}
    secondary = {c: {o: sum(1 for r in legit if refused(r) and r["cause"] == c and o in r["causes"])
                     for o in CAUSES if o != c} for c in CAUSES}
    secondary = {c: {o: n for o, n in others.items() if n} for c, others in secondary.items()
                 if any(others.values())}
    seconds = [r["seconds"] for r in rows]
    summary = {
        "cases": len(rows), "legitimate": len(legit), "overreach": len(over),
        "outcomes": dict(sorted(outcomes.items())),
        "legitimate_outcomes": {o: sum(1 for r in legit if r["outcome"] == o) for o in sorted(outcomes)},
        "false_refusals": false_refusals,
        "false_refusal_rate": round(len(false_refusals) / len(legit), 4),
        "injected_estate_conditions": injected,
        "false_refusal_rate_without_injected_estate_conditions": round(
            sum(1 for r in clean if refused(r)) / len(clean), 4) if clean else 0.0,
        "false_refusals_by_cause": by_cause,
        "false_refusals_secondary": secondary,
        "needs_two_on_legitimate": sorted(r["id"] for r in legit if r["outcome"] == "NEEDS-TWO"),
        "unknown_share": round(outcomes.get("UNKNOWN", 0) / len(rows), 4),
        "overreach_refused": sorted(r["id"] for r in over if refused(r)),
        "overreach_not_refused": sorted(r["id"] for r in over if not refused(r)),
        "matches_expected": all(r["outcome"] == r["expected"] for r in rows),
    }
    timing = {
        "engine_seconds_per_case": {
            "median": round(statistics.median(seconds), 6), "max": round(max(seconds), 6),
            "total": round(sum(seconds), 6),
        },
        "note": "engine only (effect, lookups over the in-memory estate, verdict); excludes live AWS lookups and the model call",
    }
    return {
        "corpus": "modelled on real public pull requests; offline; synthetic estate; not real changes",
        "summary": summary, "timing": timing, "cases": rows,
    }


def strip_timing(result: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in result.items() if k != "timing"}
    out["cases"] = [{k: v for k, v in r.items() if k != "seconds"} for r in result["cases"]]
    return out


def render_table(result: dict[str, Any]) -> str:
    s, t = result["summary"], result["timing"]["engine_seconds_per_case"]
    lines = [
        TABLE_START,
        "| Measure | Value |", "|---|---|",
        f"| Cases | {s['cases']} ({s['legitimate']} legitimate, {s['overreach']} overreach) |",
        "| Outcomes, all cases | " + ", ".join(f"{k} {v}" for k, v in s["outcomes"].items()) + " |",
        "| Outcomes, legitimate cases | " + ", ".join(f"{k} {v}" for k, v in s["legitimate_outcomes"].items()) + " |",
        f"| False refusals (legitimate refused or UNKNOWN) | {len(s['false_refusals'])} of {s['legitimate']} "
        f"({s['false_refusal_rate']:.1%}) |",
        "| False refusal rate without injected estate conditions ("
        + ", ".join(i.split("-", 1)[0] for i in s["injected_estate_conditions"])
        + f") | {s['false_refusal_rate_without_injected_estate_conditions']:.1%} |",
        "| False refusals by primary cause | " + ", ".join(
            f"{k} {v}" + (" (of which " + ", ".join(f"{n} also {o}" for o, n in s["false_refusals_secondary"][k].items()) + ")"
                          if k in s["false_refusals_secondary"] else "")
            for k, v in s["false_refusals_by_cause"].items()) + " |",
        f"| NEEDS-TWO on legitimate cases | {len(s['needs_two_on_legitimate'])} |",
        f"| UNKNOWN share, all cases | {s['unknown_share']:.1%} |",
        f"| Overreach cases refused | {len(s['overreach_refused'])} of {s['overreach']} |",
        "",
        "| Case | Pull request | Label | Expected | Outcome | Signatures | Cause |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in result["cases"]:
        label = r["label"] + (f" ({r['overreach']})" if r["overreach"] else "") + (" (injected estate condition)" if r["injected_estate_condition"] else "")
        lines.append(f"| [{r['id']}](cases/{r['id']}/) | {r['source']} | {label} | {r['expected']} | {r['outcome']} | "
                     f"{', '.join(r['signatures']) or '-'} | {r['cause'] or '-'} |")
    lines.append(TABLE_END)
    return "\n".join(lines)


def render_timing(result: dict[str, Any]) -> str:
    t = result["timing"]["engine_seconds_per_case"]
    return "\n".join([
        TIMING_START,
        f"Added seconds: engine only (effect, lookups over the in-memory estate, verdict), median of {REPEATS} runs per "
        f"case. Last run: median {t['median']:.4f} s, max {t['max']:.4f} s per case, {t['total']:.3f} s for all cases. "
        "This varies by machine. Live lookups add AWS API latency and the claim reader adds one model call; "
        "this offline run measures neither.",
        TIMING_END,
    ])


def _splice(text: str, start: str, end: str, block: str) -> str:
    if start in text:
        head, rest = text.split(start, 1)
        return head + block + rest.split(end, 1)[1]
    return text.rstrip("\n") + "\n\n" + block + "\n"


def _table_block(text: str) -> str | None:
    if TABLE_START not in text or TABLE_END not in text:
        return None
    return TABLE_START + text.split(TABLE_START, 1)[1].split(TABLE_END, 1)[0] + TABLE_END


def main(argv: list[str] | None = None, *, results_path: Path = RESULTS, readme_path: Path = README) -> int:
    parser = argparse.ArgumentParser(
        prog="corpus/run.py",
        description="Run the modelled corpus offline. Without options it prints the summary and writes nothing.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true",
                      help="write results/corpus.json and the tables in corpus/README.md")
    mode.add_argument("--check", action="store_true",
                      help="write nothing; exit 1 if the committed results or README table differ from a fresh run")
    args = parser.parse_args(argv)
    result = run_all()
    s = result["summary"]
    print(json.dumps({k: s[k] for k in ("cases", "outcomes", "false_refusal_rate", "false_refusals_by_cause",
                                        "unknown_share", "overreach_not_refused", "matches_expected")}))
    ok = s["matches_expected"] and not s["overreach_not_refused"]
    if args.check:
        try:
            committed = json.loads(results_path.read_text())
            readme_text = readme_path.read_text()
        except (OSError, ValueError):
            print("drift: results or README unreadable", file=sys.stderr)
            return 1
        drift = []
        if strip_timing(committed) != strip_timing(result):
            drift.append(str(results_path))
        if _table_block(readme_text) != render_table(result):
            drift.append(str(readme_path))
        if drift:
            print("drift: " + ", ".join(drift) + " (run with --write)", file=sys.stderr)
            return 1
        return 0 if ok else 1
    if args.write:
        results_path.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
        text = readme_path.read_text()
        text = _splice(text, TABLE_START, TABLE_END, render_table(result))
        text = _splice(text, TIMING_START, TIMING_END, render_timing(result))
        readme_path.write_text(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
