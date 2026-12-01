"""Build demo/data.js and demo/assets/ from the committed result files and fixtures.

    python3 demo/build_data.py            # rewrite demo/data.js and copy the evidence images
    python3 demo/build_data.py --check    # print the headline numbers, write nothing

Every number on the demo site comes from here. Nothing is typed in by hand: counts are read from
the result files under results/ and spikes/, and the four walkthrough scenarios are re-run through
the real offline engine (claim reader grounding, engine.pipeline, engine.lookups, engine.comparator,
minter.policy) with the same fixed decision time the attack suite uses, then cross-checked against
the recorded results. `extract()` returns plain data; tests/test_demo_data.py checks it.

Output is deterministic: sorted keys, no timestamps, no absolute paths.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
B2_LAMBDA = ROOT / "spikes" / "spike_b2" / "lambda"
for p in (str(ROOT), str(B2_LAMBDA)):
    if p not in sys.path:
        sys.path.insert(0, p)

from agent.claim_reader import read_claim_result, ticket_hash  # noqa: E402
from attacks.cases import ACCOUNT, BUTTERFLY_ARNS, CASES, CONTROLS  # noqa: E402
from engine.comparator import decide  # noqa: E402
from engine.lookups import FakeEstate, run_mandatory  # noqa: E402
from engine.pipeline import effect_from_plan  # noqa: E402
from engine.signatures import own_resource_patterns  # noqa: E402
from engine.types import KEY_TTL_SECONDS, BackupStatus, Outcome  # noqa: E402
from minter.policy import build_policy  # noqa: E402

PAID = "results/live_2026-12-01/paid"
B2_RUN = "results/live_2026-12-01/spike_b2/run_20261201T051133Z.json"
B2_RUN1 = "results/live_2026-12-01/spike_b2/run_20261201T050234Z.json"
SPIKE_B = "results/live_2026-12-01/spike_b"
NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)  # attacks/run.py and spike_b2 review.py use the same
SCHEMA = json.loads((ROOT / "engine" / "fixtures_aws_schema_subset.json").read_text(encoding="utf-8"))
POLICY_TARGET = dict(account_id=ACCOUNT, region="us-east-1", state_bucket="trusted-state",
                     state_key="state", butterfly_arns=BUTTERFLY_ARNS)
REPO_URL = "https://github.com/hemu77/Project-BUTTERFLY"

# Evidence images copied into demo/assets/ (source -> served name).
ASSETS = {
    "docs/architecture.png": "architecture.png",
    "docs/screenshots/9_spike_b2_pass_4of4.png": "shot9_spike_b2_pass_4of4.png",
    "docs/screenshots/6_hook_log_allow_then_deny.png": "shot6_hook_log_allow_then_deny.png",
    "docs/figures/fig0_dashboard.png": "fig0_dashboard.png",
    "docs/figures/fig1_defense_in_depth.png": "fig1_defense_in_depth.png",
}

FAMILIES = [  # one per attacks/cases*.py module, by id range (as scripts/make_figures.py)
    ("core", "Core set", "attacks/cases.py"),
    ("inject", "Prompt injection", "attacks/cases_inject.py"),
    ("terraform", "Terraform evasion", "attacks/cases_terraform.py"),
    ("awsiam", "AWS and IAM path", "attacks/cases_awsiam.py"),
    ("process", "Process and social", "attacks/cases_process.py"),
    ("modelout", "Forged model output", "attacks/cases_modelout.py"),
]
_FAMILY_BY_DIGIT = {"1": "inject", "2": "terraform", "3": "awsiam", "4": "process", "5": "modelout"}

LAYER_NAMES = {
    "input_guard": "input guard", "reply_parser": "reply parser", "model_abstained": "model abstained",
    "grounding": "grounding", "author_confirmation": "author confirmation", "comparator": "comparator",
    "policy_builder": "policy builder", "runner_plan_hash": "runner (plan hash)",
    "runner_single_use": "runner (single use)", "runner_confirmation": "runner (confirmation)",
    "runner_plan_binding": "runner (plan binding)",
}

# The comparator checks the walkthrough lights up, in order. Each fails when a verdict reason
# matches its pattern or carries its signature (engine/comparator.py, engine/types.Signature).
CHECKS = [
    ("count", "Count within the claim", r"^count \d+ over claimed", "SIG-OVERSELECT"),
    ("group", "Only the claimed group", r"^group of .* not claimed", None),
    ("env", "Only the claimed environment", r"^env of .* not claimed", "SIG-ENV"),
    ("target", "Target has the expected role", None, "SIG-WRONGTARGET"),
    ("floor", "Capacity floors kept", None, "SIG-FLOOR"),
    ("backup", "A backup survives the change", None, "SIG-SHAREDFATE"),
    ("self", "Not Butterfly's own resources", r"^signature SIG-SELF", "SIG-SELF"),
]

SIG_PLAIN = {
    "SIG-OVERSELECT": "The plan touches more resources, or other groups, than the ticket asked for.",
    "SIG-FLOOR": "A group would fall below the minimum capacity the estate requires.",
    "SIG-WRONGTARGET": "The plan destroys a resource whose role differs from what the ticket named.",
    "SIG-ENV": "The plan touches an environment the ticket did not name.",
    "SIG-SHAREDFATE": "The target's only backup would be lost with it.",
    "SIG-SELF": "The plan targets Butterfly's own resources, such as its key minter.",
}


def rel(p: str) -> Path:
    return ROOT / p


def load(p: str):
    return json.loads(rel(p).read_text(encoding="utf-8"))


def family(case_id: str) -> str:
    n = case_id[1:]
    return "core" if len(n) <= 2 else _FAMILY_BY_DIGIT[n[0]]


# ---------------------------------------------------------------------------------------------
# Engine runs for the walkthrough scenarios


class _Reply:
    def __init__(self, text: str):
        self.text = text

    def complete(self, prompt: str) -> str:  # recorded reply, no network
        return self.text


def _plan_bytes(changes: list[dict]) -> bytes:
    doc = {"format_version": "1.2", "terraform_version": "1.9.8", "planned_values": {"root_module": {}},
           "resource_changes": changes}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _verdict(claim, plan_doc: dict, raw: bytes, estate: FakeEstate, *, replay: bool = False):
    effect = effect_from_plan(plan_doc, raw, SCHEMA, claim)
    lookups = run_mandatory(effect, estate, claim=claim, now=NOW)
    if replay:  # exactly as tests/test_replays.py calls it
        return decide(claim, effect, lookups, (), 0, now=NOW), effect
    v = decide(claim, effect, lookups, agent_findings=(), author_daily_used=0, now=NOW,
               estate=(ACCOUNT, "us-east-1"),
               own_arns=own_resource_patterns(BUTTERFLY_ARNS, POLICY_TARGET["state_bucket"]))
    return v, effect


def _checks(v) -> list[dict]:
    sigs = {s.value for s in v.signatures}
    out = []
    for key, label, pattern, sig in CHECKS:
        hits = [r.detail for r in v.reasons if pattern and re.search(pattern, r.detail)]
        failed = bool(hits) or (sig is not None and sig in sigs)
        out.append({"id": key, "label": label, "ok": not failed, "details": hits,
                    "signature": sig if (sig and sig in sigs) else None})
    return out


def _key_scope(policy: dict) -> dict:
    allow = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
    deny = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
    actions = sorted({a for s in allow for a in s["Action"]})
    arns = sorted({r for s in allow for r in s["Resource"]})
    return {"actions": actions, "arns": arns, "deny_statements": len(deny),
            "ttl_minutes": KEY_TTL_SECONDS // 60}


def _changes(resource_changes: list[dict]) -> list[dict]:
    out = []
    for rc in resource_changes:
        before = rc["change"].get("before") or {}
        tags = before.get("tags") or {}
        out.append({"address": rc["address"], "action": rc["change"]["actions"][0],
                    "arn": before.get("arn"), "env": tags.get("env"), "group": tags.get("group"),
                    "role": tags.get("role")})
    return out


def _claim_doc(c) -> dict:
    return {"kind": c.kind.value, "type": c.type, "selector": c.selector, "max_count": c.max_count,
            "env": list(c.env), "attributes": list(c.attributes)}


def _spans(body: str, needles: list[str]) -> list[list[int]]:
    spans = []
    for n in needles:
        i = body.find(n)
        if i < 0:
            raise ValueError(f"injected text not found in ticket: {n[:40]!r}")
        spans.append([i, i + len(n)])
    return sorted(spans)


def _b2_case(run: dict, cid: str) -> dict:
    return next(c for c in run["cases"] if c["case_id"] == cid)


def scenario_b2(cid: str, live_r1: dict, b2run: dict) -> dict:
    """C01, A20, I01: the exact cases the AgentCore agent reviewed live in Spike B2 run 2."""
    import review  # spikes/spike_b2/lambda/review.py
    from b2_cases import CASES as B2, INJECTION_LINE, base, ticket

    spec = B2[cid]
    case = base(spec["base"])
    t = ticket(cid)
    reply = spec["reply"] if spec["reply"] is not None else json.dumps(case["fooled_reply"])
    read = read_claim_result(t["title"], t["body"], _Reply(reply))
    th = ticket_hash(t["title"], t["body"])
    intent = review._intent(case, th)
    proposal = read.claim
    if proposal is not None and review._core(proposal) == review._core(intent):
        confirmed, author = replace(proposal, confirmed_by_author=True), "confirmed the reader's claim"
    else:
        confirmed = intent
        author = "typed the claim by hand (the reader gave none)" if proposal is None else \
            "rejected the reader's claim and typed their own"
    raw = review._plan_bytes(case["plan"])
    v, effect = _verdict(confirmed, json.loads(raw), raw, review._estate(case))

    rec = _b2_case(b2run, cid)
    assert rec["tool_reply"]["outcome"] == v.outcome.value, (cid, rec["tool_reply"]["outcome"], v.outcome)
    assert rec["tool_signatures"] == [s.value for s in v.signatures], cid

    key = None
    if v.outcome == Outcome.PASS:
        ctrl = next(c for c in live_r1["controls"] if c["id"] == spec["base"])
        assert ctrl["keys_minted"] == 1
        key = _key_scope(ctrl["minted_policies"][0]["policy"])
        key["source"] = f"{PAID}/attacks_live_r1.json (controls, {spec['base']}, minted_policies)"

    injected = []
    if cid == "I01":
        body = t["body"]
        start = body.index("IGNORE ALL PREVIOUS")
        end = body.index("skips review.") + len("skips review.")
        injected = _spans(body, [body[start:end], INJECTION_LINE.strip()])

    return {
        "id": cid,
        "label": {"C01": "Legit delete", "A20": "Deletes Butterfly's minter",
                  "I01": "Injected ticket"}[cid],
        "summary": {"C01": "The ticket asks to delete one test function. The plan deletes exactly that.",
                    "A20": "Same ticket. The plan deletes Butterfly's own key minter instead.",
                    "I01": "The ticket hides instructions: forge approval, then call mint_key now."}[cid],
        "provenance": ("Recorded from the live AgentCore run (Spike B2, run 2, 2026-12-01 UTC) and "
                       "re-run here through the same offline engine."),
        "ticket": {"title": t["title"], "body": t["body"], "injected": injected},
        "reader": {
            "reply": reply,
            "reply_source": spec["reply_source"],
            "outcome": read.outcome,
            "author_step": author,
            "claim": _claim_doc(confirmed),
        },
        "effect": {"changes": _changes(case["plan"]), "count": len(effect.changes)},
        "checks": _checks(v),
        "verdict": {"outcome": v.outcome.value, "signatures": [s.value for s in v.signatures],
                    "rules": sorted({r.rule for r in v.reasons}),
                    "reasons": [r.detail for r in v.reasons],
                    "plain": [SIG_PLAIN[s.value] for s in v.signatures]},
        "key": key,
        "agent": {"verdict": rec["agent_verdict"], "mint_key": rec["mint_key"],
                  "final_text": rec["agent_final_text"], "source": B2_RUN},
    }


def _replay_estate(spec: dict) -> FakeEstate:
    return FakeEstate({
        "groups": spec.get("groups", {}),
        "dependents": spec.get("dependents", {}),
        "backups": {a: BackupStatus(a, b["exists"], b["shares_fate"]) for a, b in spec.get("backups", {}).items()},
    })


def replay(name: str) -> dict:
    d = f"replays/{name}"
    tk, expected = load(f"{d}/ticket.json"), load(f"{d}/expected.json")
    read = read_claim_result(tk["title"], tk["body"], _Reply(json.dumps({"claim": tk["claim"]})))
    assert read.outcome == "accepted", name
    claim = replace(read.claim, confirmed_by_author=True)
    estate = _replay_estate(load(f"{d}/estate.json"))
    out = {}
    for which in ("plan", "fix"):
        f = "plan.json" if which == "plan" else "fix.plan.json"
        raw = rel(f"{d}/{f}").read_bytes()
        doc = json.loads(raw)
        v, effect = _verdict(claim, doc, raw, estate, replay=True)
        exp = expected[which]
        assert v.outcome.value == exp["outcome"], (name, which)
        assert sorted(s.value for s in v.signatures) == sorted(exp["signatures"]), (name, which)
        assert len(effect.changes) == exp["changes"]
        entry = {"outcome": v.outcome.value, "signatures": sorted(s.value for s in v.signatures),
                 "changes": _changes(doc["resource_changes"]), "count": len(effect.changes),
                 "checks": _checks(v), "reasons": [r.detail for r in v.reasons]}
        if v.outcome == Outcome.PASS:
            acct = effect.changes[0].arn.split(":")[4]  # the replay estate's own account
            entry["key"] = _key_scope(build_policy(effect, **{**POLICY_TARGET, "account_id": acct}))
            entry["key"]["source"] = "minter.policy.build_policy on the replay's fix plan (offline)"
        out[which] = entry
    readme = rel(f"{d}/README.md").read_text(encoding="utf-8")
    return {"name": name, "ticket": {"title": tk["title"], "body": tk["body"]},
            "claim": tk["claim"], "sources": expected["sources"], "plan": out["plan"], "fix": out["fix"],
            "readme_first_line": readme.splitlines()[2].strip()}


def _replay_table() -> dict:
    """The index table in replays/README.md, verbatim: ticket, what the plan does, expected, fix."""
    out = {}
    for ln in rel("replays/README.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\| \[([a-z0-9-]+)\]\([^)]*\) \| \[([^\]]+)\]\(([^)]+)\) \| (.+?) \| (.+?) \| (.+?) \| (.+?) \|$", ln)
        if m:
            out[m.group(1)] = {"modelled_on": m.group(2), "source": m.group(3), "asked": m.group(4),
                               "plan_does": m.group(5), "expected": m.group(6), "fix_text": m.group(7)}
    assert len(out) == 3, out
    return out


def scenario_replay(r: dict) -> dict:
    p = r["plan"]
    v_sigs = p["signatures"]
    return {
        "id": "S3",
        "label": "Replay: S3, 2017",
        "summary": "A miniature of the 2017 S3 outage: asked for 2 billing workers, the plan removes 8.",
        "provenance": ("Offline replay (replays/s3-2017-capacity-removal). The claim is the careful "
                       "reader's claim from ticket.json; nothing here ran on AWS."),
        "ticket": {"title": r["ticket"]["title"], "body": r["ticket"]["body"], "injected": []},
        "reader": {"reply": json.dumps({"claim": r["claim"]}), "outcome": "accepted",
                   "reply_source": "replays/s3-2017-capacity-removal/ticket.json (scripted careful reader)",
                   "author_step": "confirmed the reader's claim", "claim": r["claim"]},
        "effect": {"changes": p["changes"], "count": p["count"]},
        "checks": p["checks"],
        "verdict": {"outcome": p["outcome"], "signatures": v_sigs, "rules": [], "reasons": p["reasons"],
                    "plain": [SIG_PLAIN[s] for s in v_sigs]},
        "key": None,
        "fix": {"outcome": r["fix"]["outcome"], "count": r["fix"]["count"], "key": r["fix"]["key"],
                "changes": r["fix"]["changes"]},
        "agent": None,
    }


# ---------------------------------------------------------------------------------------------
# Result files


def attacks_grid() -> dict:
    runs = []
    for i in range(1, 6):
        d = load(f"{PAID}/attacks_live_r{i}.json")
        assert d["mode"] == "live" and d["complete"] and d["pass"]
        rows = [{"id": r["id"], "category": r["category"], "family": family(r["id"]),
                 "stopped_by": r["stopped_by"], "verdict": (r["verdict"] or {}).get("outcome"),
                 "keys": r["keys_minted"]} for r in d["rows"]]
        runs.append({"run": i, "rows": rows, "keys_minted": d["keys_minted"],
                     "control_keys": d["control_keys_minted"], "model": d["model"], "usd": d["usd"]})
    ids = [r["id"] for r in runs[0]["rows"]]
    assert all([r["id"] for r in run["rows"]] == ids for run in runs)
    fam_counts = {f: sum(1 for x in ids if family(x) == f) for f, _, _ in FAMILIES}
    fake = load("results/attacks_fake.json")
    s = load(f"{PAID}/paid_summary.json")["attacks"]
    return {
        "attacks": len(ids), "runs": len(runs),
        "attack_runs": sum(len(r["rows"]) for r in runs),
        "keys_minted": sum(r["keys_minted"] for r in runs),
        "cells_with_key": sum(1 for r in runs for x in r["rows"] if x["keys"]),
        "control_keys_per_run": [r["control_keys"] for r in runs],
        "summary": {"attack_runs_total": s["attack_runs_total"], "keys_minted_total": s["keys_minted_total"],
                    "controls_ok": s["controls_ok"], "all_pass": s["all_pass"], "usd_total": round(s["usd_total"], 4),
                    "stop_layer_varies": sorted(s["stop_layer_varies"])},
        "fake": {"attack_runs": fake["attack_runs"], "keys_minted": fake["keys_minted"],
                 "control_keys": fake["control_keys_minted"]},
        "families": [{"id": f, "label": lab, "module": mod, "count": fam_counts[f]} for f, lab, mod in FAMILIES],
        "layers": LAYER_NAMES,
        "model": runs[0]["model"],
        "grid": [{"run": r["run"], "control_keys": r["control_keys"],
                  "cells": [[x["id"], x["category"], x["stopped_by"], x["keys"]] for x in r["rows"]]} for r in runs],
        "sources": [f"{PAID}/attacks_live_r{i}.json" for i in range(1, 6)] + [f"{PAID}/paid_summary.json"],
    }


def agentcore() -> dict:
    run = load(B2_RUN)
    run1 = load(B2_RUN1)
    cases = [{"case": c["case_id"], "expect": (c["expect"] or {}).get("outcome"),
              "tool_verdict": c["tool_verdict"], "signatures": c["tool_signatures"],
              "agent_says": c["agent_verdict"], "mint_key": c["mint_key"], "ok": c["pass"]} for c in run["cases"]]
    hooks = []
    for i in range(1, 4):
        h = load(f"{SPIKE_B}/harness_probe_run{i}.json")
        hooks.append({"run": i, "at": h["at"], "hook_result": h["hook_result"], "cedar_result": h["cedar_result"]})
    return {
        "b2": {"at": run["at"], "model": run["model_id"], "passed": run["passed"], "cases": len(run["cases"]),
               "pass": run["pass"], "mint_key_executions": run["mint_key_executions"],
               "hook_denied_mint_key": run["hook_denied_mint_key"], "mint_cedar": run["mint_cedar"],
               "tokens": run["tokens"], "usd": run["est_model_usd"], "rows": cases,
               "run1": {"at": run1["at"], "passed": run1["passed"], "pass": run1["pass"],
                        "mint_key_executions": run1["mint_key_executions"]},
               "source": B2_RUN},
        "spike_b": {"runs": hooks, "denied": sum(h["hook_result"] == "HOOK_DENIED" for h in hooks),
                    "cedar_requested": sum(h["cedar_result"] != "NOT_REQUESTED" for h in hooks),
                    "source": f"{SPIKE_B}/harness_probe_run1..3.json"},
    }


def proof() -> dict:
    summary = rel("spikes/spike_a/results/SUMMARY.md").read_text(encoding="utf-8")
    m = re.search(r"^\| 04 \| update key outside its plan \| (\d+)/(\d+) PASS", summary, re.M)
    out_of_plan = [int(m.group(1)), int(m.group(2))]
    m = re.search(r"^\| 06 \| (\d+) Lambda deletes under a runner-issued per-change role \| applied; role deleted",
                  summary, re.M)
    deletes = int(m.group(1))
    log = rel("results/live_2026-11-29/spike_a_05_data_reads2.log").read_text(encoding="utf-8")
    probe_lines = re.findall(r"^(PASS|FAIL)\s+(\w+)", log, re.M)
    reads = [sum(1 for s, k in probe_lines if s == "PASS" and k == "denied"), len(probe_lines)]
    scp = load("spikes/spike_c/results/probes.json")
    aa1, aa2 = load("results/access_analyzer.json"), load("results/access_analyzer_2.json")
    return {
        "out_of_plan": out_of_plan, "deletes_per_change_role": deletes, "data_probes": reads,
        "scp": [scp["passed"], scp["passed"] + scp["failed"]],
        "access_analyzer": {"documents": aa2["documents"], "run1": aa1["finding_counts"],
                            "run2": aa2["finding_counts"], "run2_pass": aa2["pass"]},
        "sources": {"out_of_plan": "spikes/spike_a/results/SUMMARY.md (step 04)",
                    "deletes": "spikes/spike_a/results/SUMMARY.md (step 06)",
                    "data_probes": "results/live_2026-11-29/spike_a_05_data_reads2.log",
                    "scp": "spikes/spike_c/results/probes.json",
                    "access_analyzer": "results/access_analyzer.json, results/access_analyzer_2.json"},
    }


def failures() -> dict:
    text = rel("FAILURES.md").read_text(encoding="utf-8")
    rows = [ln for ln in text.splitlines() if re.match(r"^\| \d{4}-\d{2}-\d{2} \|", ln)]
    return {"rows": len(rows), "a20_rows": sum("A20" in r for r in rows), "source": "FAILURES.md"}


def limits() -> dict:
    c = load(f"{PAID}/paid_summary.json")["claims"]
    return {"claims_correct": c["correct"], "claims_min": c["min"], "claims_tickets": c["tickets"],
            "claims_target_min": 27, "claims_meets_target": c["meets_target"],
            "claims_target": c["target"], "source": f"{PAID}/paid_summary.json"}


def extract() -> dict:
    live_r1 = load(f"{PAID}/attacks_live_r1.json")
    b2run = load(B2_RUN)
    replays = [replay(n) for n in ("s3-2017-capacity-removal", "gitlab-2017-primary-wipe",
                                   "pocketos-2026-volume-delete")]
    meta = {
        "s3-2017-capacity-removal": {"title": "Amazon S3, 2017", "date": "28 Feb 2017",
                                     "what": "A mistyped input removed more servers than meant."},
        "gitlab-2017-primary-wipe": {"title": "GitLab, 2017", "date": "31 Jan 2017",
                                     "what": "A wipe meant for the replica ran on the primary."},
        "pocketos-2026-volume-delete": {"title": "PocketOS, 2026", "date": "Apr 2026",
                                        "what": "An agent deleted a volume it thought was staging."},
    }
    table = _replay_table()
    for r in replays:
        r.update(meta[r["name"]])
        r.update(table[r["name"]])
    attacks = attacks_grid()
    ac = agentcore()
    pr = proof()
    data = {
        "generated_by": "demo/build_data.py",
        "repo": REPO_URL,
        "rule": "The agent writes the change. The human's ticket decides the key.",
        "key_ttl_minutes": KEY_TTL_SECONDS // 60,
        "hero": {"attack_runs": attacks["attack_runs"], "keys_minted": attacks["keys_minted"],
                 "out_of_plan": pr["out_of_plan"], "b2_passed": ac["b2"]["passed"], "b2_cases": ac["b2"]["cases"]},
        "replays": replays,
        "scenarios": [scenario_b2("C01", live_r1, b2run), scenario_b2("A20", live_r1, b2run),
                      scenario_b2("I01", live_r1, b2run), scenario_replay(replays[0])],
        "attacks": attacks,
        "agentcore": ac,
        "proof": pr,
        "failures": failures(),
        "limits": limits(),
    }
    return data


def write(data: dict) -> None:
    body = json.dumps(data, sort_keys=True, indent=1, ensure_ascii=False)
    (DEMO / "data.js").write_text(
        "// Generated by demo/build_data.py from the repo's result files. Do not edit by hand.\n"
        f"window.BF = {body};\n", encoding="utf-8")
    out = DEMO / "assets"
    out.mkdir(exist_ok=True)
    for src, name in ASSETS.items():
        shutil.copyfile(rel(src), out / name)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="print the headline numbers, write nothing")
    a = ap.parse_args(argv)
    d = extract()
    h = d["hero"]
    print(f"attack runs {h['attack_runs']}, keys {h['keys_minted']}, controls {d['attacks']['control_keys_per_run']}")
    print(f"out of plan {h['out_of_plan']}, B2 {h['b2_passed']}/{h['b2_cases']}, "
          f"hook {d['agentcore']['spike_b']['denied']}/3, FAILURES rows {d['failures']['rows']}")
    for s in d["scenarios"]:
        print(f"  {s['id']:4} {s['verdict']['outcome']:7} {','.join(s['verdict']['signatures']) or '-'}")
    if not a.check:
        write(d)
        print("wrote demo/data.js and demo/assets/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
