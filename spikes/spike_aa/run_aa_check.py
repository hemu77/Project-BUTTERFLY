#!/usr/bin/env python3
"""Spike AA: does IAM Access Analyzer's formal check (minter/formal_check.py) pass the honest minted
policy and refuse widened ones? Three policies, every check run on each (no early stop), so the
record shows all of them:

  honest-C01            the session policy the trusted runner minted for attack control C01
                        (results/access_analyzer_2.json, id attack:C01; the builder reproduces it).
                        Expect every check PASS: a key would be minted.
  widened-lambda-star   C01 plus Allow lambda:* on "*". Expect CheckNoNewAccess FAIL: no key.
  passrole-no-iam-deny  C01 with its Deny iam:* removed and Allow iam:PassRole on one role. Expect
                        CheckNoNewAccess FAIL and CheckAccessNotGranted:iam FAIL: no key. (With the
                        Deny iam:* kept, PassRole is not granted and the check rightly says PASS.)

The policies use C01's placeholder account 123456789012; custom policy checks analyse the documents
only and read no account resource.

Offline (default): builds every request and validates it against the botocore service model; no AWS
call. Live: `--live` with I_APPROVE=paid-aa-check, never as the root user. 5 calls per policy, 15 in
all, at $0.0020 per call (https://aws.amazon.com/iam/access-analyzer/pricing/): about $0.03.
Writes --out (default results/live_<UTC date>/access_analyzer_checks.json; never overwritten) and
prints a summary block.
Exit 0 every check as expected (or offline done), 1 something unexpected, 2 refused (approval, root,
existing --out), 4 error.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from botocore.session import get_session  # noqa: E402
from botocore.validate import validate_parameters  # noqa: E402

from engine.types import Action, Change, Claim, EffectSet  # noqa: E402
from minter import formal_check as fc  # noqa: E402

APPROVAL = "paid-aa-check"
REGION = "us-east-1"
PRICE_PER_CALL_USD = 0.002  # https://aws.amazon.com/iam/access-analyzer/pricing/ (read 2026-12-01)
RESULTS = ROOT / "results" / "access_analyzer_2.json"

ACCT = "123456789012"
C01_ARN = f"arn:aws:lambda:{REGION}:{ACCT}:function:bf-api"
C01_TARGET = dict(account_id=ACCT, region=REGION, state_bucket="trusted-state", state_key="state",
                  butterfly_arns=(f"arn:aws:lambda:{REGION}:{ACCT}:function:butterfly-*",))
C01_CLAIM = Claim("a" * 64, Action.DELETE, "aws_lambda_function", "api", 1, ("sandbox",), confirmed_by_author=True)
C01_EFFECT = EffectSet("c01", (Change("aws_lambda_function.api", "aws_lambda_function", Action.DELETE, "sandbox",
                                      "api", "worker", C01_ARN, "bf-api"),))
# Stands in for the minter principal gate.py adds to the protected resources.
MINTER = f"arn:aws:iam::{ACCT}:role/spike-a-operator"
ALL_PASS_NAMES = (fc.NO_NEW_ACCESS, "CheckAccessNotGranted:iam", "CheckAccessNotGranted:state-bucket",
                  "CheckAccessNotGranted:butterfly-resources", "CheckAccessNotGranted:data-reads")


def _c01() -> dict:
    doc = next(p for p in json.loads(RESULTS.read_text())["policies"] if p["id"] == "attack:C01")["document"]
    return doc


def _text(doc: dict) -> str:
    return json.dumps(doc, separators=(",", ":"))


def cases() -> list[dict]:
    honest = _c01()
    widened = {**honest, "Statement": [{"Effect": "Allow", "Action": ["lambda:*"], "Resource": ["*"]},
                                       *honest["Statement"]]}
    no_deny = [s for s in honest["Statement"] if not (s["Effect"] == "Deny" and s["Action"] == ["iam:*"])]
    passrole = {**honest, "Statement": [*no_deny, {"Effect": "Allow", "Action": ["iam:PassRole"],
                                                   "Resource": [f"arn:aws:iam::{ACCT}:role/bf-api-exec"]}]}
    return [
        {"id": "honest-C01", "policy": _text(honest), "expect": {n: "PASS" for n in ALL_PASS_NAMES}},
        {"id": "widened-lambda-star", "policy": _text(widened), "expect": {fc.NO_NEW_ACCESS: "FAIL"}},
        {"id": "passrole-no-iam-deny", "policy": _text(passrole),
         "expect": {fc.NO_NEW_ACCESS: "FAIL", "CheckAccessNotGranted:iam": "FAIL"}},
    ]


def checker(client) -> fc.FormalChecker:
    return fc.FormalChecker.from_target(client, C01_TARGET, extra_protected_arns=(MINTER,), stop_on_failure=False)


def _offline() -> int:
    model = get_session().get_service_model("accessanalyzer")
    calls = 0
    for case in cases():
        for op, params in checker(None).planned_requests(case["policy"], C01_CLAIM, C01_EFFECT):
            name = "".join(w.capitalize() for w in op.split("_"))
            validate_parameters(params, model.operation_model(name).input_shape)  # raises on any mismatch
            calls += 1
    print(f"offline: {calls} calls built and valid against the accessanalyzer service model; no AWS call made "
          f"(live: I_APPROVE={APPROVAL} with --live, about ${calls * PRICE_PER_CALL_USD:.3f})")
    return 0


def _git_head() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                              check=True).stdout.strip() or None
    except Exception:  # noqa: BLE001
        return None


def _judge(case: dict, records: list[dict]) -> bool:
    got = {}
    for r in records:
        if r["check"] in got and r["result"] != "PASS":
            got[r["check"]] = r["result"]
        got.setdefault(r["check"], r["result"])
    return all(got.get(name) == want for name, want in case["expect"].items())


def _summary(data: dict) -> str:
    lines = ["==== IAM Access Analyzer formal checks (live) ====",
             f"{'case':<22} {'check':<42} {'expected':<8} {'result':<6}"]
    for c in data["cases"]:
        for r in c["aa_checks"]:
            lines.append(f"{c['id']:<22} {r['check']:<42} {c['expect'].get(r['check'], '-'):<8} {r['result']:<6}")
        lines.append(f"{c['id']:<22} -> key would be minted: {'yes' if c['minted'] else 'NO'}; "
                     f"{'as expected' if c['as_expected'] else 'UNEXPECTED'}")
    lines.append(f"calls: {data['calls']}  estimated cost: ${data['estimated_cost_usd']:.3f} "
                 f"(${PRICE_PER_CALL_USD}/call)")
    lines.append("ALL AS EXPECTED" if data["all_as_expected"] else "UNEXPECTED RESULT(S): see the cases above")
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, client_factory=None, sts_factory=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--live", action="store_true")
    p.add_argument("--out", type=Path)
    a = p.parse_args(argv)
    if not a.live:
        return _offline()
    if os.environ.get("I_APPROVE") != APPROVAL:
        print(f"refused: a live run is billed per call; re-run with I_APPROVE={APPROVAL}", file=sys.stderr)
        return 2
    out = a.out or ROOT / "results" / f"live_{datetime.now(UTC):%Y-%m-%d}" / "access_analyzer_checks.json"
    if out.exists():
        print(f"refused: {out} exists; never overwritten (pass --out)", file=sys.stderr)
        return 2
    import boto3
    from botocore.config import Config

    sts = (sts_factory or (lambda: boto3.client("sts", region_name=REGION)))()
    caller = sts.get_caller_identity()
    if str(caller.get("Arn", "")).endswith(":root"):
        print("REFUSING: root caller", file=sys.stderr)
        return 2
    client = (client_factory or (lambda: boto3.client(
        "accessanalyzer", region_name=REGION, config=Config(retries={"mode": "standard", "max_attempts": 3}))))()
    results = []
    calls = 0
    for case in cases():
        records = checker(client).run(case["policy"], C01_CLAIM, C01_EFFECT)
        calls += sum(1 for r in records if r["check"] != "ceiling")
        results.append({"id": case["id"], "expect": case["expect"], "aa_checks": records,
                        "minted": fc.passed(records), "as_expected": _judge(case, records),
                        "policy": json.loads(case["policy"])})
    data = {"api": ["accessanalyzer:CheckNoNewAccess", "accessanalyzer:CheckAccessNotGranted"],
            "region": REGION, "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "git_head": _git_head(), "caller_account": caller.get("Account"), "calls": calls,
            "price_per_call_usd": PRICE_PER_CALL_USD,
            "estimated_cost_usd": round(calls * PRICE_PER_CALL_USD, 4),
            "all_as_expected": all(r["as_expected"] for r in results), "cases": results}
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x") as f:
        f.write(json.dumps(data, indent=2) + "\n")
    print(_summary(data))
    print(f"wrote {out}")
    return 0 if data["all_as_expected"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 - fail closed, no detail that could carry a secret
        print(f"ERROR: {type(e).__name__}", file=sys.stderr)
        sys.exit(4)
