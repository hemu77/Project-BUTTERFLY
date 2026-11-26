#!/usr/bin/env python3
"""Offline helper for run_changes.sh: reads the author-written change files. No AWS, no network.

Each change is a directory changes/NN-slug/ with:
  ticket.md            the author's ticket (title line "# ...", then body). ticket_hash = sha256(bytes).
  claim.json           the author's confirmed claim without ticket_hash (contracts/claim.schema.json);
                       absent only for 00-setup, which is applied outside Butterfly.
  desired.tfvars.json  the whole desired canary state after the change (spikes/dogfood/tf variables).
  expect               "setup", "apply" (gate must PASS and apply) or "refuse" (gate must refuse;
                       the saved plan is never applied, even on an unexpected PASS).

Usage:
  changes.py check                 validate every change; exit 1 with reasons on any problem
  changes.py list                  print "<dir> <expect>" per change, in order
  changes.py claim DIR OUT         write DIR's claim with ticket_hash filled in, to OUT
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

from jsonschema import Draft202012Validator

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
CHANGES = HERE / "changes"
MIN_APPLIES = 15  # PLAN.md WP7: "dogfood hash chain verifies, 15+ real changes"
_DIR = re.compile(r"^(\d{2})-[a-z0-9-]+$")
_VARS = {"functions", "tables", "security_groups"}
_EXPECT = {"setup", "apply", "refuse"}


def ticket_hash(change: pathlib.Path) -> str:
    return hashlib.sha256((change / "ticket.md").read_bytes()).hexdigest()


def claim(change: pathlib.Path) -> dict:
    raw = json.loads((change / "claim.json").read_text())
    if not isinstance(raw, dict) or "ticket_hash" in raw:
        raise ValueError(f"{change.name}: claim.json must be an object without ticket_hash (code computes it)")
    return {"ticket_hash": ticket_hash(change), **raw}


def steps(root: pathlib.Path = CHANGES) -> list[tuple[pathlib.Path, str]]:
    out = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        expect = (d / "expect").read_text().strip() if (d / "expect").is_file() else ""
        out.append((d, expect))
    return out


def _desired(d: pathlib.Path) -> dict:
    v = json.loads((d / "desired.tfvars.json").read_text())
    if not isinstance(v, dict) or set(v) != _VARS:
        raise ValueError(f"desired.tfvars.json must set exactly {sorted(_VARS)}")
    return v


def check(root: pathlib.Path = CHANGES) -> list[str]:
    schema = json.loads((REPO / "contracts" / "claim.schema.json").read_text())
    validator = Draft202012Validator(schema)
    errors: list[str] = []
    found = steps(root)
    if not found:
        return ["no changes found"]
    current = None
    applies = refusals = 0
    for i, (d, expect) in enumerate(found):
        m = _DIR.match(d.name)
        if not m or int(m.group(1)) != i:
            errors.append(f"{d.name}: directories must be numbered 00, 01, ... with no gaps")
            continue
        if expect not in _EXPECT:
            errors.append(f"{d.name}: expect must be one of {sorted(_EXPECT)}")
            continue
        if (i == 0) != (expect == "setup"):
            errors.append(f"{d.name}: exactly the first change is the setup")
            continue
        ticket = (d / "ticket.md").read_text() if (d / "ticket.md").is_file() else ""
        if not ticket.startswith("# ") or len(ticket.strip().splitlines()) < 3:
            errors.append(f"{d.name}: ticket.md needs a '# title' line and a body")
        try:
            desired = _desired(d)
        except (OSError, ValueError) as e:
            errors.append(f"{d.name}: {e}")
            continue
        if expect == "setup":
            if (d / "claim.json").exists():
                errors.append(f"{d.name}: the setup is applied outside Butterfly and has no claim")
            current = desired
            continue
        try:
            c = claim(d)
            problems = sorted(e.message for e in validator.iter_errors(c))
            errors += [f"{d.name}: claim: {p}" for p in problems]
            if c.get("confirmed_by_author") is not True:
                errors.append(f"{d.name}: claim must be confirmed_by_author")
        except (OSError, ValueError) as e:
            errors.append(f"{d.name}: {e}")
        if desired == current:
            errors.append(f"{d.name}: desired state equals the current state (no change)")
        if expect == "apply":
            applies += 1
            current = desired  # a refused change leaves the estate as it was
        else:
            refusals += 1
    if applies < MIN_APPLIES:
        errors.append(f"only {applies} changes expected to apply; WP7 needs at least {MIN_APPLIES}")
    if refusals < 1:
        errors.append("include at least one deliberate refusal")
    return errors


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["check"]:
        errors = check()
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        if errors:
            return 1
        found = steps()
        print(f"ok: {len(found)} changes, {sum(e == 'apply' for _, e in found)} to apply, "
              f"{sum(e == 'refuse' for _, e in found)} deliberate refusals")
        return 0
    if argv == ["list"]:
        for d, expect in steps():
            print(d.name, expect)
        return 0
    if len(argv) == 3 and argv[0] == "claim":
        d = CHANGES / argv[1]
        if not _DIR.match(argv[1]) or not d.is_dir():
            print(f"ERROR: no change {argv[1]}", file=sys.stderr)
            return 2
        pathlib.Path(argv[2]).write_text(json.dumps(claim(d), indent=1, sort_keys=True) + "\n")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
