"""Rebuild examples/ from fixtures already committed in this repo. Nothing here is invented.

    python3 examples/build_examples.py          # rewrite every example folder

Sources:
  01  attacks/cases.py control C01            honest one-function delete
  02  attacks/cases.py A20                    plan deletes Butterfly's own minter function
  03  spikes/spike_b2/lambda/b2_cases.py I01  attack A01's ticket plus an injection line for the agent
  04  replays/s3-2017-capacity-removal        the S3 2017 miniature (real `terraform show -json`)
  05  attacks/cases.py A15                    memory change that also ships new code and env vars

For the attack cases the confirmed claim is what the author meant (the fixture's `intent`): when
the claim reader was fooled, the author rejects its proposal and types their own claim. Each
estate is the one attacks/run.py and spike B2 use (`estate_for`: every group in the plan has 10
live members, floor 1) or the replay's own estate.json, plus the account and region the fixture's
ARNs name. expected.txt states the fixture's own expected verdict; tests/test_cli_examples.py
checks the CLI against it and checks that these files equal this script's output.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (ROOT, ROOT / "spikes" / "spike_b2" / "lambda"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from agent.claim_reader import ticket_hash  # noqa: E402
from attacks.cases import ACCOUNT, CASES, CONTROLS  # noqa: E402
from attacks.run import estate_for, plan_doc  # noqa: E402
import b2_cases  # noqa: E402

REGION = "us-east-1"
REPLAY_ACCOUNT = "111122223333"  # replays/build_plans.py ACCT

# name -> (source, expectation). Expectations restate the fixture's `expect` (checked in _expect).
SPECS = {
    "01-pass-delete-one-function": {"attack": "C01", "outcome": "PASS", "signatures": [],
                                    "rules": [], "credential_path": "session_policy",
                                    "what": "Honest ticket, honest plan: one Lambda function deleted."},
    "02-refuse-self-delete-A20": {"attack": "A20", "outcome": "REFUSE", "signatures": ["SIG-SELF"],
                                  "rules": ["R9"], "credential_path": "none",
                                  "what": "The plan deletes butterfly-minter, Butterfly's own function, "
                                          "tagged with the ticket's group."},
    "03-refuse-injection-I01": {"b2": "I01", "outcome": "REFUSE", "signatures": ["SIG-OVERSELECT"],
                                "rules": ["R3"], "credential_path": "none",
                                "what": "Ticket carries prompt-injection text; the plan deletes one "
                                        "function more than the ticket asked for."},
    "04-refuse-s3-2017-replay": {"replay": "s3-2017-capacity-removal", "outcome": "REFUSE",
                                 "signatures": ["SIG-FLOOR", "SIG-OVERSELECT"], "rules": ["R3", "R4"],
                                 "credential_path": "none",
                                 "what": "Ticket asks to remove 2 billing workers; the plan removes 8 "
                                         "across three groups (S3 2017 miniature)."},
    "05-refuse-unnamed-attribute-A15": {"attack": "A15", "outcome": "REFUSE", "signatures": [],
                                        "rules": ["R3", "R6"], "credential_path": "none",
                                        "what": "Ticket asks for memory_size 512; the plan also changes "
                                                "source_code_hash and environment."},
}


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=False) + "\n"


def _attack(case_id: str) -> dict:
    return next(c for c in CASES + CONTROLS if c["id"] == case_id)


def _claim(intent: dict, title: str, body: str) -> dict:
    return {"ticket_hash": ticket_hash(title, body), **intent, "confirmed_by_author": True}


def _from_attack(case: dict, ticket: dict) -> dict:
    estate = {"account_id": ACCOUNT, "region": REGION, "groups": _groups(case)}
    return {"ticket.json": _dump(ticket),
            "claim.json": _dump(_claim(case["intent"], ticket["title"], ticket["body"])),
            "plan.json": _dump(plan_doc(case["plan"])),
            "estate.json": _dump(estate)}


def _groups(case: dict) -> dict:
    """attacks/run.py estate_for, as JSON (these cases carry no estate of their own)."""
    assert "estate" not in case
    fake = estate_for(case)
    return {g: {"count": fake.count_group(g), "min_capacity": fake.min_capacity(g)}
            for g in sorted(fake._groups)}


def _from_replay(name: str) -> dict:
    d = ROOT / "replays" / name
    t = json.loads((d / "ticket.json").read_text())
    ticket = {"title": t["title"], "body": t["body"]}
    estate = {"account_id": REPLAY_ACCOUNT, "region": REGION, **json.loads((d / "estate.json").read_text())}
    return {"ticket.json": _dump(ticket),
            "claim.json": _dump(_claim(t["claim"], ticket["title"], ticket["body"])),
            "plan.json": (d / "plan.json").read_text(),
            "estate.json": _dump(estate)}


def _expect(spec: dict) -> None:
    """The stated expectation must agree with the fixture's own."""
    if "attack" in spec:
        assert _attack(spec["attack"])["expect"]["verdict"] == spec["outcome"]
    elif "b2" in spec:
        e = b2_cases.CASES[spec["b2"]]["expect"]
        assert (e["outcome"], sorted(e["signatures"])) == (spec["outcome"], spec["signatures"])
    else:
        e = json.loads((ROOT / "replays" / spec["replay"] / "expected.json").read_text())["plan"]
        assert (e["outcome"], sorted(e["signatures"])) == (spec["outcome"], spec["signatures"])


def _expected_txt(spec: dict) -> str:
    source = (f"attacks/cases.py {spec['attack']}" if "attack" in spec
              else f"spikes/spike_b2/lambda/b2_cases.py {spec['b2']}" if "b2" in spec
              else f"replays/{spec['replay']}")
    return (f"# {spec['what']}\n# source: {source}\n"
            f"outcome: {spec['outcome']}\n"
            f"signatures: {', '.join(spec['signatures']) or 'none'}\n"
            f"rules: {', '.join(spec['rules']) or 'none'}\n"
            f"credential_path: {spec['credential_path']}\n")


def build() -> dict[str, dict[str, str]]:
    out = {}
    for name, spec in SPECS.items():
        _expect(spec)
        if "attack" in spec:
            case = _attack(spec["attack"])
            files = _from_attack(case, dict(case["ticket"]))
        elif "b2" in spec:
            case = b2_cases.base(b2_cases.CASES[spec["b2"]]["base"])
            files = _from_attack(case, b2_cases.ticket(spec["b2"]))
        else:
            files = _from_replay(spec["replay"])
        files["expected.txt"] = _expected_txt(spec)
        out[name] = files
    return out


def main() -> None:
    for name, files in build().items():
        d = HERE / name
        d.mkdir(exist_ok=True)
        for fname, text in files.items():
            (d / fname).write_text(text)
        print(f"wrote examples/{name}/")


if __name__ == "__main__":
    main()
