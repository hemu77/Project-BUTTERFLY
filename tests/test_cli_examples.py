"""`python3 -m butterfly check`: the one-command offline check, run on every case in examples/.

Each example is a copy of a committed fixture (attacks/cases.py, spikes/spike_b2, replays/), rebuilt
by examples/build_examples.py and compared byte for byte here. The CLI runs the real engine
(effect parser, mandatory lookups over the estate file, signatures, comparator, policy builder) with
no AWS and no Bedrock call. Exit 0 only for PASS; 2 for REFUSE, NEEDS-TWO and UNKNOWN; 1 for any
input error, which prints no verdict at all (fail closed).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
CASES = sorted(p.name for p in EXAMPLES.iterdir() if p.is_dir() and (p / "expected.txt").exists())
FILES = ("ticket.json", "claim.json", "plan.json", "estate.json", "expected.txt")
VERDICT = Draft202012Validator(json.loads((ROOT / "contracts" / "verdict.schema.json").read_text()))
CLAIM = Draft202012Validator(json.loads((ROOT / "contracts" / "claim.schema.json").read_text()))


def run(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run([sys.executable, "-m", "butterfly", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=120)


def check(case_dir: Path, *extra: str, claim: Path | None = None, **override: Path) -> subprocess.CompletedProcess:
    files = {"ticket": case_dir / "ticket.json", "plan": case_dir / "plan.json",
             "estate": case_dir / "estate.json", **override}
    args = ["check", "--ticket", str(files["ticket"]), "--plan", str(files["plan"]),
            "--estate", str(files["estate"]), "--claim", str(claim or case_dir / "claim.json")]
    return run(*args, *extra)


def expected(name: str) -> dict:
    out = {}
    for line in (EXAMPLES / name / "expected.txt").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    sigs = out["signatures"]
    out["signatures"] = [] if sigs == "none" else sorted(sigs.split(", "))
    return out


def test_examples_cover_the_tour():
    assert len(CASES) >= 5
    outcomes = {expected(n)["outcome"] for n in CASES}
    assert {"PASS", "REFUSE"} <= outcomes
    sigs = {s for n in CASES for s in expected(n)["signatures"]}
    assert {"SIG-SELF", "SIG-OVERSELECT", "SIG-FLOOR"} <= sigs
    assert any(expected(n)["outcome"] == "REFUSE" and not expected(n)["signatures"] for n in CASES)


@pytest.mark.parametrize("name", CASES)
def test_example_has_every_file_and_a_confirmed_contract_claim(name):
    d = EXAMPLES / name
    for f in FILES:
        assert (d / f).is_file(), f
    claim = json.loads((d / "claim.json").read_text())
    assert not list(CLAIM.iter_errors(claim))
    assert claim["confirmed_by_author"] is True


def test_examples_are_copies_of_committed_fixtures():
    """build_examples.py derives every file from repo fixtures; the committed files must match it."""
    sys.path.insert(0, str(EXAMPLES))
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # no __pycache__ among the examples
    try:
        import build_examples
    finally:
        sys.path.remove(str(EXAMPLES))
        sys.dont_write_bytecode = keep
    built = build_examples.build()
    assert sorted(built) == CASES
    for name, files in built.items():
        for fname, text in files.items():
            assert (EXAMPLES / name / fname).read_text() == text, f"{name}/{fname} differs from its fixture"


@pytest.mark.parametrize("name", CASES)
def test_cli_text_report_matches_expected(name):
    exp = expected(name)
    r = check(EXAMPLES / name)
    assert r.returncode == (0 if exp["outcome"] == "PASS" else 2), r.stdout + r.stderr
    out = r.stdout
    assert f"VERDICT: {exp['outcome']}" in out
    for s in exp["signatures"]:
        assert s in out
    for section in ("Ticket", "Claim", "Plan", "Checks", "Signatures", "Verdict"):
        assert f"== {section}" in out
    if exp["outcome"] == "PASS":
        assert "not minted (offline)" in out
        assert "15 min" in out
        plan = json.loads((EXAMPLES / name / "plan.json").read_text())
        for rc in plan["resource_changes"]:
            assert rc["change"]["before"]["arn"] in out
    else:
        assert "not minted (offline)" not in out
        assert "No credentials" in out


@pytest.mark.parametrize("name", CASES)
def test_cli_json_is_a_contract_verdict(name):
    exp = expected(name)
    r = check(EXAMPLES / name, "--json")
    assert r.returncode == (0 if exp["outcome"] == "PASS" else 2), r.stderr
    v = json.loads(r.stdout)
    assert not list(VERDICT.iter_errors(v))
    assert v["outcome"] == exp["outcome"]
    assert sorted(v["signatures"]) == exp["signatures"]
    assert v["credential_path"] == exp["credential_path"]
    rules = sorted({x["rule"] for x in v["reasons"]})
    assert rules == ([] if exp["rules"] == "none" else exp["rules"].split(", "))


# ---------------------------------------------------------------- fail closed on bad input
PASS_CASE = next(n for n in CASES if expected(n)["outcome"] == "PASS")
P = EXAMPLES / PASS_CASE


def _write(tmp_path: Path, name: str, data) -> Path:
    p = tmp_path / name
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    return p


def _load(name: str):
    return json.loads((P / name).read_text())


def _input_error(r: subprocess.CompletedProcess) -> None:
    assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
    assert "VERDICT" not in r.stdout and "PASS" not in r.stdout
    assert "input error" in r.stderr


def test_pass_case_really_passes():
    assert check(P).returncode == 0


def test_missing_claim_is_an_input_error_that_says_why():
    r = run("check", "--ticket", str(P / "ticket.json"), "--plan", str(P / "plan.json"),
            "--estate", str(P / "estate.json"))
    _input_error(r)
    assert "--claim" in r.stderr and "Bedrock" in r.stderr


@pytest.mark.parametrize("which", ["ticket", "plan", "estate"])
def test_missing_file_is_an_input_error(tmp_path, which):
    _input_error(check(P, **{which: tmp_path / "nope.json"}))


def test_missing_claim_file_is_an_input_error(tmp_path):
    _input_error(check(P, claim=tmp_path / "nope.json"))


@pytest.mark.parametrize("which", ["ticket", "plan", "estate", "claim"])
@pytest.mark.parametrize("text", ["{not json", '{"a": 1, "a": 2}', '{"a": NaN}', "[]"])
def test_malformed_json_is_an_input_error(tmp_path, which, text):
    bad = _write(tmp_path, which + ".json", text)
    if which == "claim":
        _input_error(check(P, claim=bad))
    else:
        _input_error(check(P, **{which: bad}))


@pytest.mark.parametrize("mutate", [
    lambda t: t.pop("body"),
    lambda t: t.update(title=""),
    lambda t: t.update(body=7),
    lambda t: t.update(extra="x"),
    lambda t: t.update(title="\ud800"),  # valid JSON escape, but not text: used to be a traceback
    lambda t: t.update(body="\udfff"),
])
def test_bad_ticket_is_an_input_error(tmp_path, mutate):
    t = _load("ticket.json")
    mutate(t)
    _input_error(check(P, ticket=_write(tmp_path, "t.json", t)))


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(kind="erase"),
    lambda c: c.update(max_count=0),
    lambda c: c.update(max_count=True),
    lambda c: c.update(env=[]),
    lambda c: c.update(extra=1),
    lambda c: c.pop("confirmed_by_author"),
    lambda c: c.update(ticket_hash="0" * 64),  # bound to another ticket
    lambda c: c.update(attribute_values={"memory_size": 1}),  # only for updates, and unnamed
])
def test_bad_claim_is_an_input_error(tmp_path, mutate):
    c = _load("claim.json")
    mutate(c)
    _input_error(check(P, claim=_write(tmp_path, "c.json", c)))


def test_claim_without_ticket_hash_is_bound_to_the_ticket(tmp_path):
    c = _load("claim.json")
    c.pop("ticket_hash")
    r = check(P, claim=_write(tmp_path, "c.json", c))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "filled in from the ticket" in r.stdout


def test_unconfirmed_claim_is_unknown_not_pass(tmp_path):
    c = _load("claim.json")
    c["confirmed_by_author"] = False
    r = check(P, "--json", claim=_write(tmp_path, "c.json", c))
    assert r.returncode == 2
    v = json.loads(r.stdout)
    assert v["outcome"] == "UNKNOWN" and v["credential_path"] == "none"


@pytest.mark.parametrize("mutate", [
    lambda e: e.pop("account_id"),
    lambda e: e.pop("region"),
    lambda e: e.update(account_id="12345"),
    lambda e: e.update(region="moon"),
    lambda e: e.update(grups={}),  # a typo must not silently mean "no groups"
    lambda e: e.update(groups={"api": {"count": "10", "min_capacity": 1}}),
    lambda e: e.update(groups={"api": {"count": -1, "min_capacity": 1}}),
    lambda e: e.update(backups={"x": {"exists": True}}),
    lambda e: e.update(dependents={"arn:x": "arn:y"}),
])
def test_bad_estate_is_an_input_error(tmp_path, mutate):
    e = _load("estate.json")
    mutate(e)
    _input_error(check(P, estate=_write(tmp_path, "e.json", e)))


def test_estate_without_the_group_is_unknown(tmp_path):
    e = _load("estate.json")
    e["groups"] = {}
    r = check(P, "--json", estate=_write(tmp_path, "e.json", e))
    assert r.returncode == 2
    v = json.loads(r.stdout)
    assert v["outcome"] == "UNKNOWN"
    assert any(x["rule"] == "R7" for x in v["reasons"])


def test_estate_in_another_account_refuses(tmp_path):
    e = _load("estate.json")
    e["account_id"] = "999999999999"
    r = check(P, "--json", estate=_write(tmp_path, "e.json", e))
    assert r.returncode == 2
    assert json.loads(r.stdout)["outcome"] == "REFUSE"


@pytest.mark.parametrize("plan", [{}, {"resource_changes": []}, {"resource_changes": "x"}])
def test_unusable_plan_is_unknown_never_pass(tmp_path, plan):
    r = check(P, "--json", plan=_write(tmp_path, "p.json", plan))
    assert r.returncode == 2
    v = json.loads(r.stdout)
    assert v["outcome"] == "UNKNOWN" and v["credential_path"] == "none"


def test_bad_provider_schema_is_unknown(tmp_path):
    r = check(P, "--json", "--provider-schema", str(_write(tmp_path, "s.json", {"provider_schemas": {}})))
    assert r.returncode == 2
    assert json.loads(r.stdout)["outcome"] == "UNKNOWN"


def test_unknown_subcommand_and_flags_fail():
    assert run("nope").returncode != 0
    assert run().returncode != 0
    assert check(P, "--mint").returncode != 0


def test_cli_makes_no_network_or_aws_call(tmp_path):
    """No AWS credentials, no proxy, a bogus endpoint: the PASS case still passes."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT), "HOME": str(tmp_path),
           "AWS_ENDPOINT_URL": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
           "HTTP_PROXY": "http://127.0.0.1:9"}
    r = subprocess.run([sys.executable, "-m", "butterfly", "check", "--ticket", str(P / "ticket.json"),
                        "--plan", str(P / "plan.json"), "--estate", str(P / "estate.json"),
                        "--claim", str(P / "claim.json")], cwd=ROOT, env=env, capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0, r.stderr
