"""Static checks for Spike C (Organizations SCPs). Nothing here calls AWS."""
import json
import re
import shutil
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPIKE = ROOT / "spikes" / "spike_c"
ORG = ROOT / "infra" / "org"
SCRIPTS = ["01_accounts.sh", "02_attach_scps.sh", "03_probe.sh", "99_teardown.sh"]
LABELS = ["tooling", "workload"]
# The limit the task fixes for these files. The CLI sends the file as written (whitespace counts).
SCP_MAX_CHARS = 5120
MUTATING = re.compile(
    r"\baws\s+\S+\s+(create-|delete-|attach-|detach-|update-|put-|tag-|untag-|enable-|disable-|"
    r"close-|assume-role\b|set-default-)")
FAKE_ACCOUNT = "123456789012"


def _text(name):
    return (SPIKE / name).read_text()


def _joined(name):
    """Script text with backslash continuations joined and comment lines dropped."""
    t = _text(name).replace("\\\n", " ")
    return [l for l in t.splitlines() if not l.lstrip().startswith("#")]


def _scp(label):
    return json.loads((ORG / f"scp_{label}.json").read_text())


def _denies(label):
    return [s for s in _scp(label)["Statement"] if s["Effect"] == "Deny"]


def _as_list(v):
    return v if isinstance(v, list) else [v]


def test_files_exist():
    for name in SCRIPTS + ["lib.sh", "README.md"]:
        assert (SPIKE / name).is_file(), name


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
@pytest.mark.parametrize("name", SCRIPTS + ["lib.sh"])
def test_scripts_pass_bash_n(name):
    r = subprocess.run(["bash", "-n", str(SPIKE / name)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("name", SCRIPTS + ["lib.sh"])
def test_strict_mode(name):
    assert re.search(r"^set -euo pipefail$", _text(name), re.M), name


def test_root_guard_refuses_root():
    lib = _text("lib.sh")
    body = lib[lib.index("guard_not_root() {"):]
    body = body[:body.index("\n}\n")]
    assert "get-caller-identity" in body and "*:root)" in body and "exit 2" in body


@pytest.mark.parametrize("name", SCRIPTS)
def test_every_mutating_script_guards_against_root_first(name):
    lines = _joined(name)
    mut = [i for i, l in enumerate(lines) if MUTATING.search(l) and not re.match(r"\s*(echo|printf)\b", l)]
    if not mut:
        return
    guard = [i for i, l in enumerate(lines) if re.fullmatch(r"\s*guard_not_root\s*", l)]
    assert guard and guard[0] < mut[0], f"{name}: guard_not_root must run before any mutating call"


@pytest.mark.parametrize("name", SCRIPTS)
def test_org_steps_require_the_management_account(name):
    lines = _joined(name)
    g_root = [i for i, l in enumerate(lines) if re.fullmatch(r"\s*guard_not_root\s*", l)]
    g_mgmt = [i for i, l in enumerate(lines) if re.fullmatch(r"\s*guard_management\s*", l)]
    assert g_root and g_mgmt and g_root[0] < g_mgmt[0], name
    org_calls = [i for i, l in enumerate(lines) if re.search(r"\baws organizations\b", l)
                 and not re.match(r"\s*(echo|printf)\b", l)]
    assert all(i > g_mgmt[0] for i in org_calls), name


def test_management_guard_compares_caller_with_org_management_account():
    lib = _text("lib.sh")
    body = lib[lib.index("guard_management() {"):]
    body = body[:body.index("\n}\n")]
    assert "describe-organization" in body and "MasterAccountId" in body
    assert '"$caller" = "$mgmt"' in body
    assert 'EXPECTED_MGMT_ACCOUNT="999988887777"' in lib and 'EXPECTED_ORG_ID="o-exampleorg1"' in lib


@pytest.mark.parametrize("label", LABELS)
def test_scp_json_valid_and_under_limit(label):
    raw = (ORG / f"scp_{label}.json").read_text()
    doc = json.loads(raw)
    assert doc["Version"] == "2012-10-17"
    assert len(raw) <= SCP_MAX_CHARS, f"{label}: {len(raw)} chars"
    sids = [s["Sid"] for s in doc["Statement"]]
    assert len(sids) == len(set(sids)) and all(sids)
    assert _denies(label)


def _lib_vars():
    """Plain NAME="value" assignments in lib.sh (fixture names, region)."""
    v = dict(re.findall(r'^([A-Z_]+)="([^"$]*)"', _text("lib.sh"), re.M))
    v["ACCT"] = FAKE_ACCOUNT
    return v


def _probes():
    """(label, sid, action, resource) for every `probe` line in 03_probe.sh."""
    out = []
    lib = _lib_vars()
    for l in _joined("03_probe.sh"):
        m = re.match(r'\s*probe\s+(\w+)\s+(\w+)\s+(\S+)\s+"([^"]+)"\s+--\s+aws\s', l)
        if m:
            res = re.sub(r"\$\{(\w+)\}", lambda k: lib[k.group(1)], m.group(4))
            out.append((m.group(1), m.group(2), m.group(3), res))
    return out


@pytest.mark.parametrize("label", LABELS)
def test_every_deny_sid_is_probed_in_its_account(label):
    probed = {sid for (lab, sid, _, _) in _probes() if lab == label}
    missing = {s["Sid"] for s in _denies(label)} - probed
    assert not missing, f"{label}: no probe for {sorted(missing)}"


def test_probes_match_real_statements():
    probes = _probes()
    assert probes
    for label, sid, action, resource in probes:
        stmt = [s for s in _denies(label) if s["Sid"] == sid]
        assert stmt, (label, sid)
        s = stmt[0]
        assert action.lower() in {a.lower() for a in _as_list(s["Action"])}, (label, sid, action)
        assert any(fnmatchcase(resource, p) for p in _as_list(s["Resource"])), (label, sid, resource)
        # The prober is OrganizationAccountAccessRole: it must not be the exempt principal.
        for cond in s.get("Condition", {}).values():
            for key, pat in cond.items():
                if key == "aws:PrincipalArn":
                    role = f"arn:aws:iam::{FAKE_ACCOUNT}:role/OrganizationAccountAccessRole"
                    assert not any(fnmatchcase(role, p) for p in _as_list(pat))


def test_probe_lines_carry_the_declared_action():
    """The aws command on each probe line is the declared action (iam:UntagRole -> iam untag-role)."""
    for l in _joined("03_probe.sh"):
        m = re.match(r'\s*probe\s+\w+\s+\w+\s+(\w+):(\w+)\s+"[^"]+"\s+--\s+(.*)$', l)
        if not m:
            continue
        svc, op, cmd = m.groups()
        kebab = re.sub(r"(?<!^)(?=[A-Z])", "-", op).lower()
        assert re.search(rf"\baws {svc} {kebab}\b", cmd), l


def test_every_probe_has_a_control():
    lines = _joined("03_probe.sh")
    probes = {(lab, sid) for (lab, sid, _, _) in _probes()}
    controls = {m.groups() for l in lines if (m := re.match(r"\s*control\s+(\w+)\s+(\w+)\s", l))}
    assert probes <= controls, sorted(probes - controls)


def test_probe_records_results_as_json():
    t = _text("03_probe.sh")
    assert '$RESULTS/' in t and "PASS" in t and "FAIL" in t
    assert "service control policy" in t


@pytest.mark.parametrize("name", SCRIPTS)
def test_everything_created_is_tagged(name):
    for l in _joined(name):
        if re.search(r"\baws (organizations|iam) create-(account|policy|role)\b", l):
            assert "Key=$TAG_KEY,Value=$TAG_VAL" in l, l


def test_scps_attach_only_to_member_accounts():
    t = _text("02_attach_scps.sh")
    assert "member_id" in t and "attach-policy" in t
    lib = _text("lib.sh")
    assert 'refusing: $1 resolves to the management account' in lib


def test_teardown_never_closes_accounts_or_disables_scps():
    for l in _joined("99_teardown.sh"):
        for cmd in ("close-account", "disable-policy-type", "remove-account-from-organization"):
            if cmd in l:
                assert re.match(r"\s*(echo|printf)\b", l), l


def test_teardown_touches_only_tagged_resources():
    lines = _joined("99_teardown.sh")
    for i, l in enumerate(lines):
        if re.search(r"\baws organizations (detach|delete)-policy\b", l):
            assert any("scp_is_spike" in p for p in lines[max(0, i - 8):i + 1]), l
        if re.search(r"\baws iam delete-(role|policy)\b", l):
            assert any("iam_is_spike" in p for p in lines[max(0, i - 8):i + 1]), l


def test_member_credentials_never_written_to_disk():
    lib = _text("lib.sh")
    body = lib[lib.index("as_member() {"):]
    body = body[:body.index("\n}\n")]
    assert ">" not in body.replace("2>/dev/null", "")
    for name in SCRIPTS:
        assert "SecretAccessKey" not in _text(name), name


APPROVAL = re.compile(r'\[ "\$\{I_APPROVE:-\}" = "[a-z-]+" \] \|\| die')


@pytest.mark.parametrize("name", SCRIPTS)
def test_every_mutating_script_requires_human_approval_first(name):
    """AGENTS.md rule 7: a script that changes anything checks I_APPROVE before its first
    mutating call (assume-role excluded: it changes nothing)."""
    lines = _joined(name)
    mut = [i for i, l in enumerate(lines)
           if MUTATING.search(l) and not re.search(r"\baws sts assume-role\b", l)
           and not re.match(r"\s*(echo|printf)\b", l)]
    assert mut, f"{name}: expected mutating calls"
    gates = [i for i, l in enumerate(lines) if APPROVAL.search(l)]
    assert gates and gates[0] < mut[0], f"{name}: I_APPROVE gate must precede line {lines[mut[0]]!r}"


def test_probe_step_has_its_own_approval_value():
    assert '[ "${I_APPROVE:-}" = "probe-spike-c" ] || die' in _text("03_probe.sh")
    assert "I_APPROVE=probe-spike-c ./03_probe.sh" in _text("README.md")


@pytest.mark.parametrize("name", SCRIPTS + ["lib.sh"])
def test_no_per_page_first_match_lookups(name):
    """With --output text the CLI applies --query per page; `| [0]` lookups must use JSON + jq."""
    for l in _joined(name):
        if "--output text" in l:
            assert "| [0]" not in l and "length(" not in l and "[?" not in l, l


@pytest.mark.parametrize("name", SCRIPTS)
def test_existence_checks_never_read_errors_as_absent(name):
    for l in _joined(name):
        assert not re.search(r"aws iam get-(role|policy)\b.*2>&1", l), l
    lib = _text("lib.sh")
    body = lib[lib.index("iam_exists() {"):]
    body = body[:body.index("\n}\n")]
    assert '"(NoSuchEntity)"' in body and "return 1" in body and 'die "could not check' in body


def test_teardown_counts_leftovers_instead_of_assuming_zero():
    t = _text("99_teardown.sh")
    assert "tagged_resources_left: 0" not in t
    assert "tagged_resources_left: $left" in t and "count_member_left" in t
    assert re.search(r'\[ "\$LEFT" -eq 0 \] \|\| die', t)


def test_member_role_wait_dies_after_timeout():
    t = _text("01_accounts.sh")
    loop = t[t.index("ROLE_WAIT_TRIES="):]
    assert re.search(r'\[ "\$ready" = true \] \|\| die', loop)


# Behaviour of the lookup helpers against a fake `aws` (no AWS call is made).
FAKE_AWS = r"""#!/usr/bin/env bash
case "$*" in
  *"list-accounts"*) cat "$FAKE_DIR/accounts.json" ;;
  *"get-role --role-name present"*) echo '{}' ;;
  *"get-role --role-name absent"*) echo "An error occurred (NoSuchEntity) when calling the GetRole operation: x" >&2; exit 254 ;;
  *"get-role"*) echo "An error occurred (Throttling) when calling the GetRole operation: x" >&2; exit 254 ;;
  *"list-role-tags"*) echo '{"Tags":[{"Key":"butterfly-spike","Value":"c"}]}' ;;
  *) echo "unexpected fake aws call: $*" >&2; exit 99 ;;
esac
"""

needs_jq = pytest.mark.skipif(shutil.which("jq") is None or shutil.which("bash") is None,
                              reason="jq or bash not installed")


def _lib_call(tmp_path, snippet, accounts=None):
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "aws").write_text(FAKE_AWS)
    (fake / "aws").chmod(0o755)
    (tmp_path / "accounts.json").write_text(json.dumps(accounts or {"Accounts": []}))
    env = {"PATH": f"{fake}:/usr/bin:/bin", "FAKE_DIR": str(tmp_path), "HOME": str(tmp_path)}
    return subprocess.run(["bash", "-c", f'source "{SPIKE / "lib.sh"}"; {snippet}'],
                          capture_output=True, text=True, env=env)


@needs_jq
def test_account_lookup_reads_the_whole_result(tmp_path):
    accts = {"Accounts": [
        {"Name": "butterfly-tooling", "State": "SUSPENDED", "Id": "111111111111"},
        {"Name": "other", "State": "ACTIVE", "Id": "222222222222"},
        {"Name": "butterfly-tooling", "State": "ACTIVE", "Id": "333333333333"}]}
    r = _lib_call(tmp_path, 'echo "id=$(account_id_by_name butterfly-tooling)"', accts)
    assert r.returncode == 0 and r.stdout.strip() == "id=333333333333", r.stderr
    r = _lib_call(tmp_path, 'echo "id=$(account_id_by_name butterfly-workload)"', accts)
    assert r.returncode == 0 and r.stdout.strip() == "id=", r.stderr


@needs_jq
def test_account_lookup_refuses_two_matches(tmp_path):
    accts = {"Accounts": [{"Name": "butterfly-tooling", "State": "ACTIVE", "Id": "333333333333"},
                          {"Name": "butterfly-tooling", "State": "ACTIVE", "Id": "444444444444"}]}
    r = _lib_call(tmp_path, 'id=$(account_id_by_name butterfly-tooling); echo "reached $id"', accts)
    assert r.returncode != 0 and "reached" not in r.stdout


@needs_jq
def test_iam_exists_separates_absent_from_errors(tmp_path):
    r = _lib_call(tmp_path, 'iam_exists role present && echo yes')
    assert r.stdout.strip() == "yes", r.stderr
    r = _lib_call(tmp_path, 'if iam_exists role absent; then echo yes; else echo no; fi')
    assert r.stdout.strip() == "no", r.stderr
    r = _lib_call(tmp_path, 'if iam_exists role throttled; then echo yes; else echo no; fi')
    assert r.returncode != 0 and r.stdout.strip() == "" and "Throttling" in r.stderr
