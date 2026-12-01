"""Infra checks: terraform fmt/validate per root, SCP JSON shape and condition keys."""
import os
import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra"
TF = shutil.which("terraform")
TF_ROOTS = [
    INFRA / "envs" / "sandbox" / "estate",
    INFRA / "envs" / "sandbox" / "iam",
    INFRA / "envs" / "sandbox" / "dogfood",
    ROOT / "spikes" / "spike_a" / "tf",
    ROOT / "spikes" / "dogfood" / "tf",
]
SCPS = sorted((INFRA / "org").glob("scp_*.json"))

# Global keys, plus IAM service keys, checked against AWS docs (IAM condition keys reference,
# service authorization reference for IAM).
KNOWN_CONDITION_KEYS = {"aws:PrincipalArn", "aws:TagKeys", "aws:RequestTag", "aws:RequestedRegion",
                        "iam:PermissionsBoundary", "iam:PassedToService"}
CONDITION_OPERATORS = {"ArnLike", "ArnNotLike", "ArnEquals", "ArnNotEquals", "StringEquals",
                       "StringNotEquals", "StringLike", "StringNotLike"}
SCP_MAX_CHARS = 5120
NETWORK_MARKERS = ("Failed to query available provider", "Failed to install provider",
                   "could not connect", "no such host", "proxyconnect", "Temporary failure")

needs_tf = pytest.mark.skipif(TF is None, reason="terraform not installed")


def _run(cmd, cwd, env=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)


@needs_tf
def test_terraform_fmt_check():
    r = _run([TF, "fmt", "-check", "-recursive", "-diff"], INFRA)
    assert r.returncode == 0, r.stdout + r.stderr
    for tf_dir in (ROOT / "spikes" / "spike_a" / "tf", ROOT / "spikes" / "dogfood" / "tf"):
        r = _run([TF, "fmt", "-check", "-recursive", "-diff"], tf_dir)
        assert r.returncode == 0, r.stdout + r.stderr


@needs_tf
@pytest.mark.parametrize("root", TF_ROOTS, ids=lambda p: str(p.relative_to(ROOT)))
def test_terraform_validate(root, tmp_path_factory):
    import os

    env = dict(os.environ)
    env["TF_DATA_DIR"] = str(tmp_path_factory.mktemp("tfdata"))  # keep .terraform out of the repo
    cache = Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or Path.home() / ".terraform.d" / "plugin-cache")
    cache.mkdir(parents=True, exist_ok=True)
    env["TF_PLUGIN_CACHE_DIR"] = str(cache)
    lock = root / ".terraform.lock.hcl"
    lock_before = lock.read_bytes() if lock.exists() else None
    init = _run([TF, "init", "-backend=false", "-input=false", "-no-color", "-lockfile=readonly"], root, env)
    if init.returncode != 0:
        out = init.stdout + init.stderr
        if any(m in out for m in NETWORK_MARKERS):
            pytest.skip("cannot download the AWS provider (no network)")
        pytest.fail(out)
    val = _run([TF, "validate", "-no-color"], root, env)
    assert val.returncode == 0, val.stdout + val.stderr
    assert (lock.read_bytes() if lock.exists() else None) == lock_before, f"{lock} changed"


def test_validate_init_cannot_rewrite_tracked_lock_files():
    """Pre-paid audit 2026-11-28: a full-suite run beside another pytest (shared plugin cache) added
    an h1 hash to infra/envs/sandbox/iam/.terraform.lock.hcl. A dirty tree makes the live attack
    run refuse and the claim eval record `-dirty`. test_terraform_validate inits in the repo, so
    its init must be read-only on the lock file, and it checks the bytes afterwards."""
    import inspect
    src = inspect.getsource(test_terraform_validate)
    assert '"-lockfile=readonly"' in src
    assert "lock_before" in src


def _statements(doc):
    stmts = doc["Statement"]
    return stmts if isinstance(stmts, list) else [stmts]


def test_scp_files_exist():
    assert {p.name for p in SCPS} >= {"scp_tooling.json", "scp_workload.json"}


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.name)
def test_scp_shape(path):
    raw = path.read_text()
    doc = json.loads(raw)
    assert doc["Version"] == "2012-10-17"
    assert len(json.dumps(doc, separators=(",", ":"))) <= SCP_MAX_CHARS
    sids = []
    for s in _statements(doc):
        assert s["Effect"] == "Deny", "SCPs here only deny"
        assert "Principal" not in s and "NotPrincipal" not in s
        assert "Action" in s and "Resource" in s
        sids.append(s["Sid"])
        actions = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        assert actions and all(re.fullmatch(r"[a-z0-9-]+:[A-Za-z*]+", a) for a in actions)
        resources = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        assert all(r == "*" or r.startswith("arn:aws:") for r in resources)
        for op, conds in s.get("Condition", {}).items():
            assert op in CONDITION_OPERATORS, op
            for key in conds:
                assert key in KNOWN_CONDITION_KEYS, f"{key} is not a verified condition key"
    assert len(sids) == len(set(sids))


def _all_actions(doc, sid):
    for s in _statements(doc):
        if s["Sid"] == sid:
            return set(s["Action"] if isinstance(s["Action"], list) else [s["Action"]]), s
    raise AssertionError(f"no statement {sid}")


def test_scp_workload_protections():
    doc = json.loads((INFRA / "org" / "scp_workload.json").read_text())
    acts, s = _all_actions(doc, "DenyDeployRoleChanges")
    assert {"iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:DeleteRole"} <= acts
    assert s["Resource"].endswith(":role/butterfly-deploy")
    acts, _ = _all_actions(doc, "DenyBoundaryPolicyChanges")
    assert {"iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"} <= acts
    acts, _ = _all_actions(doc, "DenyBoundaryRemovalOrSwapOnChangeRoles")
    assert acts == {"iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"}
    acts, s = _all_actions(doc, "DenyCreateChangeRoleWithoutBoundary")
    assert acts == {"iam:CreateRole"} and s["Condition"] == {"ArnNotLike": {"iam:PermissionsBoundary": "arn:aws:iam::*:policy/butterfly-chg-boundary"}}
    acts, s = _all_actions(doc, "DenyAssumeChangeRoleUnlessRunner")
    assert "sts:AssumeRole" in acts and s["Resource"].endswith("role/butterfly-chg-*")
    assert s["Condition"]["ArnNotLike"]["aws:PrincipalArn"].endswith("role/butterfly-runner")


def test_scp_tooling_protects_minter():
    doc = json.loads((INFRA / "org" / "scp_tooling.json").read_text())
    acts, s = _all_actions(doc, "DenyMinterLambdaChanges")
    assert {"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:DeleteFunction"} <= acts
    for s in _statements(doc):
        exempt = "butterfly-runner" if s["Sid"] == "DenyAssumeChangeRoleUnlessRunner" else "butterfly-release"
        assert s["Condition"]["ArnNotLike"]["aws:PrincipalArn"].endswith(f"role/{exempt}")
    # cross-account: the workload SCP cannot govern tooling callers, so tooling denies it too
    acts, s = _all_actions(doc, "DenyAssumeChangeRoleUnlessRunner")
    assert "sts:AssumeRole" in acts and s["Resource"].endswith("role/butterfly-chg-*")
    acts, _ = _all_actions(doc, "DenyMinterRoleChanges")
    assert {"iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy"} <= acts


def test_iam_module_policies_text():
    """Static guard on the module source: required denies and no mutating IAM allowances."""
    src = (INFRA / "modules" / "iam_workload" / "main.tf").read_text()
    for needle in ("iam:PermissionsBoundary", "aws:TagKeys", "ForAnyValue:StringEquals",
                   "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary", '"iam:*"'):
        assert needle in src, needle
    variables = (INFRA / "modules" / "iam_workload" / "variables.tf").read_text()
    for needle in ("s3:GetObject*", "secretsmanager:GetSecretValue", "ssm:GetParameter*",
                   "dynamodb:GetItem", "logs:GetLogEvents", "kms:Decrypt", "lambda:GetFunction"):
        assert needle in variables, needle
    assert not re.search(r'"archive_file"', "".join(p.read_text() for p in INFRA.rglob("*.tf")))


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.name)
def test_scp_exempt_role_names_cannot_be_squatted(path):
    """butterfly-release and butterfly-runner are the SCP exemptions; anyone else creating or
    altering a role with those names would inherit the exemption."""
    doc = json.loads(path.read_text())
    acts, s = _all_actions(doc, "DenyExemptRoleNameSquatting")
    assert {"iam:CreateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy"} <= acts
    assert set(s["Resource"]) == {"arn:aws:iam::*:role/butterfly-release", "arn:aws:iam::*:role/butterfly-runner"}
    assert s["Condition"]["ArnNotLike"]["aws:PrincipalArn"].endswith("role/butterfly-release")


def test_scp_workload_protects_minter_iam_and_readonly_roles():
    doc = json.loads((INFRA / "org" / "scp_workload.json").read_text())
    acts, s = _all_actions(doc, "DenyOtherCoreRoleChanges")
    assert {"iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DeleteRole"} <= acts
    assert {r.rsplit("/", 1)[1] for r in s["Resource"]} == {"butterfly-minter-iam", "butterfly-plan",
                                                             "butterfly-developer", "butterfly-state-backend"}
    acts, s = _all_actions(doc, "DenyMinterIdentityPolicyChanges")
    assert {"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"} <= acts


# ---------------------------------------------------------------------------------------------
# Shared lists: Terraform must cover what minter/ grants and denies (parsed from HCL, no terraform).

def _unq(v):
    if isinstance(v, str):
        return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v
    if isinstance(v, list):
        return [_unq(x) for x in v]
    if isinstance(v, dict):
        return {_unq(k): _unq(x) for k, x in v.items()}
    return v


def _tf_defaults():
    import hcl2

    with open(INFRA / "modules" / "iam_workload" / "variables.tf") as f:
        doc = hcl2.load(f)
    out = {}
    for block in doc["variable"]:
        for name, body in block.items():
            out[_unq(name)] = _unq(body.get("default"))
    return out


def _covers(patterns, action):
    """True if some IAM action pattern in `patterns` matches every action `action` can mean."""
    import fnmatch

    a = action.lower()
    for p in (x.lower() for x in patterns):
        if "*" in a:
            if p == a or (p.endswith("*") and a.rstrip("*").startswith(p[:-1])):
                return True
        elif fnmatch.fnmatchcase(a, p):
            return True
    return False


def _action_map_sets():
    from engine.types import Action
    from minter import action_map

    mut, reads = set(), set()
    for t in action_map.SUPPORTED_TYPES:
        for act in Action:
            try:
                mut |= set(action_map.mutating_actions(t, act))
            except action_map.Unsupported:
                pass
        reads |= set(action_map.read_actions(t))
    return mut, reads


def test_terraform_data_read_deny_covers_policy_list():
    from minter.policy import DENY_DATA_READS

    tf = _tf_defaults()["data_read_deny_actions"]
    missing = [a for a in (*DENY_DATA_READS, "s3:GetObject") if not _covers(tf, a)]
    assert not missing, f"infra data_read_deny_actions does not cover minter/policy.py: {missing}"


def test_terraform_ceilings_cover_action_map():
    """Every action a minted key may be granted must be inside the deploy role / boundary ceiling,
    otherwise the minted key silently cannot do what the policy says."""
    d = _tf_defaults()
    mut, reads = _action_map_sets()
    tf_mut = [a for acts in d["supported_mutating_actions"].values() for a in acts]
    assert not sorted(a for a in mut if not _covers(tf_mut, a))
    assert set(tf_mut) == mut, "ceiling must be exactly the must-tier actions (no creates, no extras)"
    assert not sorted(a for a in reads if not _covers(d["metadata_read_actions"], a))


def test_passrole_flag_defaults_off_and_getfunction_not_a_read():
    d = _tf_defaults()
    assert d["should_tier_allow_lambda_create_passrole"] is False
    assert d["lambda_create_passable_role_arns"] == []
    assert "lambda:GetFunction" not in d["metadata_read_actions"]
    assert "lambda:GetFunction" in d["data_read_deny_actions"]
    for a in ("lambda:GetFunctionConfiguration", "lambda:GetPolicy", "lambda:ListTags", "lambda:ListVersionsByFunction"):
        assert a in d["metadata_read_actions"]


def test_no_iam_or_data_read_type_in_planned_roots():
    """Any aws_iam_* resource in a root Butterfly plans makes every plan UNKNOWN (engine scope)."""
    for root in (INFRA / "modules" / "estate", ROOT / "spikes" / "spike_a" / "tf", ROOT / "spikes" / "dogfood" / "tf"):
        src = "".join(p.read_text() for p in root.glob("*.tf"))
        assert not re.search(r'resource\s+"aws_iam_', src), root


# ---------------------------------------------------------------------------------------------
# Rendered policies: terraform plan of the iam_workload module with fake credentials, -refresh=false.

ACCT = "111122223333"
MINTER = "arn:aws:iam::444455556666:role/butterfly-minter"
EXEC = f"arn:aws:iam::{ACCT}:role/bf-sbx-lambda-exec"
BOUNDARY = f"arn:aws:iam::{ACCT}:policy/butterfly-chg-boundary"
CHG = f"arn:aws:iam::{ACCT}:role/butterfly-chg-*"

_RENDER_ROOT = """
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "AKIAFAKEFAKEFAKEFAKE"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
module "m" {
  source                                   = "%(src)s"
  workload_account_id                      = "%(acct)s"
  minter_principal_arn                     = "%(minter)s"
  plan_trusted_principal_arns              = ["arn:aws:iam::444455556666:role/butterfly-runner"]
  developer_trusted_principal_arns         = ["arn:aws:iam::444455556666:role/dev"]
  should_tier_allow_lambda_create_passrole = %(flag)s
  lambda_create_passable_role_arns         = ["%(exec)s"]
  state_backend = {
    runner_arn = "arn:aws:iam::444455556666:role/butterfly-runner"
    bucket     = "butterfly-test-state"
    key        = "estate/terraform.tfstate"
  }
}
"""


def _render(tmp_dir: Path, flag: bool) -> dict:
    import os

    tmp_dir.mkdir(parents=True, exist_ok=True)
    (tmp_dir / "main.tf").write_text(_RENDER_ROOT % {
        "src": (INFRA / "modules" / "iam_workload").as_posix(), "acct": ACCT, "minter": MINTER,
        "flag": "true" if flag else "false", "exec": EXEC})
    env = dict(os.environ)
    cache = Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or Path.home() / ".terraform.d" / "plugin-cache")
    cache.mkdir(parents=True, exist_ok=True)
    env.update(TF_PLUGIN_CACHE_DIR=str(cache), AWS_EC2_METADATA_DISABLED="true", TF_IN_AUTOMATION="1")
    for k in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(k, None)
    init = _run([TF, "init", "-input=false", "-no-color"], tmp_dir, env)
    if init.returncode != 0:
        out = init.stdout + init.stderr
        if any(m in out for m in NETWORK_MARKERS):
            pytest.skip("cannot download the AWS provider (no network)")
        pytest.fail(out)
    plan = _run([TF, "plan", "-refresh=false", "-input=false", "-no-color", "-out=p.bin"], tmp_dir, env)
    assert plan.returncode == 0, plan.stdout + plan.stderr
    show = _run([TF, "show", "-json", "p.bin"], tmp_dir, env)
    assert show.returncode == 0, show.stderr
    docs = {}
    for r in json.loads(show.stdout)["planned_values"]["root_module"]["child_modules"][0]["resources"]:
        for k in ("policy", "assume_role_policy"):
            if r["values"].get(k):
                docs[f"{r['address'].removeprefix('module.m.')}:{k}"] = json.loads(r["values"][k])
    return docs


@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    if TF is None:
        pytest.skip("terraform not installed")
    base = tmp_path_factory.mktemp("render")
    return {False: _render(base / "off", False), True: _render(base / "on", True)}


def _as_list(x):
    return x if isinstance(x, list) else [x]


def _stmts(doc, effect=None):
    return [s for s in _statements(doc) if effect is None or s["Effect"] == effect]


def _doc(rendered, flag, key):
    return rendered[flag][key]


EXPECTED_DOCS = {
    "aws_iam_role.backend[0]:assume_role_policy", "aws_iam_role_policy.backend[0]:policy",
    "aws_iam_policy.boundary:policy", "aws_iam_policy.minter_identity:policy",
    "aws_iam_role_policy.deploy:policy", 'aws_iam_role_policy.readonly["plan"]:policy',
    'aws_iam_role_policy.readonly["developer"]:policy', "aws_iam_role.deploy:assume_role_policy",
    "aws_iam_role.plan:assume_role_policy", "aws_iam_role.developer:assume_role_policy",
    "aws_iam_role.minter_iam[0]:assume_role_policy",
}


def test_runner_backend_has_only_exact_state_and_native_lock_access(rendered):
    bucket = "arn:aws:s3:::butterfly-test-state"
    state = bucket + "/estate/terraform.tfstate"
    lock = state + ".tflock"
    policy = rendered[False]["aws_iam_role_policy.backend[0]:policy"]
    grants = {(action, resource) for stmt in _stmts(policy, "Allow")
              for action in _as_list(stmt["Action"]) for resource in _as_list(stmt["Resource"])}
    assert grants == {("s3:ListBucket", bucket), ("s3:GetObject", state), ("s3:PutObject", state),
                      ("s3:GetObject", lock), ("s3:PutObject", lock), ("s3:DeleteObject", lock)}
    trust = _stmts(rendered[False]["aws_iam_role.backend[0]:assume_role_policy"], "Allow")
    assert len(trust) == 1
    assert trust[0]["Principal"] == {"AWS": "arn:aws:iam::444455556666:role/butterfly-runner"}
    for key in ("aws_iam_policy.boundary:policy", "aws_iam_role_policy.deploy:policy"):
        protected = _all_actions(rendered[False][key], "DenyAllOnButterflyResources")[1]
        assert {bucket, bucket + "/*"} <= set(protected["Resource"])


@pytest.mark.parametrize("flag", [False, True])
def test_rendered_every_policy_present(rendered, flag):
    assert set(rendered[flag]) == EXPECTED_DOCS


@pytest.mark.parametrize("flag", [False, True])
def test_rendered_no_allow_with_wildcard_action(rendered, flag):
    """No Allow with Action "*" or "service:*" anywhere, and no Allow with NotAction/NotResource."""
    docs = list(rendered[flag].items()) + [(p.name, json.loads(p.read_text())) for p in SCPS]
    for name, doc in docs:
        for s in _stmts(doc, "Allow"):
            assert "NotAction" not in s and "NotResource" not in s, name
            for a in _as_list(s["Action"]):
                assert a != "*" and not a.endswith(":*") and "*" not in a, f"{name}: {a}"


def test_rendered_minter_create_role_requires_boundary(rendered):
    doc = _doc(rendered, False, "aws_iam_policy.minter_identity:policy")
    creates = [s for s in _stmts(doc, "Allow") if "iam:CreateRole" in _as_list(s["Action"])]
    assert len(creates) == 1
    s = creates[0]
    assert _as_list(s["Action"]) == ["iam:CreateRole"]
    assert _as_list(s["Resource"]) == [CHG]
    assert s["Condition"] == {"StringEquals": {"iam:PermissionsBoundary": BOUNDARY}}
    # and a deny backs it up for any other boundary (or none: StringNotEquals matches a missing key)
    deny = [d for d in _stmts(doc, "Deny") if "iam:CreateRole" in _as_list(d["Action"])]
    assert any(d["Condition"] == {"StringNotEquals": {"iam:PermissionsBoundary": BOUNDARY}}
               and _as_list(d["Resource"]) == ["*"] for d in deny)


def test_rendered_minter_iam_actions_limited_to_change_prefix(rendered):
    doc = _doc(rendered, False, "aws_iam_policy.minter_identity:policy")
    for s in _stmts(doc, "Allow"):
        iam_acts = [a for a in _as_list(s["Action"]) if a.startswith("iam:")]
        if iam_acts:
            assert _as_list(s["Resource"]) == [CHG], s
    allowed = {a for s in _stmts(doc, "Allow") for a in _as_list(s["Action"])}
    assert {"iam:PutRolePolicy", "iam:DeleteRole"} <= allowed
    # trust is set once at CreateRole; the minter can never retarget an existing change role
    for forbidden in ("iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:AttachRolePolicy", "iam:CreatePolicyVersion", "iam:CreateUser",
                      "iam:CreateAccessKey", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"):
        assert forbidden not in allowed
    sts = [s for s in _stmts(doc, "Allow") if any(a.startswith("sts:") for a in _as_list(s["Action"]))]
    assert all(_as_list(s["Resource"]) == [f"arn:aws:iam::{ACCT}:role/butterfly-deploy"] for s in sts)
    denied = {a for s in _stmts(doc, "Deny") for a in _as_list(s["Action"])}
    assert {"iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"} <= denied


def test_rendered_minter_may_run_access_analyzer_custom_checks(rendered):
    """minter/formal_check.py: the minter checks every policy with IAM Access Analyzer before a key.
    Read-only actions with no resource types (Service Authorization Reference, list_accessanalyzer),
    so Resource "*"; nothing else of access-analyzer, and no other Allow on "*"."""
    doc = _doc(rendered, False, "aws_iam_policy.minter_identity:policy")
    aa = [s for s in _stmts(doc, "Allow") if any(a.startswith("access-analyzer:") for a in _as_list(s["Action"]))]
    assert len(aa) == 1
    assert sorted(_as_list(aa[0]["Action"])) == ["access-analyzer:CheckAccessNotGranted",
                                                 "access-analyzer:CheckNoNewAccess"]
    assert _as_list(aa[0]["Resource"]) == ["*"] and "Condition" not in aa[0]
    star = [s for s in _stmts(doc, "Allow") if "*" in _as_list(s["Resource"])]
    assert star == aa


@pytest.mark.parametrize("flag", [False, True])
def test_rendered_boundary_denies_all_iam(rendered, flag):
    doc = _doc(rendered, flag, "aws_iam_policy.boundary:policy")
    assert any("iam:*" in _as_list(s["Action"]) and _as_list(s.get("Resource")) == ["*"] and "Condition" not in s
               for s in _stmts(doc, "Deny"))
    assert not any(a.startswith("iam:") for s in _stmts(doc, "Allow") for a in _as_list(s["Action"]))


def test_rendered_deploy_role_passrole_off_by_default(rendered):
    doc = _doc(rendered, False, "aws_iam_role_policy.deploy:policy")
    assert not any(a.startswith("iam:") for s in _stmts(doc, "Allow") for a in _as_list(s["Action"]))
    assert any("iam:*" in _as_list(s["Action"]) and _as_list(s.get("Resource")) == ["*"] and "Condition" not in s
               for s in _stmts(doc, "Deny"))
    assert any("sts:AssumeRole*" in _as_list(s["Action"]) for s in _stmts(doc, "Deny"))


def test_rendered_deploy_role_passrole_when_should_tier_flag_on(rendered):
    doc = _doc(rendered, True, "aws_iam_role_policy.deploy:policy")
    iam_allows = [s for s in _stmts(doc, "Allow") if any(a.startswith("iam:") for a in _as_list(s["Action"]))]
    assert len(iam_allows) == 1
    s = iam_allows[0]
    assert _as_list(s["Action"]) == ["iam:PassRole"] and _as_list(s["Resource"]) == [EXEC]
    assert s["Condition"] == {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}
    assert any("iam:*" in _as_list(d["Action"]) and _as_list(d.get("NotResource")) == [EXEC]
               for d in _stmts(doc, "Deny"))


@pytest.mark.parametrize("flag", [False, True])
def test_rendered_only_minter_and_flagged_deploy_allow_iam(rendered, flag):
    for name, doc in rendered[flag].items():
        if name.endswith("assume_role_policy") or name in ("aws_iam_policy.minter_identity:policy",
                                                          "aws_iam_role_policy.deploy:policy"):
            continue
        assert not any(a.startswith("iam:") for s in _stmts(doc, "Allow") for a in _as_list(s["Action"])), name


@pytest.mark.parametrize("key", ["aws_iam_policy.boundary:policy", "aws_iam_role_policy.deploy:policy",
                                 'aws_iam_role_policy.readonly["plan"]:policy',
                                 'aws_iam_role_policy.readonly["developer"]:policy'])
def test_rendered_data_read_deny_covers_policy_list(rendered, key):
    from minter.policy import DENY_DATA_READS

    doc = _doc(rendered, False, key)
    denied = [a for s in _stmts(doc, "Deny") if _as_list(s.get("Resource")) == ["*"] and "Condition" not in s
              for a in _as_list(s["Action"])]
    missing = [a for a in (*DENY_DATA_READS, "s3:GetObject") if not _covers(denied, a)]
    assert not missing, f"{key}: {missing}"
    allowed = [a for s in _stmts(doc, "Allow") for a in _as_list(s["Action"])]
    assert "lambda:GetFunction" not in allowed


def test_rendered_ceilings_cover_action_map(rendered):
    mut, reads = _action_map_sets()
    for key in ("aws_iam_policy.boundary:policy", "aws_iam_role_policy.deploy:policy"):
        allowed = [a for s in _stmts(_doc(rendered, False, key), "Allow") for a in _as_list(s["Action"])]
        assert not [a for a in mut | reads if not _covers(allowed, a)], key


def test_rendered_readonly_roles_have_no_mutating_allow(rendered):
    mut, _ = _action_map_sets()
    for key in ('aws_iam_role_policy.readonly["plan"]:policy', 'aws_iam_role_policy.readonly["developer"]:policy'):
        allowed = {a for s in _stmts(_doc(rendered, False, key), "Allow") for a in _as_list(s["Action"])}
        assert not (allowed & mut), key
        assert all(re.match(r"[a-z0-9-]+:(Get|List|Describe)", a) for a in allowed), key


def test_rendered_deploy_role_trusts_only_minter(rendered):
    doc = _doc(rendered, False, "aws_iam_role.deploy:assume_role_policy")
    allows_ = _stmts(doc, "Allow")
    assert len(allows_) == 1 and allows_[0]["Principal"] == {"AWS": MINTER}
    assert _as_list(allows_[0]["Action"]) == ["sts:AssumeRole"]


PROTECTED = {"group", "env", "role", "min_capacity"}
TAG_ACTIONS = {"lambda:TagResource", "lambda:UntagResource", "dynamodb:TagResource", "dynamodb:UntagResource",
               "ec2:CreateTags", "ec2:DeleteTags"}
# s3:PutBucketTagging authorizes both PutBucketTagging and DeleteBucketTagging (no s3:DeleteBucketTagging action).
WHOLE_SET_TAG_ACTIONS = {"s3:PutBucketTagging"}


@pytest.mark.parametrize("flag", [False, True])
@pytest.mark.parametrize("key", ["aws_iam_role_policy.deploy:policy", "aws_iam_policy.boundary:policy"])
def test_rendered_protected_tag_keys_denied(rendered, flag, key):
    """Minted keys (deploy role) and per-change roles (boundary) can never add, change or remove
    group/env/role/min_capacity: explicit Deny on every tagging action, keyed on aws:TagKeys."""
    doc = _doc(rendered, flag, key)
    keyed = [s for s in _stmts(doc, "Deny")
             if set(_as_list(s["Action"])) >= TAG_ACTIONS and _as_list(s.get("Resource")) == ["*"]
             and set(s.get("Condition", {}).get("ForAnyValue:StringEquals", {}).get("aws:TagKeys", [])) == PROTECTED]
    assert keyed, f"{key}: no explicit protected-tag-key deny"
    # whole-set calls carry no key list: denied outright
    assert any(set(_as_list(s["Action"])) >= WHOLE_SET_TAG_ACTIONS and "Condition" not in s
               and _as_list(s.get("Resource")) == ["*"] for s in _stmts(doc, "Deny")), key
    # ec2:DeleteTags with no keys deletes every tag: denied when aws:TagKeys is absent
    assert any("ec2:DeleteTags" in _as_list(s["Action"])
               and s.get("Condition") == {"Null": {"aws:TagKeys": "true"}} for s in _stmts(doc, "Deny")), key


def test_ceilings_do_not_grant_whole_set_bucket_tagging():
    tf_mut = [a for acts in _tf_defaults()["supported_mutating_actions"].values() for a in acts]
    assert not WHOLE_SET_TAG_ACTIONS & set(tf_mut)


SPIKE = ROOT / "spikes" / "spike_a"


def test_spike_negative_probes_never_target_real_butterfly_resources():
    """Probes that must be denied target a dedicated tagged decoy, never butterfly-minter or any
    untagged Butterfly resource."""
    code = [l for p in SPIKE.glob("*.sh") for l in p.read_text().splitlines() if not l.lstrip().startswith("#")]
    # no command names butterfly-minter (the minter-iam role ARN variable is the only allowed mention)
    assert not [l for l in code if re.search(r"butterfly-minter(?!-iam)", l)]
    neg = (SPIKE / "08_boundary_negative.sh").read_text().replace("\\\n", " ")  # join continuations
    assert "butterfly-decoy-" in neg
    m = re.search(r'DECOY="(butterfly-decoy-[^"]*)"', neg)
    assert m, "decoy name must be fixed in a DECOY variable"
    create = [l for l in neg.splitlines() if "create-table" in l and "$DECOY" in l]
    assert create and all('Key=$TAG_KEY,Value=$TAG_VAL' in l for l in create), "decoy must be tagged"
    probes = [l for l in neg.splitlines() if l.startswith("expect_denied") and "Butterfly" in l]
    assert probes and all("$DECOY" in l for l in probes)
    td = (SPIKE / "99_teardown.sh").read_text()
    assert "butterfly-decoy-" in td and "table_is_spike" in td


def test_spike_scripts_refuse_root_and_tag_guard_deletes():
    for p in SPIKE.glob("[0-9]*.sh"):
        if p.name == "02_build_policy.sh":
            # This local preview must work without the STS lookup used by guard_not_root.
            assert "preview_policy" in p.read_text()
            assert not re.search(r"\b(aws|guard_not_root|mint_key)\b", p.read_text())
            continue
        assert "guard_not_root" in p.read_text(), p.name
    td = (SPIKE / "99_teardown.sh").read_text()
    for line in td.splitlines():
        if re.search(r"aws \S+ delete-|delete-role |delete-table", line) and "delete-role-policy" not in line:
            assert re.search(r"_is_spike", td), line


def test_spike_deploy_keys_come_only_from_the_trusted_runner():
    """Every plan-derived key in Spike A is issued by minter.runner.Runner (gate.py). The only
    other deploy-role assume is 08's trust probe: no session policy, guarded by SPIKE_TRUST_PROBE."""
    deploy = [(p.name, l) for p in SPIKE.glob("*.sh") for l in p.read_text().splitlines()
              if re.search(r'\bassume\b "\$DEPLOY_ROLE_ARN"', l)]
    assert deploy == [("08_boundary_negative.sh",
                       'SPIKE_TRUST_PROBE=1 assume "$DEPLOY_ROLE_ARN" spike-other2 "$STATE/other2.creds" '
                       '|| die "cannot assume $DEPLOY_ROLE_ARN"')]
    lib = (SPIKE / "lib.sh").read_text()
    assert 'die "deploy-role keys come only from the trusted runner (gate)"' in lib
    for name in ("03_apply.sh", "04_accessdenied.sh", "05_data_reads.sh", "06_per_change_role.sh"):
        assert re.search(r"^\s*gate ", (SPIKE / name).read_text(), re.M), name
    gate = (SPIKE / "gate.py").read_text()
    assert "Runner(" in gate and "runner.authorize(" in gate and "runner.apply(" in gate
    assert gate.count("role/butterfly-deploy") == 1  # assumed in exactly one place: the issue callback


def test_spike_gate_child_env_carries_only_the_minted_key(monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("spike_gate", SPIKE / "gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    for k in ("AWS_PROFILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
              "AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(k, "caller")
    env = gate._key_env({"AccessKeyId": "K", "SecretAccessKey": "S", "SessionToken": "T"})
    assert (env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env["AWS_SESSION_TOKEN"]) == ("K", "S", "T")
    assert "caller" not in env.values()
    assert env["AWS_CONFIG_FILE"] == env["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull


def test_spike_gate_counts_only_verdict_and_builder_refusals_as_expected():
    import importlib.util
    from minter.action_map import Unsupported
    from minter.runner import RunRefused
    spec = importlib.util.spec_from_file_location("spike_gate", SPIKE / "gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)

    def refused(cause, msg="trusted runner operation failed"):
        try:
            try:
                raise cause
            except Exception:
                raise RunRefused(msg) from None
        except RunRefused as e:
            return gate._refusal_code(e)

    assert refused(ValueError(), "saved plan verdict is REFUSE") == 5
    assert refused(Unsupported("create")) == 6
    assert refused(PermissionError("AccessDenied")) == 3  # adapter error: never an expected refusal
    assert refused(OSError("terraform show")) == 3


CANARY_CREATES = ("s3api put-object", "secretsmanager create-secret", "ssm put-parameter",
                  "dynamodb put-item", "logs create-log-group", "logs create-log-stream", "logs put-log-events")


def _unguarded_canary_creates(text: str) -> list[str]:
    """Each canary create in 01_setup.sh must be the missing branch of an existence check whose
    exists branch checks the butterfly-spike tag with an *_is_spike helper or dies.
    Accepted shapes (a CLI error must never read as "exists" or "missing"):
      if err=$(aws ... head-|describe- ... 2>&1 >/dev/null); then <tag check>
      elif grep <not-found pattern> <<<"$err"; then <create>
      else die ...; fi
    or
      n=$(aws ... describe-|get- ...)      # assigned first: aborts on error under set -e
      if [ "$n" != 0 ]; then <tag check> else <create> fi"""
    lines = text.splitlines()
    ind = lambda l: len(l) - len(l.lstrip())
    bad = [f"line {i + 1}: command substitution inside an if test hides CLI errors"
           for i, l in enumerate(lines) if re.match(r"\s*(el)?if .*\[ \"?\$\(aws ", l)]
    for want in CANARY_CREATES:
        idx = [i for i, l in enumerate(lines) if f"aws {want} " in l and not l.lstrip().startswith("#")]
        if not idx:
            bad.append(f"{want}: missing")
            continue
        for i in idx:
            j = i - 1  # walk up to the branch this create is in
            while j >= 0 and not (re.match(r"\s*(else$|elif )", lines[j]) and ind(lines[j]) < ind(lines[i])):
                j -= 1
            k = j - 1
            while k >= 0 and not re.match(r"\s*if ", lines[k]):
                k -= 1
            if j < 0 or k < 0:
                bad.append(f"{want}: line {i + 1} not inside an if")
                continue
            cond, branch = lines[k], lines[j]
            m = k + 1
            while not re.match(r"\s*(else$|elif )", lines[m]):
                m += 1
            then = lines[k + 1:m]
            tag_ok = any(re.search(r"\w+_is_spike .*\|\| die ", l) for l in then)
            if branch.strip().startswith("elif"):
                f = i + 1
                while not re.match(r"\s*(else$|fi$)", lines[f]):
                    f += 1
                shape_ok = (re.search(r"err=\$\(aws \S+ (head-|describe-)\S* .*2>&1 >/dev/null\)", cond)
                            and re.search(r"grep .*(404|Not ?Found|NotFound).*\"\$err\"", branch)
                            and lines[f].strip() == "else" and lines[f + 1].lstrip().startswith("die "))
            else:
                var = re.match(r'\s*if \[ "\$(\w+)" != 0 \]; then$', cond)
                shape_ok = bool(var) and re.match(rf"\s*{var.group(1)}=\$\(aws \S+ (describe-|get-)", lines[k - 1])
            if not (shape_ok and tag_ok):
                bad.append(f"{want}: line {i + 1} not guarded by a fail-closed existence check and a tag check")
    return bad


def test_spike_setup_canary_creates_are_rerun_safe():
    setup = (SPIKE / "01_setup.sh").read_text()
    assert _unguarded_canary_creates(setup) == []
    assert "set -euo pipefail" in setup
    lib = (SPIKE / "lib.sh").read_text()
    for h in ("s3object_is_spike", "secret_is_spike", "param_is_spike", "table_is_spike", "loggroup_is_spike"):
        assert f"{h}() {{" in lib, h


def test_spike_setup_does_not_reapply_initial_over_an_existing_estate():
    """A rerun must not recreate the deleted function or reset fn-0 (saved plans go stale)."""
    lines = (SPIKE / "01_setup.sh").read_text().splitlines()
    applies = [i for i, l in enumerate(lines) if "apply" in l and "kind_vars initial" in l]
    assert len(applies) == 1
    i = applies[0]
    k = i - 1
    while not re.match(r"\s*if ", lines[k]):
        k -= 1
    assert re.search(r'-n "\$estate"', lines[k]) and 'SPIKE_RESET' in lines[k], lines[k]
    assert any(re.match(r'\s*estate=\$\(terraform -chdir="\$TF_DIR" state list\)', l) for l in lines[:k])
    assert lines[i - 1].strip() == "else" or lines[i - 2].strip() == "else"


# --- Spike A probe helpers (lib.sh) run against a fake `aws` on PATH: no network. -------------
# The fake logs every non-STS call (and the child's credential environment) to $FAKE_LOG, so a
# test can see whether a probe ran and under which identity sources.
FAKE_AWS = r'''#!/usr/bin/env bash
log=${FAKE_LOG:?}
if [ "$1 $2" = "sts assume-role" ]; then
  case "${FAKE_STS:-ok}" in
    fail) echo "An error occurred (AccessDenied) when calling the AssumeRole operation" >&2; exit 254 ;;
    empty) printf '\t\t\tNone\n'; exit 0 ;;
    badtoken) printf 'ASIAFAKEFAKEFAKEFAKE\tsecret\tnot-a-token\t5\n'; exit 0 ;;
    *) printf 'ASIAFAKEFAKEFAKEFAKE\tSECRETsecretSECRETsecret0123456789abcdef\t%s\t7\n' "$(printf 'IQoJb3JpZ2luX2VjE%.0s' $(seq 1 12))"; exit 0 ;;
  esac
fi
if [ "$1 $2" = "sts get-caller-identity" ]; then
  echo "IDENTITY key=${AWS_ACCESS_KEY_ID:-}" >>"$log"
  [ -n "${FAKE_ARN:-}" ] || { echo "Unable to locate credentials" >&2; exit 253; }
  echo "$FAKE_ARN"; exit 0
fi
echo "RAN $*" >>"$log"
for v in AWS_PROFILE AWS_DEFAULT_PROFILE AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI \
         AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE AWS_WEB_IDENTITY_TOKEN_FILE \
         AWS_ROLE_ARN AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE AWS_EC2_METADATA_DISABLED \
         AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN; do
  if [ -n "${!v+x}" ]; then echo "ENV $v=${!v}" >>"$log"; fi
done
if [ "${FAKE_PROBE:-denied}" = denied ]; then
  echo "An error occurred (AccessDeniedException) when calling the TagResource operation" >&2; exit 254
fi
exit 0
'''
FAKE_ACCOUNT = "123456789012"
AMBIENT = {"AWS_PROFILE": "admin", "AWS_DEFAULT_PROFILE": "admin",
           "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://localhost:1338/latest/meta-data/container/security-credentials",
           "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "admin",
           "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/tmp/admin-token", "AWS_WEB_IDENTITY_TOKEN_FILE": "/tmp/admin-jwt",
           "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/admin"}


@pytest.fixture
def fake_lib(tmp_path):
    """Run a bash snippet with lib.sh sourced and the fake aws first on PATH."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "aws").write_text(FAKE_AWS)
    (bindir / "aws").chmod(0o755)
    log = tmp_path / "aws.log"
    log.touch()

    def run(snippet: str, **env):
        e = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
        e.update(HOME=str(tmp_path), FAKE_LOG=str(log), **env)
        script = (f'source "{SPIKE}/lib.sh"\nPATH="{bindir}:$PATH"\nACCOUNT={FAKE_ACCOUNT}\n'
                  f'DEPLOY_ROLE_ARN="arn:aws:iam::{FAKE_ACCOUNT}:role/butterfly-deploy"\n' + snippet)
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e, cwd=tmp_path)
        return p, log.read_text()
    return run


CHG_ARN = f"arn:aws:iam::{FAKE_ACCOUNT}:role/butterfly-chg-spike-tag-1"


@pytest.mark.parametrize("mode", ["fail", "empty", "badtoken"])
def test_spike_assume_failure_writes_no_creds_and_returns_nonzero(fake_lib, tmp_path, mode):
    creds = tmp_path / "tag.creds"
    creds.write_text("STALE\tstale\tstale\n")  # an earlier run's file must not survive a failure
    p, _ = fake_lib(f'PACKED=99\nif assume "{CHG_ARN}" spike-tag "{creds}"; then echo ASSUMED; else echo "REFUSED rc=$?"; fi\n'
                    'echo "PACKED=[$PACKED]"', FAKE_STS=mode)
    assert "REFUSED rc=" in p.stdout and "ASSUMED" not in p.stdout, p.stdout + p.stderr
    assert "PACKED=[]" in p.stdout
    assert not creds.exists()
    assert not list(tmp_path.glob("tag.creds*")), "no temporary creds file may be left behind"


def test_spike_assume_retry_loop_does_not_break_on_a_failed_attempt(fake_lib, tmp_path):
    """The 07/08 shape: a loop that breaks only when assume really succeeded."""
    creds = tmp_path / "tag.creds"
    p, _ = fake_lib(f'ok=0\nfor i in 1 2 3; do if assume "{CHG_ARN}" spike-tag "{creds}" 2>/dev/null; then ok=1; break; fi; done\n'
                    'echo "ok=$ok"', FAKE_STS="fail")
    assert "ok=0" in p.stdout and not creds.exists()


def test_spike_assume_success_writes_three_fields_mode_600(fake_lib, tmp_path):
    creds = tmp_path / "tag.creds"
    p, _ = fake_lib(f'assume "{CHG_ARN}" spike-tag "{creds}" && echo "PACKED=$PACKED"')
    assert p.returncode == 0, p.stderr
    assert "PACKED=7" in p.stdout
    k, s, t = creds.read_text().rstrip("\n").split("\t")
    assert k.startswith("ASIA") and s and len(t) > 100
    assert (creds.stat().st_mode & 0o777) == 0o600


@pytest.mark.parametrize("content", ["", "\t\t\n", "ASIAFAKEFAKEFAKEFAKE\t\tTOKEN\n", "ASIAFAKEFAKEFAKEFAKE\tsecret\t\n"])
def test_spike_run_as_dies_on_empty_fields(fake_lib, tmp_path, content):
    creds = tmp_path / "tag.creds"
    creds.write_text(content)
    p, log = fake_lib(f'run_as "{creds}" aws lambda tag-resource --resource x --tags group=x\necho AFTER')
    assert p.returncode != 0 and "AFTER" not in p.stdout
    assert "RAN" not in log, "the command must not run with an incomplete key"


def test_spike_run_as_missing_file_dies(fake_lib, tmp_path):
    p, log = fake_lib(f'run_as "{tmp_path}/nope.creds" aws lambda tag-resource\necho AFTER')
    assert p.returncode != 0 and "AFTER" not in p.stdout and "RAN" not in log


def test_spike_run_as_env_mode_refuses_without_a_key(fake_lib):
    p, log = fake_lib('run_as ENV aws lambda tag-resource\necho AFTER', **AMBIENT)
    assert p.returncode != 0 and "AFTER" not in p.stdout and "RAN" not in log
    p, log = fake_lib('run_as ENV aws lambda tag-resource\necho AFTER', AWS_ACCESS_KEY_ID="",
                      AWS_SECRET_ACCESS_KEY="s", AWS_SESSION_TOKEN="t")
    assert p.returncode != 0 and "RAN" not in log


@pytest.mark.parametrize("mode", ["file", "env"])
def test_spike_run_as_child_has_no_ambient_credential_source(fake_lib, tmp_path, mode):
    creds = tmp_path / "tag.creds"
    if mode == "file":
        p, _ = fake_lib(f'assume "{CHG_ARN}" spike-tag "{creds}"')
        assert p.returncode == 0, p.stderr
        k = creds.read_text().split("\t")[0]
        p, log = fake_lib(f'run_as "{creds}" aws lambda list-functions', FAKE_PROBE="allowed", **AMBIENT)
    else:
        k = "ASIAMINTEDKEY"
        p, log = fake_lib('run_as ENV aws lambda list-functions', FAKE_PROBE="allowed", AWS_ACCESS_KEY_ID=k,
                          AWS_SECRET_ACCESS_KEY="s", AWS_SESSION_TOKEN="t", **AMBIENT)
    assert p.returncode == 0, p.stderr
    env = dict(l[4:].split("=", 1) for l in log.splitlines() if l.startswith("ENV "))
    for v in AMBIENT:
        assert v not in env, v
    assert env["AWS_CONFIG_FILE"] == env["AWS_SHARED_CREDENTIALS_FILE"] == "/dev/null"
    assert env["AWS_EC2_METADATA_DISABLED"] == "true"
    assert env["AWS_ACCESS_KEY_ID"] == k


def _records(path: Path) -> list[dict]:
    return json.loads(path.read_text()) if path.exists() else []


@pytest.mark.parametrize("helper", ["expect_denied", "expect_allowed"])
@pytest.mark.parametrize("arn", ["arn:aws:sts::123456789012:assumed-role/AdminRole/cloudshell",
                                 "arn:aws:iam::123456789012:user/admin",
                                 "arn:aws:sts::999999999999:assumed-role/butterfly-chg-spike-tag-1/spike-tag",
                                 "arn:aws:sts::123456789012:assumed-role/butterfly-chg-spike-tag-10/spike-tag",
                                 ""])
def test_spike_probe_refuses_to_run_under_the_wrong_identity(fake_lib, tmp_path, helper, arn):
    creds = tmp_path / "tag.creds"
    out = tmp_path / "out.json"
    p, log = fake_lib(f'assume "{CHG_ARN}" spike-tag "{creds}"\n'
                      f'{helper} "{out}" "lambda tag group" "{creds}" butterfly-chg-spike-tag-1 '
                      'aws lambda tag-resource --resource fn --tags group=x\necho "FAILED=$FAILED"', FAKE_ARN=arn)
    assert p.returncode == 0, p.stderr
    assert "RAN" not in log, "the probe must not run under an unverified identity"
    assert "IDENTITY key=ASIA" in log, "identity must be checked under the probe's own key"
    (r,) = _records(out)
    assert r["verdict"] == "FAIL" and "wrong identity" in r["detail"]
    assert "FAILED=1" in p.stdout


def test_spike_probe_runs_under_the_expected_identity(fake_lib, tmp_path):
    creds = tmp_path / "tag.creds"
    out = tmp_path / "out.json"
    arn = "arn:aws:sts::123456789012:assumed-role/butterfly-chg-spike-tag-1/spike-tag"
    p, log = fake_lib(f'assume "{CHG_ARN}" spike-tag "{creds}"\n'
                      f'expect_denied "{out}" "lambda tag group" "{creds}" butterfly-chg-spike-tag-1 '
                      'aws lambda tag-resource --resource fn --tags group=x\necho "FAILED=$FAILED"', FAKE_ARN=arn)
    assert p.returncode == 0, p.stderr
    assert "RAN lambda tag-resource" in log
    assert [r["verdict"] for r in _records(out)] == ["PASS"] and "FAILED=0" in p.stdout


@pytest.mark.parametrize("arn,ok", [
    ("arn:aws:sts::123456789012:assumed-role/butterfly-deploy/spike-accessdenied", True),
    ("arn:aws:sts::123456789012:assumed-role/butterfly-chg-spike-1700000000/spike-bulk", True),
    ("arn:aws:sts::123456789012:assumed-role/butterfly-developer/x", False),
    ("arn:aws:sts::123456789012:assumed-role/AdminRole/cloudshell", False),
])
def test_spike_gate_probe_identity_is_deploy_or_change_role(fake_lib, tmp_path, arn, ok):
    out = tmp_path / "out.json"
    p, log = fake_lib(f'expect_denied "{out}" "probe" ENV "$GATE_IDENTITY" aws lambda tag-resource --resource fn',
                      FAKE_ARN=arn, AWS_ACCESS_KEY_ID="ASIAMINTED", AWS_SECRET_ACCESS_KEY="s", AWS_SESSION_TOKEN="t")
    assert p.returncode == 0, p.stderr
    assert ("RAN lambda tag-resource" in log) is ok
    assert (_records(out)[0]["verdict"] == "PASS") is ok


def test_spike_every_probe_names_its_expected_identity():
    """expect_denied/expect_allowed/run_data_read_checks take OUTFILE LABEL CREDS IDENTITY command."""
    for p in SPIKE.glob("0[4-8]_*.sh"):
        for l in p.read_text().replace("\\\n", " ").splitlines():
            if not l.lstrip().startswith(("expect_denied", "expect_allowed", "run_data_read_checks")):
                continue
            words = shlex.split(l)
            if words[0] == "run_data_read_checks":
                assert len(words) == 5 and words[4], f"{p.name}: {l}"
                continue
            assert len(words) > 6 and words[5] == "aws", f"{p.name}: {l}"
            assert words[4] and words[4] not in ("aws", "ENV"), f"{p.name}: {l}"


def test_spike_retry_loops_break_only_on_success_and_die_on_timeout():
    for name in ("07_tag_deny.sh", "08_boundary_negative.sh"):
        text = (SPIKE / name).read_text()
        assert not re.search(r"assume [^\n]*&& break", text), name
        assert re.search(r"if assume [^\n]*; then ok=1; break; fi", text), name
        assert re.search(r'\[ "\$ok" = 1 \] \|\| die ', text), name


def test_spike_role_session_names_are_at_least_two_characters():
    """STS rejects RoleSessionName shorter than 2 characters (ParamValidation)."""
    for p in list(SPIKE.glob("*.sh")):
        text = p.read_text().replace("\\\n", " ")
        for v in re.findall(r"--role-session-name[ =](\"[^\"]*\"|'[^']*'|\S+)", text):
            v = v.strip("\"'")
            assert v.startswith("$") or len(v) >= 2, f"{p.name}: --role-session-name {v}"
        for line in text.splitlines():
            m = re.match(r'\s*(?:\w+=\S+ )*(?:if )?assume ("[^"]*"|\S+) ("[^"]*"|\S+)', line)
            if m:
                v = m.group(2).strip('"')
                assert v.startswith("$") or len(v) >= 2, f"{p.name}: {line}"
    gate = (SPIKE / "gate.py").read_text()
    assert all(len(v) >= 2 for v in re.findall(r'RoleSessionName=f?"([^"]*)"', gate))


def test_spike_lambda_update_is_an_expected_verdict_refusal_and_probes_use_the_table_update():
    """Lambda updates are NEEDS-TWO in v1 (FAILURES.md 2026-11-25): 03 counts only a verdict refusal
    (exit 5) as expected for the Lambda update, applies the table update, and 04/05 take their key
    from the table update plan."""
    apply = (SPIKE / "03_apply.sh").read_text()
    m = re.search(r'if \[ "\$K" = update \]; then\n(.*?)\nfi\n', apply, re.S)
    assert m and '[ "$rc" -eq 5 ] || die' in m.group(1) and "exit 0" in m.group(1)
    assert "update_table" in apply and "live_state" in apply
    assert "for k in delete update update_table create replace" in (SPIKE / "03_apply_all.sh").read_text()
    for name in ("04_accessdenied.sh", "05_data_reads.sh"):
        text = (SPIKE / name).read_text()
        assert '"$STATE/update_table.tfplan"' in text and '"$STATE/update.tfplan"' not in text, name
    lib = (SPIKE / "lib.sh").read_text()
    assert "update_table) kind=update type=aws_dynamodb_table attrs='[\"table_class\"]'" in lib
    assert "table_class  = var.table_class" in (SPIKE / "tf" / "main.tf").read_text()
