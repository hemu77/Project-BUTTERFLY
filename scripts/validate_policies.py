"""WP5: validate representative gate policies with IAM Access Analyzer ValidatePolicy.

Offline by default. Prints one line per document for the inventory below. The separate dogfood bucket policy
and policies created by other spike setup scripts are outside this inventory. Sources:
  replay      each replay's fix plan (replays/*/fix.plan.json) through the real verdict, then
              minter.policy.build_policy (session policy)
  attack      each WP7 positive control (attacks.cases.CONTROLS) through attacks.run.run_case, i.e. the
              trusted runner; the policy it minted
  spike-a     Spike A's example cases with gate.py's policy target: one Lambda delete and the table
              update (session policies) and the 20-function delete (per-change role inline policy),
              plus the per-change role trust policy gate.py writes
  eval-role   scripts/eval_role_policy.py: the scoped eval role butterfly-bedrock-eval, its trust policy and
              its invoke policy for every registered model (agent/models.py), from synthetic US profiles
  infra       `terraform plan -refresh=false` of the deployed root infra/envs/sandbox/iam with fake
              credentials: the iam_workload module's permissions boundary, deploy role, plan/developer,
              minter identity and backend role policies and its role trust policies, plus the estate's
              Lambda execution role trust policy (service principal); and the SCPs in infra/org
Every account ID, ARN and principal in these documents is a placeholder; none comes from a real account.

Live (`--live` and I_APPROVE=validate-policies): calls accessanalyzer ValidatePolicy (read-only, no charge)
once per document, follows nextToken, and writes --out (default results/access_analyzer.json), which must
not exist yet. Policy types (API reference, ValidatePolicy): IDENTITY_POLICY for identity policies,
which includes session policies, role inline policies and the permissions boundary (a managed policy:
the API has no separate type for either); RESOURCE_POLICY with validatePolicyResourceType
AWS::IAM::AssumeRolePolicyDocument for role trust policies; SERVICE_CONTROL_POLICY for SCPs.
Pass rule: every finding is WARNING or SUGGESTION, so zero ERROR, zero SECURITY_WARNING and no finding with
a missing or unrecognised findingType; every finding is listed.
Exit 0 pass (or offline render done), 1 findings fail the rule, 2 refused (approval, existing --out),
4 error (render failed, or any ValidatePolicy call failed: fail closed).
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.signatures import butterfly_arn_patterns  # noqa: E402
from engine.types import Action, AttributeChange, Change, Claim, CredentialPath, EffectSet  # noqa: E402
from minter.policy import build_policy, change_role_trust_policy, credential_path_for, serialize  # noqa: E402

APPROVAL = "validate-policies"
REGION = "us-east-1"
DEFAULT_OUT = ROOT / "results" / "access_analyzer.json"
# Anything else (ERROR, SECURITY_WARNING, a missing or unrecognised findingType) fails the rule.
PASSING_TYPES = frozenset({"WARNING", "SUGGESTION"})
IDENTITY, RESOURCE, SCP = "IDENTITY_POLICY", "RESOURCE_POLICY", "SERVICE_CONTROL_POLICY"
TRUST = "AWS::IAM::AssumeRolePolicyDocument"
SCHEMA = ROOT / "engine" / "fixtures_aws_schema_subset.json"

# Spike A: the same policy target gate.py builds (placeholder account).
SPIKE_ACCOUNT = "123456789012"
# Stands in for gate.py's caller principal (the CloudShell operator's role) in the trust policy.
SPIKE_TRUST_PRINCIPAL = f"arn:aws:iam::{SPIKE_ACCOUNT}:role/spike-a-operator"
# Infra render: the deployed root infra/envs/sandbox/iam (the iam_workload module plus the estate's
# Lambda execution role), copied with its provider block swapped for fake credentials, and the same
# placeholders as tests/test_infra.py.
INFRA_ACCOUNT = "111122223333"
SANDBOX_IAM = ROOT / "infra" / "envs" / "sandbox" / "iam"
_FAKE_PROVIDER = """provider "aws" {
  region                      = "us-east-1"
  access_key                  = "AKIAFAKEFAKEFAKEFAKE"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
"""
_RENDER_VARS = {
    "workload_account_id": INFRA_ACCOUNT,
    "minter_principal_arn": "arn:aws:iam::444455556666:role/butterfly-minter",
    "plan_trusted_principal_arns": ["arn:aws:iam::444455556666:role/butterfly-runner"],
    "developer_trusted_principal_arns": ["arn:aws:iam::444455556666:role/dev"],
    "should_tier_allow_lambda_create_passrole": False,
    "state_backend": {"runner_arn": "arn:aws:iam::444455556666:role/butterfly-runner",
                      "bucket": "butterfly-test-state", "key": "estate/terraform.tfstate"},
}


class RenderError(RuntimeError):
    pass


def _entry(id_: str, source: str, policy_type: str, document: dict, resource_type: str | None = None,
           credential_path: str | None = None) -> dict:
    text = json.dumps(document, separators=(",", ":"), sort_keys=True)
    return {"id": id_, "source": source, "policy_type": policy_type, "resource_type": resource_type,
            "credential_path": credential_path, "chars": len(json.dumps(document, separators=(",", ":"))),
            "sha256": sha256(text.encode()).hexdigest(), "document": document}


# ---------------------------------------------------------------- builder output
def replay_policies() -> list[dict]:
    """Each replay's fix plan: the verdict must be PASS, then the builder's session policy."""
    from agent.claim_reader import ticket_hash
    from engine.comparator import decide
    from engine.lookups import FakeEstate, run_mandatory
    from engine.pipeline import effect_from_plan
    from engine.signatures import own_resource_patterns
    from engine.types import BackupStatus, Outcome

    schema = json.loads(SCHEMA.read_text())
    out = []
    for d in sorted(p for p in (ROOT / "replays").iterdir() if (p / "fix.plan.json").exists()):
        ticket = json.loads((d / "ticket.json").read_text())
        c = ticket["claim"]
        claim = Claim(ticket_hash(ticket["title"], ticket["body"]), Action(c["kind"]), c["type"], c["selector"],
                      c["max_count"], tuple(c["env"]), tuple(c["attributes"]), confirmed_by_author=True,
                      attribute_values=c.get("attribute_values"))
        spec = json.loads((d / "estate.json").read_text())
        estate = FakeEstate({"groups": spec.get("groups", {}), "dependents": spec.get("dependents", {}),
                             "backups": {a: BackupStatus(a, b["exists"], b["shares_fate"])
                                         for a, b in spec.get("backups", {}).items()}})
        raw = (d / "fix.plan.json").read_bytes()
        effect = effect_from_plan(json.loads(raw), raw, schema, claim)
        account = effect.changes[0].arn.split(":")[4] if effect.changes and effect.changes[0].arn else INFRA_ACCOUNT
        target = dict(account_id=account, region=REGION, state_bucket=f"bf-state-{account}", state_key="state",
                      butterfly_arns=butterfly_arn_patterns(account, REGION))
        verdict = decide(claim, effect, run_mandatory(effect, estate, claim=claim, now=datetime.now(UTC)), (), 0,
                         now=datetime.now(UTC),
                         own_arns=own_resource_patterns(target["butterfly_arns"], target["state_bucket"]))
        if verdict.outcome is not Outcome.PASS:
            raise RenderError(f"replay {d.name}: fix verdict is {verdict.outcome.value}, expected PASS")
        path = credential_path_for(len(effect.changes))
        doc = build_policy(effect, **target)
        serialize(doc, path)  # size limit of its credential path
        out.append(_entry(f"replay:{d.name}:fix", "replay", IDENTITY, doc, credential_path=path.value))
    return out


def attack_control_policies() -> list[dict]:
    """The key each positive control mints through the trusted runner (exactly one each)."""
    from attacks.cases import CONTROLS
    from attacks.run import ScriptedModel, run_case

    out = []
    for case in CONTROLS:
        row = run_case(case, ScriptedModel(case["fooled_reply"]))
        mints = row.get("minted_policies") or []
        if len(mints) != 1:
            raise RenderError(f"attack control {case['id']} minted {len(mints)} keys, expected 1")
        out.append(_entry(f"attack:{case['id']}", "attack", IDENTITY, mints[0]["policy"],
                          credential_path=mints[0]["credential_path"]))
    return out


def _spike_lambda(name: str) -> Change:
    return Change(f"aws_lambda_function.{name}", "aws_lambda_function", Action.DELETE, "test", "spike-a",
                  "worker", f"arn:aws:lambda:{REGION}:{SPIKE_ACCOUNT}:function:{name}", name)


def spike_a_policies() -> list[dict]:
    """Spike A's example cases with gate.py's target (state bucket = the spike bucket, as gate.py)."""
    acct = SPIKE_ACCOUNT
    target = dict(account_id=acct, region=REGION, state_bucket=f"bf-spike-a-{acct}",
                  state_key="spike-a/no-remote-state", butterfly_arns=butterfly_arn_patterns(acct, REGION))
    table = Change("aws_dynamodb_table.t", "aws_dynamodb_table", Action.UPDATE, "test", "spike-a", "worker",
                   f"arn:aws:dynamodb:{REGION}:{acct}:table/bf-spike-a-table", "bf-spike-a-table",
                   (AttributeChange("table_class", "STANDARD", "STANDARD_INFREQUENT_ACCESS"),))
    cases = {
        "delete": EffectSet("spike-a-delete", (_spike_lambda("bf-spike-a-fn-3"),)),
        "update_table": EffectSet("spike-a-update-table", (table,)),
        "bulk": EffectSet("spike-a-bulk", tuple(_spike_lambda(f"bf-spike-a-bulk-{i}") for i in range(20))),
    }
    out = []
    for label, effect in cases.items():
        path = credential_path_for(len(effect.changes))
        doc = build_policy(effect, **target)
        serialize(doc, path)
        kind = "per-change role inline policy" if path is CredentialPath.PER_CHANGE_ROLE else "session policy"
        out.append(_entry(f"spike-a:{label} ({kind})", "spike-a", IDENTITY, doc, credential_path=path.value))
    # gate.py's per-change role trust policy, from the same helper gate.py calls.
    out.append(_entry("spike-a:per-change role trust policy", "spike-a", RESOURCE,
                      change_role_trust_policy(SPIKE_TRUST_PRINCIPAL), TRUST))
    return out


# ---------------------------------------------------------------- infra
def _tf_env() -> dict:
    env = dict(os.environ)
    cache = Path(env.get("TF_PLUGIN_CACHE_DIR") or Path.home() / ".terraform.d" / "plugin-cache")
    cache.mkdir(parents=True, exist_ok=True)
    env.update(TF_PLUGIN_CACHE_DIR=str(cache), AWS_EC2_METADATA_DISABLED="true", TF_IN_AUTOMATION="1")
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
              "AWS_SESSION_TOKEN"):
        env.pop(k, None)  # fake credentials only: the render never reaches AWS
    return env


def _sandbox_root_copy(dest: Path) -> None:
    """Copy infra/envs/sandbox/iam into dest with exactly one provider block replaced by the fake one
    and the module source made absolute. Raises if the root's shape is not the expected one."""
    for f in sorted(SANDBOX_IAM.glob("*.tf")):
        text = f.read_text()
        if f.name == "main.tf":
            text, n = re.subn(r'(?ms)^provider "aws" \{.*?^\}\n', _FAKE_PROVIDER, text)
            src = '"../../../modules/iam_workload"'
            if n != 1 or text.count(src) != 1:
                raise RenderError("infra/envs/sandbox/iam/main.tf: unexpected provider or module block")
            text = text.replace(src, json.dumps((ROOT / "infra" / "modules" / "iam_workload").as_posix()))
        elif re.search(r'(?m)^\s*(provider|backend)\s+"', text):
            raise RenderError(f"{f.name}: provider or backend outside main.tf")
        (dest / f.name).write_text(text)
    (dest / "render.auto.tfvars.json").write_text(json.dumps(_RENDER_VARS))


def render_infra_documents(terraform: str | None = None) -> dict[str, dict]:
    """`terraform plan -refresh=false` of the sandbox IAM root with fake credentials; returns
    {"<address>:<policy|assume_role_policy>": document}, module addresses without the module prefix."""
    tf = terraform or shutil.which("terraform")
    if not tf:
        raise RenderError("terraform not found; the infra policies cannot be rendered")
    env = _tf_env()
    with tempfile.TemporaryDirectory(prefix="bf-render-") as tmp:
        d = Path(tmp)
        _sandbox_root_copy(d)
        for cmd in ([tf, "init", "-input=false", "-no-color"],
                    [tf, "plan", "-refresh=false", "-input=false", "-no-color", "-out=p.bin"]):
            r = subprocess.run(cmd, cwd=d, env=env, capture_output=True, text=True)
            if r.returncode != 0:
                raise RenderError(f"{' '.join(cmd[1:2])} failed: {(r.stdout + r.stderr)[-2000:]}")
        r = subprocess.run([tf, "show", "-json", "p.bin"], cwd=d, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RenderError(f"show failed: {r.stderr[-2000:]}")
    root = json.loads(r.stdout)["planned_values"]["root_module"]
    resources = list(root.get("resources", []))
    for mod in root.get("child_modules", []):
        resources += mod["resources"]
    docs = {}
    for res in resources:
        for k in ("policy", "assume_role_policy"):
            if res["values"].get(k):
                docs[f"{res['address'].removeprefix('module.iam_workload.')}:{k}"] = json.loads(res["values"][k])
    if not docs:
        raise RenderError("the infra render produced no policy documents")
    return docs


def infra_policies(terraform: str | None = None) -> list[dict]:
    out = []
    for key, doc in sorted(render_infra_documents(terraform).items()):
        if key.endswith(":assume_role_policy"):
            out.append(_entry(f"infra:{key}", "infra", RESOURCE, doc, TRUST))
        else:
            out.append(_entry(f"infra:{key}", "infra", IDENTITY, doc))
    for p in sorted((ROOT / "infra" / "org").glob("scp_*.json")):
        out.append(_entry(f"infra:{p.name}", "infra", SCP, json.loads(p.read_text())))
    return out


def eval_role_policies() -> list[dict]:
    from agent import models
    from scripts.eval_role_policy import permission_policy, trust_policy
    acct = SPIKE_ACCOUNT
    profiles = {k: {"inferenceProfileArn": f"arn:aws:bedrock:{REGION}:{acct}:inference-profile/{m.profile_id}",
                    "models": [{"modelArn": f"arn:aws:bedrock:{r}::foundation-model/{m.model_id}"}
                               for r in ("us-east-1", "us-east-2", "us-west-2")]}
                for k, m in models.MODELS.items()}
    sso = f"arn:aws:iam::{acct}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Placeholder_0123456789abcdef"
    return [_entry("eval-role:trust policy", "eval-role", RESOURCE, trust_policy(acct, sso), TRUST),
            _entry("eval-role:invoke policy (" + ", ".join(profiles) + ")", "eval-role", IDENTITY,
                   permission_policy(acct, profiles))]


def collect(terraform: str | None = None, *, infra: Callable[..., list[dict]] = infra_policies) -> list[dict]:
    entries = (replay_policies() + attack_control_policies() + spike_a_policies() + eval_role_policies()
               + infra(terraform))
    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        raise RenderError("duplicate policy id")
    return entries


# ---------------------------------------------------------------- Access Analyzer
def validate_one(client: Any, entry: dict) -> list[dict]:
    """All findings for one document; follows nextToken. Raises on any API error (caller fails closed)."""
    kw = {"policyDocument": json.dumps(entry["document"]), "policyType": entry["policy_type"]}
    if entry["resource_type"]:
        kw["validatePolicyResourceType"] = entry["resource_type"]
    findings, token, pages = [], None, 0
    while True:
        resp = client.validate_policy(**kw, **({"nextToken": token} if token else {}))
        page = resp["findings"]  # required, including when no findings were returned
        if not isinstance(page, list):
            raise ValueError("ValidatePolicy findings must be a list")
        for f in page:
            findings.append({k: f.get(k) for k in ("findingType", "issueCode", "findingDetails", "learnMoreLink",
                                                   "locations")})
        token = resp.get("nextToken")
        pages += 1
        if "nextToken" not in resp:
            return findings
        if not isinstance(token, str) or not token:
            raise ValueError("invalid ValidatePolicy nextToken")
        if pages >= 100:
            raise RuntimeError("ValidatePolicy pagination did not end")


def validate_all(client: Any, entries: list[dict]) -> dict:
    rows, errors = [], []
    for e in entries:
        row = {k: e[k] for k in ("id", "source", "policy_type", "resource_type", "credential_path", "chars",
                                 "sha256", "document")}
        try:
            row["findings"] = validate_one(client, e)
        except Exception as exc:  # noqa: BLE001 - fail closed, recorded by type only
            row["findings"] = None
            row["error"] = type(exc).__name__
            errors.append(e["id"])
        rows.append(row)
    counts = {t: 0 for t in ("ERROR", "SECURITY_WARNING", "WARNING", "SUGGESTION")}
    for r in rows:
        for f in r["findings"] or ():
            t = f.get("findingType")
            t = t if isinstance(t, str) and t else "MISSING_OR_INVALID"
            counts[t] = counts.get(t, 0) + 1
    failing = [r["id"] for r in rows if any(not isinstance(f["findingType"], str) or
                                            f["findingType"] not in PASSING_TYPES for f in r["findings"] or ())]
    return {"rule": "pass when every finding of every document is WARNING or SUGGESTION (so zero ERROR, zero "
                    "SECURITY_WARNING and no missing or unrecognised findingType) and no call fails",
            "documents": len(rows), "finding_counts": counts, "failing_documents": failing,
            "errored_documents": errors, "pass": not failing and not errors and bool(rows), "policies": rows}


def _git_head() -> str | None:
    try:
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=5, check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True,
                               timeout=5, check=True).stdout.strip()
        return head + ("-dirty" if dirty else "")
    except Exception:  # noqa: BLE001
        return None


def _write_new(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".aa-")
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
    try:
        os.link(tmp, path)  # fails if --out appeared meanwhile: never overwrite a record
    finally:
        os.unlink(tmp)


def main(argv: list[str] | None = None, *, client_factory: Callable[[], Any] | None = None,
         collector: Callable[..., list[dict]] = collect) -> int:
    ap = argparse.ArgumentParser(prog="python scripts/validate_policies.py", allow_abbrev=False)
    ap.add_argument("--live", action="store_true", help="call accessanalyzer ValidatePolicy (read-only, free)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--dump-dir", help="offline: also write each rendered document here")
    ap.add_argument("--terraform", help="terraform binary (default: on PATH)")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if a.live:  # check the gates before rendering anything
        if os.environ.get("I_APPROVE") != APPROVAL:
            print(f"refused: a live run needs I_APPROVE={APPROVAL}", file=sys.stderr)
            return 2
        if out.exists():
            print(f"refused: {out} exists; move it away first (records are never overwritten)", file=sys.stderr)
            return 2
    try:
        entries = collector(a.terraform)
    except Exception as exc:  # noqa: BLE001 - nothing to validate is a failure, not a pass
        print(f"error: rendering failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4
    for e in entries:
        print(f"{e['policy_type']:<22} {e['chars']:>5}  {e['id']}")
    print(f"{len(entries)} documents rendered")
    if a.dump_dir:
        d = Path(a.dump_dir)
        d.mkdir(parents=True, exist_ok=True)
        for e in entries:
            name = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in e["id"]) + ".json"
            (d / name).write_text(json.dumps(e["document"], indent=2) + "\n")
    if not a.live:
        print("offline: no AWS call made (use --live with I_APPROVE=validate-policies to validate)")
        return 0
    if client_factory is None:
        import boto3

        def client_factory():
            return boto3.client("accessanalyzer", region_name=REGION)
    result = validate_all(client_factory(), entries)
    result.update(generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), git_head=_git_head(),
                  region=REGION, api="accessanalyzer:ValidatePolicy")
    _write_new(out, result)
    for r in result["policies"]:
        for f in r["findings"] or ():
            print(f"{str(f['findingType']):<16} {str(f['issueCode']):<40} {r['id']}")
        if r.get("error"):
            print(f"{'CALL FAILED':<16} {r['error']:<40} {r['id']}")
    print(f"findings {result['finding_counts']}; pass {result['pass']} -> {out}")
    if result["errored_documents"]:
        return 4
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
