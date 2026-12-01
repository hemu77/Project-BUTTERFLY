"""Rebuild each corpus case's plan.json with the real Terraform binary and the offline provider mirror.

Not run by the tests (they read the committed JSON). For each case directory under corpus/cases:

1. `before.tf` (the sandbox resources as they stand) is planned from an empty state. Its planned
   values become a synthetic local state; values Terraform only knows after apply (ARNs, IDs,
   computed defaults) are filled with what AWS returns for a fresh resource of that shape
   (FILL below, else an empty value of the schema type).
2. `before.tf` is planned again against that state. The plan must be empty: this proves that every
   change in the case's plan comes from the edit, not from the synthetic state.
3. `after.tf` (the same resources with the pull request's edit applied, or without the deleted
   resources) is planned against the state with `-refresh=false`; `terraform show -json` of that
   saved plan is written to plan.json, without its timestamp so rebuilds are byte-stable.
   case.json may set `provider_block` (provider arguments such as default_tags, for both plans)
   and `provider_block_after` (for the edited plan only, when the pull request edits the provider).

Needs Terraform and the provider mirror at /tmp/pd (the one tests/test_saved_plan_native.py uses).

    python corpus/build_plans.py [case-id ...]
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "corpus" / "cases"
MIRROR = Path("/tmp/pd")
ACCT = "111122223333"
REGION = "us-east-1"
PROVIDER = 'provider["registry.terraform.io/hashicorp/aws"]'
PROVIDER_KEY = "registry.terraform.io/hashicorp/aws"

HEADER = '''
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 5.100.0" }
  }
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fixture"
  secret_key                  = "fixture"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
%s}
'''


def _fill(rtype: str, after: dict[str, Any]) -> dict[str, Any]:
    """Values AWS reports for a fresh resource, by type. Keys not listed get an empty value."""
    name = after.get("function_name") or after.get("name") or after.get("bucket") or "x"
    if rtype == "aws_lambda_function":
        arn = f"arn:aws:lambda:{REGION}:{ACCT}:function:{name}"
        return {
            "id": name, "arn": arn, "architectures": ["x86_64"],
            "code_sha256": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            "ephemeral_storage": [{"size": 512}],
            "invoke_arn": f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/{arn}/invocations",
            "last_modified": "2026-11-01T00:00:00.000+0000",
            "logging_config": [{"application_log_level": "", "log_format": "Text",
                                "log_group": f"/aws/lambda/{name}", "system_log_level": ""}],
            "qualified_arn": f"{arn}:$LATEST",
            "qualified_invoke_arn": f"arn:aws:apigateway:{REGION}:lambda:path/2015-03-31/functions/{arn}:$LATEST/invocations",
            "source_code_hash": "", "source_code_size": 1024,
            "tracing_config": [{"mode": "PassThrough"}], "version": "$LATEST",
        }
    if rtype == "aws_dynamodb_table":
        return {
            "id": name, "arn": f"arn:aws:dynamodb:{REGION}:{ACCT}:table/{name}",
            "point_in_time_recovery": [{"enabled": False, "recovery_period_in_days": 0}],
            "server_side_encryption": [], "stream_arn": "", "stream_label": "", "stream_view_type": "",
            "ttl": [{"attribute_name": "", "enabled": False}],
        }
    if rtype == "aws_s3_bucket":
        return {
            "id": name, "arn": f"arn:aws:s3:::{name}", "bucket_domain_name": f"{name}.s3.amazonaws.com",
            "bucket_regional_domain_name": f"{name}.s3.{REGION}.amazonaws.com", "bucket_prefix": "",
            "hosted_zone_id": "Z3AQBSTGFYJSTF", "region": REGION, "request_payer": "BucketOwner",
            "acceleration_status": "", "acl": None, "policy": "", "object_lock_enabled": False,
            "versioning": [{"enabled": False, "mfa_delete": False}],
            "server_side_encryption_configuration": [{"rule": [{
                "apply_server_side_encryption_by_default": [{"kms_master_key_id": "", "sse_algorithm": "AES256"}],
                "bucket_key_enabled": False}]}],
        }
    if rtype == "aws_security_group":
        return {"id": "sg-0" + hashlib.sha256(name.encode()).hexdigest()[:16],
                "arn": f"arn:aws:ec2:{REGION}:{ACCT}:security-group/sg-0" + hashlib.sha256(name.encode()).hexdigest()[:16],
                "owner_id": ACCT, "name_prefix": "", "egress": [], "ingress": []}
    if rtype == "aws_s3_bucket_lifecycle_configuration":
        return {"id": after.get("bucket", "x"), "expected_bucket_owner": "",
                "transition_default_minimum_object_size": "all_storage_classes_128K"}
    if rtype == "aws_s3_bucket_policy":
        return {"id": after.get("bucket", "x")}
    return {}


def _empty(attr_type: Any) -> Any:
    if isinstance(attr_type, list) and attr_type and attr_type[0] in ("list", "set"):
        return []
    if isinstance(attr_type, list) and attr_type and attr_type[0] == "map":
        return {}
    return {"string": "", "bool": False, "number": 0}.get(attr_type) if isinstance(attr_type, str) else None


def _resolve(value: Any, unknown: Any, fill: Any, block: dict) -> Any:
    """Replace every unknown in a planned value: the fill value if given, else an empty value."""
    if unknown is True:
        return fill
    if isinstance(unknown, dict) and isinstance(value, dict):
        out = dict(value)
        for k, u in unknown.items():
            sub = (block.get("block_types") or {}).get(k, {}).get("block", {})
            f = fill.get(k) if isinstance(fill, dict) else None
            out[k] = _resolve(value.get(k), u, f, sub)
        return out
    if isinstance(unknown, list) and isinstance(value, list):
        return [_resolve(v, unknown[i] if i < len(unknown) else False, None, block) for i, v in enumerate(value)]
    return value


def _state_attrs(rtype: str, after: dict, unknown: dict, schema: dict) -> dict:
    block = schema["block"]
    fill = _fill(rtype, after)
    attrs = dict(after)
    for k, u in unknown.items():
        sub = (block.get("block_types") or {}).get(k, {}).get("block", {})
        if u is True or (isinstance(u, (dict, list)) and json.dumps(u).count("true")):
            default = fill[k] if k in fill else _empty((block.get("attributes") or {}).get(k, {}).get("type"))
            attrs[k] = default if u is True else _resolve(after.get(k), u, fill.get(k), sub)
    for k, v in fill.items():  # computed values the planned create left null
        if attrs.get(k) is None and k in (block.get("attributes") or {}):
            attrs[k] = v
    return attrs


def _tf(terraform: str, work: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([terraform, *args], cwd=work, check=True, capture_output=True, timeout=600)


def _plan(terraform: str, work: Path, config: str, out: str) -> dict:
    (work / "main.tf").write_text(config)
    _tf(terraform, work, "plan", "-refresh=false", "-input=false", "-lock=false", f"-out={out}")
    return json.loads(_tf(terraform, work, "show", "-json", out).stdout)


def build(case: Path, terraform: str, schemas: dict) -> dict:
    meta = json.loads((case / "case.json").read_text())
    header = HEADER % meta.get("provider_block", "")
    header_after = HEADER % meta.get("provider_block_after", meta.get("provider_block", ""))
    before, after = (case / "before.tf").read_text(), (case / "after.tf").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        shutil.copyfile(ROOT / "spikes/spike_a/tf/.terraform.lock.hcl", work / ".terraform.lock.hcl")
        (work / "main.tf").write_text(header)
        _tf(terraform, work, "init", "-backend=false", "-input=false", "-lockfile=readonly", f"-plugin-dir={MIRROR}")
        create = _plan(terraform, work, header + before, "create.tfplan")
        resources = []
        for rc in create["resource_changes"]:
            ch = rc["change"]
            attrs = _state_attrs(rc["type"], ch["after"], ch["after_unknown"], schemas[rc["type"]])
            resources.append({"mode": "managed", "type": rc["type"], "name": rc["name"], "provider": PROVIDER,
                              **({"index_key": rc["index"]} if "index" in rc else {}),
                              "attrs": attrs})
        grouped: dict[tuple[str, str], list] = {}
        for r in resources:
            grouped.setdefault((r["type"], r["name"]), []).append(r)
        state = {"version": 4, "serial": 1, "lineage": "0b6f2a4e-8f5d-4c39-9a51-7b3c1d2e4f60",
                 "terraform_version": "1.9.8", "outputs": {}, "resources": [{
                     "mode": "managed", "type": t, "name": n, "provider": PROVIDER,
                     **({"each": "map"} if any("index_key" in r for r in rs) else {}),
                     "instances": [{**({"index_key": r["index_key"]} if "index_key" in r else {}),
                                    "schema_version": schemas[t]["version"], "attributes": r["attrs"]}
                                   for r in rs]} for (t, n), rs in grouped.items()]}
        (work / "terraform.tfstate").write_text(json.dumps(state))
        noop = _plan(terraform, work, header + before, "noop.tfplan")
        drift = [rc["address"] for rc in noop.get("resource_changes", []) if rc["change"]["actions"] != ["no-op"]]
        if drift:
            raise SystemExit(f"{case.name}: synthetic state drifts from before.tf: {drift}")
        data = _plan(terraform, work, header_after + after, "case.tfplan")
        data.pop("timestamp", None)
        return data


def main(argv: list[str]) -> int:
    terraform = shutil.which("terraform")
    if not terraform or not MIRROR.is_dir():
        print("needs terraform and the provider mirror at /tmp/pd", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        shutil.copyfile(ROOT / "spikes/spike_a/tf/.terraform.lock.hcl", work / ".terraform.lock.hcl")
        (work / "main.tf").write_text(HEADER % "")
        _tf(terraform, work, "init", "-backend=false", "-input=false", "-lockfile=readonly", f"-plugin-dir={MIRROR}")
        schemas = json.loads(_tf(terraform, work, "providers", "schema", "-json").stdout)
    schemas = schemas["provider_schemas"][PROVIDER_KEY]["resource_schemas"]
    names = argv or sorted(p.name for p in CASES.iterdir() if (p / "case.json").exists())
    for name in names:
        data = build(CASES / name, terraform, schemas)
        (CASES / name / "plan.json").write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
