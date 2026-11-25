"""Regenerate each replay's plan.json and fix.plan.json with the real Terraform binary, offline.

Not run by the tests (they read the committed JSON). Each plan is `terraform show -json` of a
saved plan made with `-refresh=false` against a synthetic local state and an empty configuration,
so every resource in the state is planned for deletion. Needs Terraform and the offline provider
mirror at /tmp/pd (the same one tests/test_saved_plan_native.py uses).

    python replays/build_plans.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPLAYS = ROOT / "replays"
MIRROR = Path("/tmp/pd")
ACCT = "111122223333"
PROVIDER = 'provider["registry.terraform.io/hashicorp/aws"]'

MAIN_TF = '''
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
}
'''


def lambda_fn(group: str, i: int, env: str = "prod", role: str = "worker") -> tuple[str, str, dict]:
    name = f"bf-{group}-{i:02d}"
    tags = {"group": group, "env": env, "role": role}
    return "aws_lambda_function", f"{group}-{i:02d}", {
        "id": name, "function_name": name, "arn": f"arn:aws:lambda:us-east-1:{ACCT}:function:{name}",
        "handler": "index.handler", "runtime": "python3.12", "memory_size": 128, "timeout": 3,
        "role": f"arn:aws:iam::{ACCT}:role/bf-sandbox-lambda-exec",
        "tags": tags, "tags_all": dict(tags),
    }


def table(key: str, name: str, group: str, env: str, role: str, pitr: bool) -> tuple[str, str, dict]:
    tags = {"group": group, "env": env, "role": role}
    return "aws_dynamodb_table", key, {
        "id": name, "name": name, "arn": f"arn:aws:dynamodb:us-east-1:{ACCT}:table/{name}",
        "billing_mode": "PAY_PER_REQUEST", "hash_key": "pk",
        "attribute": [{"name": "pk", "type": "S"}],
        "deletion_protection_enabled": False,
        "point_in_time_recovery": [{"enabled": pitr}],
        "tags": tags, "tags_all": dict(tags),
    }


# What each saved plan deletes. Groups that keep members are not in the plan: the live counts
# come from the replay's estate.json, as they would from the mandatory lookups.
PLANS: dict[str, dict[str, list[tuple[str, str, dict]]]] = {
    "s3-2017-capacity-removal": {
        "plan": ([lambda_fn("billing", i) for i in range(2)]
                 + [lambda_fn("index", i) for i in range(4)]
                 + [lambda_fn("placement", i) for i in range(2)]),
        "fix": [lambda_fn("billing", i) for i in range(2)],
    },
    "gitlab-2017-primary-wipe": {
        "plan": [table("db1", "bf-pg-db1", "pg", "prod", "primary", True)],
        "fix": [table("db2", "bf-pg-db2", "pg", "prod", "replica", True)],
    },
    "pocketos-2026-volume-delete": {
        "plan": [table("volume_prod", "bf-volume-prod", "volume", "prod", "store", False)],
        "fix": [table("volume_staging", "bf-volume-staging", "volume", "staging", "store", True)],
    },
}


def state(resources: list[tuple[str, str, dict]]) -> dict:
    return {
        "version": 4, "serial": 1, "lineage": "6f1d2c1e-9a55-4f43-8c55-1b0a5e0b7e21",
        "terraform_version": "1.9.8", "outputs": {},
        "resources": [{
            "mode": "managed", "type": rtype, "name": name, "provider": PROVIDER,
            "instances": [{"schema_version": 1 if rtype == "aws_dynamodb_table" else 0, "attributes": attrs}],
        } for rtype, name, attrs in resources],
    }


def show_json(resources: list[tuple[str, str, dict]], terraform: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "main.tf").write_text(MAIN_TF)
        shutil.copyfile(ROOT / "spikes/spike_a/tf/.terraform.lock.hcl", work / ".terraform.lock.hcl")
        (work / "terraform.tfstate").write_text(json.dumps(state(resources)))
        for args in (["init", "-backend=false", "-input=false", "-lockfile=readonly", f"-plugin-dir={MIRROR}"],
                     ["plan", "-refresh=false", "-input=false", "-lock=false", "-out=replay.tfplan"]):
            subprocess.run([terraform, *args], cwd=work, check=True, capture_output=True, timeout=300)
        out = subprocess.run([terraform, "show", "-json", "replay.tfplan"], cwd=work, check=True,
                             capture_output=True, timeout=300)
        return json.loads(out.stdout)


def main() -> int:
    terraform = shutil.which("terraform")
    if not terraform or not MIRROR.is_dir():
        print("needs terraform and the provider mirror at /tmp/pd", file=sys.stderr)
        return 1
    for replay, plans in PLANS.items():
        for kind, resources in plans.items():
            data = show_json(resources, terraform)
            data.pop("timestamp", None)  # keep the committed bytes stable across rebuilds
            path = REPLAYS / replay / ("plan.json" if kind == "plan" else "fix.plan.json")
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
            print(path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
