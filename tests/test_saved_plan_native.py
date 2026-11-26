"""Actual Terraform binary plan, synthetic local state, offline issue and apply callbacks."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from engine.lookups import FakeEstate
from engine.types import Action, Claim
from minter.runner import AuthorizationStore, ConfirmedClaim, Runner, TerraformShow


ROOT = Path(__file__).resolve().parents[1]
TERRAFORM = shutil.which("terraform")
MIRROR = Path("/tmp/pd")


@pytest.mark.skipif(not TERRAFORM or not MIRROR.is_dir(), reason="requires Terraform and the offline provider mirror")
def test_native_saved_plan_reaches_offline_apply_callback(tmp_path):
    fn = "fixture-worker"
    arn = "arn:aws:lambda:us-east-1:111122223333:function:" + fn
    work = tmp_path / "terraform"
    work.mkdir()
    (work / "main.tf").write_text('''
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
''')
    shutil.copyfile(ROOT / "spikes/spike_a/tf/.terraform.lock.hcl", work / ".terraform.lock.hcl")
    (work / "terraform.tfstate").write_text(json.dumps({
        "version": 4, "serial": 1, "lineage": "58cabf5e-a1ba-446b-8aac-f382b52a6c0b",
        "terraform_version": "1.10.5", "outputs": {}, "resources": [{
            "mode": "managed", "type": "aws_lambda_function", "name": "worker",
            "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
            "instances": [{"schema_version": 0, "attributes": {
                "id": fn, "function_name": fn, "arn": arn,
                "tags": {"group": "pool", "env": "test", "role": "worker"},
            }}],
        }],
    }))
    source = work / "fixture.tfplan"
    for args in (["init", "-backend=false", "-input=false", "-lockfile=readonly", f"-plugin-dir={MIRROR}"],
                 ["plan", "-refresh=false", "-input=false", "-lock=false", f"-out={source}"]):
        command = subprocess.run([TERRAFORM, *args], cwd=work, capture_output=True, text=True, timeout=120)
        assert command.returncode == 0, command.stderr
    digest = sha256(source.read_bytes()).hexdigest()
    staging = tmp_path / "private"
    staging.mkdir()
    claim = Claim("b" * 64, Action.DELETE, "aws_lambda_function", "pool", 1, ("test",), confirmed_by_author=True)

    @contextmanager
    def issue(policy, path, expires_at):
        grants = [s for s in json.loads(policy)["Statement"] if s["Effect"] == "Allow"]
        assert any("lambda:DeleteFunction" in s["Action"] and s["Resource"] == [arn] for s in grants)
        yield "offline"

    def observe_apply(snapshot, credential):
        assert snapshot != source and credential == "offline"
        return sha256(snapshot.read_bytes()).hexdigest()

    runner = Runner(
        store=AuthorizationStore(tmp_path / "approvals.db"), staging=staging,
        confirm=lambda identifier: ConfirmedClaim(identifier, "fixture-human", claim, digest),
        show=TerraformShow(Path(TERRAFORM), work), issue=issue, apply=observe_apply,
        estate=FakeEstate({"groups": {"pool": {"count": 2, "min_capacity": 1}}}),
        provider_schema=json.loads((ROOT / "engine/fixtures_aws_schema_subset.json").read_bytes()),
        policy_target=dict(account_id="111122223333", region="us-east-1", state_bucket="fixture-state",
                           state_key="review.tfstate", butterfly_arns=("arn:aws:s3:::butterfly-*",)),
        author_daily_used=lambda _: 0, findings=lambda plan, ticket: (), dogfood=None,
    )
    nonce = runner.authorize(source, digest, "confirmed-revision")
    assert runner.apply(nonce, source) == digest
