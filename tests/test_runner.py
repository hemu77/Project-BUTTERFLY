from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from threading import Barrier

import pytest

from engine.lookups import FakeEstate
from engine.types import KEY_TTL_SECONDS, Action, Claim, CredentialPath, Qualifier, UsageEvidence
from minter.runner import AuthorizationStore, ConfirmedClaim, RunRefused, Runner, TerraformShow


ROOT = Path(__file__).resolve().parents[1]
CONFIRMATION = "confirmation-1"
BIN = b"mock saved Terraform plan\x00\xff"
HASH = sha256(BIN).hexdigest()


class Scenario:
    def __init__(self, tmp):
        self.source = tmp / "mutable.tfplan"
        self.source.write_bytes(BIN)
        self.confirmed = ConfirmedClaim(
            CONFIRMATION, "author-1",
            Claim("a" * 64, Action.DELETE, "aws_lambda_function", "api", 1, ("sandbox",),
                  confirmed_by_author=True),
            HASH,
        )
        self.plan = json.loads((ROOT / "tests/fixtures/plans/lambda_code_memory.json").read_bytes())
        change = self.plan["resource_changes"][0]["change"]
        change.update(actions=["delete"], after=None, after_unknown=False, after_sensitive=False)
        self.now = datetime(2026, 11, 22, tzinfo=UTC)
        self.groups = {"api": {"count": 5, "min_capacity": 1}}
        self.usage = {}
        self.issued = []
        self.applied = []
        self.closed = []
        self.on_show = lambda _: None
        self.on_issue = lambda: None
        self.budget = 0
        self.findings = ()
        self.dogfood = None
        self.apply_succeeded = lambda result: result == "applied"
        self.path = tmp / "authorization.sqlite"
        self.staging = tmp / "private"
        self.staging.mkdir()
        self.target = dict(
            account_id="123456789012",
            region="us-east-1",
            state_bucket="trusted-state",
            state_key="state",
            butterfly_arns=("arn:aws:lambda:us-east-1:123456789012:function:butterfly-*",),
        )

    def resolve(self, confirmation_id):
        return self.confirmed if confirmation_id == CONFIRMATION else None

    def show(self, snapshot):
        assert snapshot != self.source
        assert snapshot.parent.parent == self.staging
        assert snapshot.read_bytes() == BIN
        self.on_show(snapshot)
        return deepcopy(self.plan)

    @contextmanager
    def issue(self, policy, path, expires_at):
        self.issued.append((json.loads(policy), path, expires_at))
        self.on_issue()
        try:
            yield "internal credential"
        finally:
            self.closed.append(True)

    def apply(self, snapshot, credential):
        self.applied.append((snapshot.read_bytes(), credential))
        return "applied"

    def runner(self):
        return Runner(
            store=AuthorizationStore(self.path), staging=self.staging,
            confirm=self.resolve, show=self.show, issue=self.issue, apply=self.apply,
            estate=FakeEstate({"groups": self.groups, "usage_evidence": self.usage}),
            provider_schema=json.loads((ROOT / "engine/fixtures_aws_schema_subset.json").read_bytes()),
            policy_target=self.target, author_daily_used=lambda _: self.budget,
            findings=self.read_findings, clock=lambda: self.now, dogfood=self.dogfood,
            apply_succeeded=self.apply_succeeded,
        )

    def read_findings(self, plan_hash, ticket_hash):
        assert plan_hash == HASH
        assert ticket_hash == self.confirmed.claim.ticket_hash
        return self.findings

    def update(self, claim_values, planned_value=34):
        """A DynamoDB table update (a Lambda update is NEEDS-TWO in v1, FAILURES.md 2026-11-25)."""
        rc = self.plan["resource_changes"][0]
        tags = rc["change"]["before"]["tags"]
        before = {"arn": "arn:aws:dynamodb:us-east-1:123456789012:table/bf-api", "name": "bf-api",
                  "id": "bf-api", "read_capacity": 30, "tags": dict(tags), "tags_all": dict(tags)}
        rc.update(address="aws_dynamodb_table.api", type="aws_dynamodb_table")
        rc["change"] = {"actions": ["update"], "before": before,
                        "after": {**before, "read_capacity": planned_value}, "after_unknown": {},
                        "before_sensitive": {}, "after_sensitive": {}}
        self.confirmed = replace(self.confirmed, claim=replace(
            self.confirmed.claim, kind=Action.UPDATE, type="aws_dynamodb_table", attributes=("read_capacity",),
            attribute_values=claim_values,
        ))

    def lambda_update(self, value=34):
        change = self.plan["resource_changes"][0]["change"]
        change["before"]["timeout"] = 30
        change.update(actions=["update"], after={**change["before"], "timeout": value}, after_unknown={})
        self.confirmed = replace(self.confirmed, claim=replace(
            self.confirmed.claim, kind=Action.UPDATE, attributes=("timeout",), attribute_values={"timeout": value},
        ))

    def authorize(self):
        return self.runner().authorize(self.source, HASH, CONFIRMATION)


@pytest.fixture
def scenario(tmp_path):
    return Scenario(tmp_path)


def test_authorizes_and_applies_only_the_private_snapshot(scenario):
    nonce = scenario.authorize()
    assert scenario.issued == []
    scenario.on_show = lambda _: scenario.source.write_bytes(b"substituted after capture")
    assert scenario.runner().apply(nonce, scenario.source) == "applied"
    assert scenario.applied == [(BIN, "internal credential")]
    policy, path, expires = scenario.issued[0]
    assert path is CredentialPath.SESSION_POLICY
    assert expires == scenario.now + timedelta(seconds=KEY_TTL_SECONDS)
    assert any(
        "lambda:DeleteFunction" in stmt["Action"]
        and stmt["Resource"] == ["arn:aws:lambda:us-east-1:123456789012:function:bf-api"]
        for stmt in policy["Statement"] if stmt["Effect"] == "Allow"
    )
    assert scenario.closed == [True]
    assert list(scenario.staging.iterdir()) == []


def test_confirmation_revision_during_decode_cannot_get_another_tickets_audit_entry(scenario):
    from tests.test_dogfood import CountingLog

    scenario.dogfood = CountingLog()
    def revise(_snapshot):
        scenario.confirmed = replace(scenario.confirmed, claim=replace(scenario.confirmed.claim, ticket_hash="b" * 64))
    scenario.on_show = revise
    with pytest.raises(RunRefused):
        scenario.authorize()
    assert scenario.dogfood.calls == [("a" * 64, HASH, "UNKNOWN")]
    assert scenario.issued == []


def test_exact_update_values_can_pass(scenario):
    scenario.update({"read_capacity": 34})
    assert scenario.runner().apply(scenario.authorize(), scenario.source) == "applied"
    policy, path, _ = scenario.issued[0]
    assert path is CredentialPath.SESSION_POLICY
    allowed = {a for st in policy["Statement"] if st["Effect"] == "Allow" for a in st["Action"]}
    assert "dynamodb:UpdateTable" in allowed and "lambda:GetFunction" not in allowed


def test_exact_lambda_update_is_needs_two_and_gets_no_key(scenario):
    """Terraform's Lambda update waiter and read-back call lambda:GetFunction, which every key denies
    (Spike A, FAILURES.md 2026-11-25): even an exactly confirmed Lambda update mints nothing."""
    scenario.lambda_update()
    with pytest.raises(RunRefused, match="verdict is NEEDS-TWO"):
        scenario.authorize()
    assert scenario.issued == scenario.applied == []


def test_apply_refuses_when_qualifier_evidence_expires_after_authorization(scenario):
    qualifier = Qualifier.LAMBDA_IDLE_7D
    scenario.confirmed = replace(scenario.confirmed, claim=replace(
        scenario.confirmed.claim, qualifiers=(qualifier,),
    ))
    arn = scenario.plan["resource_changes"][0]["change"]["before"]["arn"]
    start = scenario.now - timedelta(days=7)
    scenario.usage[arn] = UsageEvidence(
        HASH, arn, qualifier, start, scenario.now, scenario.now,
        tuple((start + timedelta(days=i), 0) for i in range(7)),
    )
    nonce = scenario.authorize()
    scenario.now += timedelta(minutes=6)
    with pytest.raises(RunRefused, match="verdict is UNKNOWN"):
        scenario.runner().apply(nonce, scenario.source)
    assert scenario.issued == scenario.applied == []


@pytest.mark.parametrize("defect", [
    "hash", "bad_ticket_hash", "unconfirmed", "forged_claim", "wrong_id", "wrong_approval_hash",
    "refuse", "unknown", "unnamed_value", "wrong_value", "needs_two",
])
def test_cannot_authorize_without_confirmed_passing_plan(scenario, defect):
    plan_hash, confirmation = HASH, CONFIRMATION
    if defect == "hash":
        plan_hash = sha256(b"unrelated plan JSON").hexdigest()
    elif defect == "bad_ticket_hash":
        scenario.confirmed = replace(scenario.confirmed, claim=replace(
            scenario.confirmed.claim, ticket_hash="self-asserted",
        ))
    elif defect == "unconfirmed":
        scenario.confirmed = None
    elif defect == "forged_claim":
        confirmation = scenario.confirmed.claim
    elif defect == "wrong_id":
        scenario.confirmed = replace(scenario.confirmed, confirmation_id="unrelated-confirmation")
    elif defect == "wrong_approval_hash":
        scenario.confirmed = replace(scenario.confirmed, approved_plan_hash="b" * 64)
        scenario.on_show = lambda _: pytest.fail("unapproved plan reached Terraform decoder")
    elif defect == "refuse":
        scenario.groups["api"]["min_capacity"] = 5
    elif defect == "unknown":
        scenario.groups.clear()
    elif defect == "unnamed_value":
        scenario.update(None)
    elif defect == "wrong_value":
        scenario.update({"read_capacity": 34}, planned_value=900)
    elif defect == "needs_two":
        scenario.update({"tags.role": "reader"})
        change = scenario.plan["resource_changes"][0]["change"]
        change["after"] = {**change["before"], "tags": {**change["before"]["tags"], "role": "reader"}}
        scenario.confirmed = replace(scenario.confirmed, claim=replace(
            scenario.confirmed.claim, attributes=("tags.role",),
        ))
    with pytest.raises(RunRefused):
        scenario.runner().authorize(scenario.source, plan_hash, confirmation)
    assert scenario.issued == scenario.applied == []


@pytest.mark.parametrize("defect", [
    "unknown_nonce", "binary_changed", "policy_changed", "ticket_edited", "approval_edited",
    "approval_revoked", "lookups_changed", "budget_changed", "findings_added", "expired",
])
def test_rechecks_authorization_before_issue(scenario, defect):
    nonce = scenario.authorize()
    if defect == "unknown_nonce":
        nonce = "00000000-0000-4000-8000-000000000000"
    elif defect == "binary_changed":
        scenario.source.write_bytes(BIN + b"change")
    elif defect == "policy_changed":
        scenario.target["butterfly_arns"] += ("arn:aws:s3:::another-protected-bucket",)
    elif defect == "ticket_edited":
        scenario.confirmed = replace(scenario.confirmed, claim=replace(
            scenario.confirmed.claim, ticket_hash="b" * 64,
        ))
    elif defect == "approval_edited":
        scenario.confirmed = replace(scenario.confirmed, claim=replace(
            scenario.confirmed.claim, max_count=2,
        ))
    elif defect == "approval_revoked":
        scenario.confirmed = None
    elif defect == "lookups_changed":
        scenario.groups["api"]["min_capacity"] = 5
    elif defect == "budget_changed":
        scenario.budget = 80
    elif defect == "findings_added":
        scenario.findings = ("outside dependency flagged",)
    elif defect == "expired":
        scenario.now += timedelta(seconds=KEY_TTL_SECONDS)
    with pytest.raises(RunRefused):
        scenario.runner().apply(nonce, scenario.source)
    assert scenario.issued == scenario.applied == []


@pytest.mark.parametrize("defect", [
    "expires", "approval_revoked", "lookups_changed", "findings_added", "snapshot_changed",
])
def test_rechecks_before_apply_and_discards_credentials(scenario, defect):
    nonce = scenario.authorize()
    def during_issue():
        if defect == "expires":
            scenario.now += timedelta(seconds=KEY_TTL_SECONDS)
        elif defect == "approval_revoked":
            scenario.confirmed = None
        elif defect == "lookups_changed":
            scenario.groups["api"]["min_capacity"] = 5
        elif defect == "findings_added":
            scenario.findings = ("outside dependency flagged",)
        else:
            snapshot = next(scenario.staging.glob("*/*.tfplan"))
            snapshot.chmod(0o600)
            snapshot.write_bytes(BIN + b"changed")
    scenario.on_issue = during_issue
    with pytest.raises(RunRefused):
        scenario.runner().apply(nonce, scenario.source)
    assert len(scenario.issued) == 1
    assert scenario.applied == []
    assert scenario.closed == [True]


def test_consume_commits_before_credential_callback_and_cannot_be_reauthorized(scenario):
    nonce = scenario.authorize()

    def bad_issue():
        raise RuntimeError("test credential failure")

    scenario.on_issue = bad_issue
    runner = scenario.runner()
    with pytest.raises(RunRefused):
        runner.apply(nonce, scenario.source)
    with pytest.raises(RunRefused):
        runner.apply(nonce, scenario.source)
    with pytest.raises(RunRefused):
        runner.authorize(scenario.source, HASH, CONFIRMATION)
    assert len(scenario.issued) == 1
    assert scenario.applied == []


def test_concurrent_applies_consume_only_once(scenario):
    nonce = scenario.authorize()
    barrier = Barrier(2)
    scenario.on_show = lambda _: barrier.wait(timeout=5)

    def apply():
        try:
            return scenario.runner().apply(nonce, scenario.source)
        except RunRefused:
            return "refused"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: apply(), range(2))) == ["applied", "refused"]
    assert len(scenario.issued) == len(scenario.applied) == 1


def test_terraform_show_has_fixed_args_and_scrubbed_environment_and_errors(tmp_path, monkeypatch):
    executable, snapshot = tmp_path / "terraform", tmp_path / "snapshot.tfplan"
    monkeypatch.setenv("TF_CLI_ARGS_show", "unexpected")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "example")

    def process(args, **kwargs):
        assert args == [str(executable), "show", "-json", str(snapshot)]
        assert kwargs["cwd"] == tmp_path
        assert kwargs["check"] is True and kwargs["stderr"] == subprocess.DEVNULL
        assert "TF_CLI_ARGS_show" not in kwargs["env"]
        assert "AWS_SECRET_ACCESS_KEY" not in kwargs["env"]
        raise subprocess.CalledProcessError(1, args, output=b"sensitive plan output")

    monkeypatch.setattr(subprocess, "run", process)
    with pytest.raises(RunRefused, match="^Terraform could not decode saved plan$"):
        TerraformShow(executable, tmp_path)(snapshot)
