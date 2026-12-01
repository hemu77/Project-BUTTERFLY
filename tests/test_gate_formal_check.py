"""spikes/spike_a/gate.py (the live mint path) runs the IAM Access Analyzer formal check by default."""
from __future__ import annotations

import inspect

import boto3

from minter import formal_check as fc
from minter.runner import FORMAL_CHECK_FAILED, RunRefused
from spikes.spike_a import gate

TARGET = dict(account_id="123456789012", region="us-east-1", state_bucket="bf-spike-a-123456789012",
              state_key="spike-a/no-remote-state", butterfly_arns=("arn:aws:s3:::butterfly-*",))
PRINCIPAL = "arn:aws:iam::123456789012:role/spike-a-operator"


def _client():
    return boto3.client("accessanalyzer", region_name="us-east-1", aws_access_key_id="t", aws_secret_access_key="t")


def test_checker_is_built_when_enabled_and_protects_the_minter_principal():
    ch = gate._formal_checker(True, _client, TARGET, PRINCIPAL)
    assert isinstance(ch, fc.FormalChecker)
    resources = {r for _, e in ch._access_groups() for r in e.get("resources", ())}
    assert PRINCIPAL in resources and "arn:aws:s3:::bf-spike-a-123456789012" in resources


def test_checker_off_only_when_asked():
    called = []
    assert gate._formal_checker(False, lambda: called.append(1), TARGET, PRINCIPAL) is None
    assert called == []


def test_flag_defaults_to_on():
    assert fc.AA_CHECK_DEFAULT_ON is True
    a = gate._parser().parse_args(["--label", "l", "--claim", "c", "--saved-plan", "p", "--tf-dir", "t",
                                   "--state-dir", "s", "--record", "r", "--no-dogfood"])
    assert gate._aa_check_enabled(a) is True
    a = gate._parser().parse_args(["--label", "l", "--claim", "c", "--saved-plan", "p", "--tf-dir", "t",
                                   "--state-dir", "s", "--record", "r", "--no-dogfood", "--no-aa-check"])
    assert gate._aa_check_enabled(a) is False


def test_runner_gets_the_checker_and_the_record_gets_the_results():
    src = inspect.getsource(gate.main)
    assert "formal_check=" in src
    assert 'facts["aa_checks"]' in src


def test_formal_check_refusal_has_its_own_exit_code():
    assert gate._refusal_code(RunRefused(FORMAL_CHECK_FAILED)) == gate.EXIT_FORMAL_CHECK == 10
    assert gate._refusal_code(RunRefused("saved plan verdict is REFUSE")) == 5
