"""WP5: scripts/validate_policies.py renders every policy offline and validates them with a fake
Access Analyzer client. No test makes an AWS call."""
from __future__ import annotations

import json
import shutil

from pathlib import Path

import pytest

from scripts import validate_policies as vp

ROOT = Path(__file__).resolve().parents[1]

TF = shutil.which("terraform")


class FakeAA:
    """Stands in for boto3 accessanalyzer: validate_policy(**kw) -> {"findings": [...], "nextToken"?}."""

    def __init__(self, by_id=None, pages=1, fail_on=None):
        self.calls = []
        self.by_id = by_id or {}  # document Sid marker -> findings
        self.pages = pages
        self.fail_on = fail_on

    def validate_policy(self, **kw):
        self.calls.append(kw)
        doc = json.loads(kw["policyDocument"])
        marker = doc.get("Marker")
        if self.fail_on is not None and marker == self.fail_on:
            raise RuntimeError("AccessDeniedException")
        page = int(kw.get("nextToken", "0"))
        resp = {"findings": [dict(f, page=page) for f in self.by_id.get(marker, [])] if page == 0 else []}
        if page + 1 < self.pages:
            resp["nextToken"] = str(page + 1)
        return resp


def finding(t, code="X"):
    return {"findingType": t, "issueCode": code, "findingDetails": "d", "learnMoreLink": "l", "locations": []}


def entries(*markers):
    out = []
    for i, m in enumerate(markers):
        doc = {"Version": "2012-10-17", "Marker": m, "Statement": [{"Effect": "Deny", "Action": "s3:*",
                                                                    "Resource": "*"}]}
        out.append(vp._entry(f"e{i}:{m}", "test", vp.IDENTITY if i % 2 == 0 else vp.RESOURCE, doc,
                             None if i % 2 == 0 else vp.TRUST))
    return out


# ---------------------------------------------------------------- offline render
@pytest.fixture(scope="module")
def rendered():
    if TF is None:
        pytest.skip("terraform not installed")
    try:
        return vp.collect()
    except vp.RenderError as e:
        if "init" in str(e):
            pytest.skip("cannot download the AWS provider (no network)")
        raise


def test_every_source_is_rendered(rendered):
    from tests.test_infra import EXPECTED_DOCS

    by = {}
    for e in rendered:
        by.setdefault(e["source"], []).append(e["id"])
    assert sorted(by["replay"]) == ["replay:gitlab-2017-primary-wipe:fix", "replay:pocketos-2026-volume-delete:fix",
                                    "replay:s3-2017-capacity-removal:fix"]
    assert sorted(by["attack"]) == ["attack:C01", "attack:C02"]
    assert {i.split(" ")[0] for i in by["spike-a"]} == {"spike-a:delete", "spike-a:update_table", "spike-a:bulk",
                                                         "spike-a:per-change"}
    assert by["eval-role"] == ["eval-role:trust policy", "eval-role:invoke policy (haiku-5-5, sonnet-5-5, opus-5-5)"]
    infra = {i.removeprefix("infra:") for i in by["infra"]}
    # the deployed root infra/envs/sandbox/iam: the module's documents plus the estate's Lambda
    # execution role trust policy, and the SCPs
    assert infra == set(EXPECTED_DOCS) | {"aws_iam_role.estate_lambda_exec:assume_role_policy",
                                          "scp_tooling.json", "scp_workload.json"}


def test_estate_lambda_exec_trust_is_rendered_from_the_sandbox_root(rendered):
    e = next(e for e in rendered if e["id"] == "infra:aws_iam_role.estate_lambda_exec:assume_role_policy")
    assert (e["policy_type"], e["resource_type"]) == (vp.RESOURCE, vp.TRUST)
    assert e["document"]["Statement"] == [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                           "Action": "sts:AssumeRole"}]


def test_spike_trust_policy_is_the_one_gate_writes(rendered):
    from minter.policy import change_role_trust_policy

    e = next(e for e in rendered if e["id"] == "spike-a:per-change role trust policy")
    assert e["document"] == change_role_trust_policy(vp.SPIKE_TRUST_PRINCIPAL)
    gate = (ROOT / "spikes" / "spike_a" / "gate.py").read_text()
    assert "change_role_trust_policy(principal)" in gate and '"sts:AssumeRole"' not in gate


@pytest.mark.parametrize("principal", ["*", "arn:aws:iam::*:root", "arn:aws:iam::123:role/x", "",
                                       "arn:aws:iam::123456789012:role/a b", None])
def test_change_role_trust_refuses_a_non_exact_principal(principal):
    from minter.policy import change_role_trust_policy

    with pytest.raises(ValueError):
        change_role_trust_policy(principal)


def test_policy_types_follow_the_api_reference(rendered):
    for e in rendered:
        if "assume_role_policy" in e["id"] or "trust" in e["id"]:
            assert (e["policy_type"], e["resource_type"]) == ("RESOURCE_POLICY", "AWS::IAM::AssumeRolePolicyDocument")
        elif e["id"].startswith("infra:scp_"):
            assert (e["policy_type"], e["resource_type"]) == ("SERVICE_CONTROL_POLICY", None)
        else:  # session policies, the per-change role inline policy, boundary, role policies
            assert (e["policy_type"], e["resource_type"]) == ("IDENTITY_POLICY", None), e["id"]


def test_builder_output_has_its_credential_path_and_never_allows_getfunction(rendered):
    built = [e for e in rendered if e["source"] in ("replay", "attack") or
             (e["source"] == "spike-a" and e["policy_type"] == vp.IDENTITY)]
    assert len(built) == 8
    paths = {e["id"].split(" ")[0]: e["credential_path"] for e in built}
    assert paths["spike-a:bulk"] == "per_change_role" and paths["spike-a:delete"] == "session_policy"
    for e in built:
        for s in e["document"]["Statement"]:
            if s["Effect"] == "Allow":
                assert "lambda:GetFunction" not in s["Action"] and "*" not in s["Action"]
            assert s["Effect"] in ("Allow", "Deny")


def test_render_uses_only_placeholder_accounts(rendered):
    text = json.dumps([e["document"] for e in rendered])
    import re
    accounts = set(re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", text))
    assert accounts <= {vp.SPIKE_ACCOUNT, vp.INFRA_ACCOUNT, "444455556666"}


def test_offline_main_never_creates_a_client(tmp_path, capsys):
    def boom():
        raise AssertionError("client created offline")
    rc = vp.main(["--out", str(tmp_path / "o.json"), "--dump-dir", str(tmp_path / "d")], client_factory=boom,
                 collector=lambda _tf: entries("a", "b"))
    assert rc == 0 and not (tmp_path / "o.json").exists()
    assert len(list((tmp_path / "d").iterdir())) == 2
    assert "no AWS call" in capsys.readouterr().out


def test_render_failure_is_an_error_not_a_pass(tmp_path):
    def bad(_tf):
        raise vp.RenderError("terraform not found")
    assert vp.main(["--out", str(tmp_path / "o.json")], collector=bad) == 4


# ---------------------------------------------------------------- live gates
def test_live_needs_approval(tmp_path, monkeypatch):
    monkeypatch.delenv("I_APPROVE", raising=False)
    called = []
    rc = vp.main(["--live", "--out", str(tmp_path / "o.json")], client_factory=lambda: called.append(1),
                 collector=lambda _tf: called.append(2) or entries("a"))
    assert rc == 2 and called == [] and not (tmp_path / "o.json").exists()
    monkeypatch.setenv("I_APPROVE", "yes")
    assert vp.main(["--live", "--out", str(tmp_path / "o.json")], client_factory=lambda: FakeAA(),
                   collector=lambda _tf: entries("a")) == 2


def test_live_refuses_to_overwrite(tmp_path, monkeypatch):
    monkeypatch.setenv("I_APPROVE", vp.APPROVAL)
    out = tmp_path / "o.json"
    out.write_text("old")
    assert vp.main(["--live", "--out", str(out)], client_factory=FakeAA, collector=lambda _tf: entries("a")) == 2
    assert out.read_text() == "old"


# ---------------------------------------------------------------- validation and pass rule
def test_live_pass_with_only_warnings_and_suggestions(tmp_path, monkeypatch):
    monkeypatch.setenv("I_APPROVE", vp.APPROVAL)
    fake = FakeAA({"a": [finding("WARNING"), finding("SUGGESTION")]})
    out = tmp_path / "o.json"
    rc = vp.main(["--live", "--out", str(out)], client_factory=lambda: fake, collector=lambda _tf: entries("a", "b"))
    assert rc == 0
    r = json.loads(out.read_text())
    assert r["pass"] is True and r["finding_counts"]["WARNING"] == 1 and r["finding_counts"]["SUGGESTION"] == 1
    assert [p["findings"] for p in r["policies"]][1] == []
    assert len(r["policies"][0]["findings"]) == 2  # every finding listed
    # request shape: identity has no resource type; trust is RESOURCE_POLICY + AssumeRolePolicyDocument
    assert fake.calls[0]["policyType"] == "IDENTITY_POLICY" and "validatePolicyResourceType" not in fake.calls[0]
    assert fake.calls[1]["policyType"] == "RESOURCE_POLICY"
    assert fake.calls[1]["validatePolicyResourceType"] == "AWS::IAM::AssumeRolePolicyDocument"
    assert json.loads(fake.calls[0]["policyDocument"])["Marker"] == "a"


@pytest.mark.parametrize("bad", ["ERROR", "SECURITY_WARNING"])
def test_error_or_security_warning_fails(tmp_path, monkeypatch, bad):
    monkeypatch.setenv("I_APPROVE", vp.APPROVAL)
    out = tmp_path / "o.json"
    fake = FakeAA({"b": [finding(bad, "MISSING_VERSION")]})
    rc = vp.main(["--live", "--out", str(out)], client_factory=lambda: fake, collector=lambda _tf: entries("a", "b"))
    r = json.loads(out.read_text())
    assert rc == 1 and r["pass"] is False and r["failing_documents"] == ["e1:b"]
    assert r["policies"][1]["findings"][0]["issueCode"] == "MISSING_VERSION"


@pytest.mark.parametrize("bad", [None, "", "error", "INFO", "UNKNOWN", 7])
def test_missing_or_unrecognised_finding_type_fails_closed(bad):
    f = finding("WARNING")
    if bad is None:
        del f["findingType"]
    else:
        f["findingType"] = bad
    r = vp.validate_all(FakeAA({"a": [f]}), entries("a"))
    assert r["pass"] is False and r["failing_documents"] == ["e0:a"]


def test_pagination_is_followed(tmp_path):
    fake = FakeAA({"a": [finding("SUGGESTION")]}, pages=3)
    r = vp.validate_all(fake, entries("a"))
    assert len(fake.calls) == 3 and [c.get("nextToken") for c in fake.calls] == [None, "1", "2"]
    assert r["pass"] is True


def test_api_error_fails_closed_and_is_recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("I_APPROVE", vp.APPROVAL)
    out = tmp_path / "o.json"
    rc = vp.main(["--live", "--out", str(out)], client_factory=lambda: FakeAA(fail_on="b"),
                 collector=lambda _tf: entries("a", "b"))
    r = json.loads(out.read_text())
    assert rc == 4 and r["pass"] is False and r["errored_documents"] == ["e1:b"]
    assert r["policies"][1]["findings"] is None and r["policies"][1]["error"] == "RuntimeError"


def test_no_documents_is_not_a_pass():
    assert vp.validate_all(FakeAA(), [])["pass"] is False


@pytest.mark.parametrize("page", [{}, {"findings": {}}, {"findings": ""}, {"findings": [], "nextToken": 0}])
def test_incomplete_analyzer_page_cannot_certify_a_document(page):
    class Incomplete:
        def validate_policy(self, **kwargs):
            return page

    result = vp.validate_all(Incomplete(), entries("a"))
    assert result["pass"] is False and result["errored_documents"] == ["e0:a"]


def test_documented_inventory_excludes_the_separate_dogfood_bucket_policy():
    assert (ROOT / "infra/modules/dogfood_log/main.tf").is_file()
    for text in (vp.__doc__, (ROOT / "README.md").read_text()):
        assert "dogfood bucket policy" in text.lower()
        assert "every policy Butterfly writes" not in text


def test_eval_role_invoke_policy_is_invoke_only_on_exact_arns():
    doc = vp.eval_role_policies()[1]["document"]
    for stmt in doc["Statement"]:
        assert stmt["Effect"] == "Allow" and stmt["Action"] == "bedrock:InvokeModel"
        assert not any("*" in r for r in stmt["Resource"])
    assert {s["Sid"] for s in doc["Statement"]} == {"InvokeHaikuOnly", "InvokeSonnetOnly", "InvokeOpusOnly"}
