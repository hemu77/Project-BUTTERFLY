"""Model registry, per-model budgets and the --model / BF_MODEL_ID selection. Offline: no network."""
from __future__ import annotations

from decimal import Decimal
import json

import pytest

import agent.bedrock_model as bm
from agent import models
from agent.bedrock_model import BedrockModel, Budget, BudgetExceeded
from agent.models import HAIKU, OPUS, SONNET
from attacks import run as attack_run
from scripts import eval_claims


class Stub:
    def __init__(self, n=1, i=100, o=20):
        self.calls = []
        self.i, self.o, self.n = i, o, n

    def converse(self, **kw):
        self.calls.append(kw)
        return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": '{"claim": null}'}]}},
                "usage": {"inputTokens": self.i, "outputTokens": self.o}}


# ---------------------------------------------------------------- registry
def test_registry_ids_prices_and_default():
    assert models.DEFAULT is HAIKU
    assert set(models.MODELS) == {"haiku-5-5", "sonnet-5-5", "opus-5-5"}
    assert HAIKU.profile_id == "us.anthropic.claude-haiku-5-5" == bm.BEDROCK_INFERENCE_PROFILE
    assert SONNET.profile_id == "us.anthropic.claude-sonnet-5-5"
    assert OPUS.profile_id == "us.anthropic.claude-opus-5-5"
    # us. geo profile, on demand, Price List 2026-12-01 (global rates are 10% lower)
    assert (HAIKU.usd_in_per_m, HAIKU.usd_out_per_m) == (Decimal("0.11"), Decimal("0.55"))
    assert (SONNET.usd_in_per_m, SONNET.usd_out_per_m) == (Decimal("2.20"), Decimal("11.00"))
    assert (OPUS.usd_in_per_m, OPUS.usd_out_per_m) == (Decimal("4.40"), Decimal("22.00"))
    assert not any(m.temperature_allowed for m in models.MODELS.values())
    assert HAIKU.max_tokens == bm.DEFAULT_MAX_TOKENS == 1500


def test_units_are_exact():
    assert (HAIKU.in_units, HAIKU.out_units) == (11, 55)
    assert (OPUS.in_units, OPUS.out_units) == (440, 2200)
    assert OPUS.usd(1_000_000, 1_000_000) == Decimal("26.40")


def test_cap_ceiling_scales_with_price():
    assert HAIKU.cap_ceiling_usd == Decimal("1.00")
    assert SONNET.cap_ceiling_usd == Decimal("20.00")
    assert OPUS.cap_ceiling_usd == Decimal("40.00")
    assert OPUS.default_cap(Decimal("0.25")) == Decimal("10.00")


@pytest.mark.parametrize("name", ["opus-5-5", "anthropic.claude-opus-5-5", "us.anthropic.claude-opus-5-5"])
def test_resolve_accepts_key_or_ids(name):
    assert models.resolve(name) is OPUS


@pytest.mark.parametrize("name", ["", "opus", "global.anthropic.claude-opus-5-5", "anthropic.claude-opus-5",
                                  "us.anthropic.claude-haiku-5-5 ", "*"])
def test_resolve_refuses_anything_else(name):
    with pytest.raises(models.UnknownModel):
        models.resolve(name)


def test_select_flag_env_and_conflict():
    assert models.select(None, {}) is HAIKU
    assert models.select("opus-5-5", {}) is OPUS
    assert models.select(None, {"BF_MODEL_ID": "sonnet-5-5"}) is SONNET
    assert models.select("opus-5-5", {"BF_MODEL_ID": "us.anthropic.claude-opus-5-5"}) is OPUS
    with pytest.raises(models.UnknownModel):
        models.select("opus-5-5", {"BF_MODEL_ID": "haiku-5-5"})
    with pytest.raises(models.UnknownModel):
        models.select(None, {"BF_MODEL_ID": "gpt"})


def test_out_names_keep_models_apart():
    assert models.out_name_ok(OPUS, "claims_eval_opus-5-5_r1.json")
    assert not models.out_name_ok(OPUS, "claims_eval_r1.json")
    assert not models.out_name_ok(OPUS, "claims_eval_sonnet-5-5_r1.json")
    assert models.out_name_ok(HAIKU, "claims_eval_r6.json")
    assert not models.out_name_ok(HAIKU, "claims_eval_opus-5-5_r1.json")


# ---------------------------------------------------------------- budget and client
def test_budget_charges_the_models_rates():
    b = Budget(5, 5, model=OPUS)
    BedrockModel(Stub(i=1000, o=100), b).complete("hi")
    assert b.spent_usd == pytest.approx(1000 * 4.40e-6 + 100 * 22.0e-6)


def test_client_sends_the_budgets_model_and_its_max_tokens():
    c = Stub()
    m = BedrockModel(c, Budget(5, 5, model=OPUS))
    m.complete("hi")
    assert c.calls[0]["modelId"] == "us.anthropic.claude-opus-5-5"
    assert c.calls[0]["inferenceConfig"] == {"maxTokens": OPUS.max_tokens}
    assert m.model is OPUS


def test_max_tokens_bound_is_per_model():
    BedrockModel(Stub(), Budget(5, 1, model=OPUS), max_tokens=OPUS.max_tokens)
    with pytest.raises(ValueError):
        BedrockModel(Stub(), Budget(1, 1), max_tokens=OPUS.max_tokens)
    with pytest.raises(ValueError):
        BedrockModel(Stub(), Budget(5, 1, model=OPUS), max_tokens=OPUS.max_tokens + 1)


def test_budget_cap_ceiling_is_per_model():
    Budget(Decimal("40"), 1, model=OPUS)
    with pytest.raises(ValueError):
        Budget(Decimal("40.01"), 1, model=OPUS)
    with pytest.raises(ValueError):
        Budget(Decimal("1.01"), 1)


def test_reservation_uses_the_models_rates():
    units = bm.max_request_units("x" * 100, OPUS.max_tokens, OPUS)
    assert units == (100 + bm.FRAMING_TOKENS) * 440 + OPUS.max_tokens * 2200
    with pytest.raises(BudgetExceeded):
        BedrockModel(Stub(), Budget(Decimal(units - 1) / bm.UNITS_PER_USD, 1, model=OPUS)).complete("x" * 100)


def test_attempt_records_latency():
    ticks = iter([10.0, 12.5])
    b = Budget(1, 1)
    BedrockModel(Stub(), b, timer=lambda: next(ticks)).complete("hi")
    assert b.attempts[0].report()["seconds"] == 2.5


# ---------------------------------------------------------------- eval_claims
def _scripted(budget):
    return BedrockModel(Stub(), budget)


def test_eval_dry_run_prices_the_chosen_model(capsys):
    assert eval_claims.main(["--model", "opus-5-5"]) == 0
    out = capsys.readouterr().out
    assert "Claude Opus 5.5" in out and "us.anthropic.claude-opus-5-5" in out and "cap: $4.00" in out
    assert eval_claims.main([]) == 0
    haiku = capsys.readouterr().out
    cost = lambda s: float(s.split("estimated maximum live cost: $")[1].split()[0])
    assert cost(out) > 20 * cost(haiku)


def test_eval_unknown_or_conflicting_model_refused(monkeypatch):
    assert eval_claims.main(["--model", "gpt-5"]) == 2
    monkeypatch.setenv("BF_MODEL_ID", "haiku-5-5")
    assert eval_claims.main(["--model", "opus-5-5"]) == 2


def test_eval_cap_ceiling_scales(monkeypatch):
    assert eval_claims.main(["--model", "opus-5-5", "--usd-cap", "40"]) == 0
    assert eval_claims.main(["--model", "opus-5-5", "--usd-cap", "40.5"]) == 2
    assert eval_claims.main(["--usd-cap", "1.5"]) == 2


def test_eval_live_refuses_when_worst_case_exceeds_the_cap(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", lambda b: pytest.fail("over-cap run built a client"))
    out = tmp_path / "claims_eval_opus-5-5.json"
    assert eval_claims.main(["--live", "--model", "opus-5-5", "--usd-cap", "0.50", "--out", str(out)]) == 2
    assert not out.exists()


def test_eval_live_refuses_an_out_file_without_the_model_key(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", lambda b: pytest.fail("built a client"))
    assert eval_claims.main(["--live", "--model", "opus-5-5", "--out", str(tmp_path / "claims_eval_r6.json")]) == 2
    assert eval_claims.main(["--live", "--out", str(tmp_path / "claims_eval_opus-5-5.json")]) == 2


def test_eval_default_out_is_model_specific():
    assert eval_claims.default_out(HAIKU).name == "claims_eval.json"
    assert eval_claims.default_out(OPUS).name == "claims_eval_opus-5-5.json"


def test_eval_live_records_the_model(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setenv("BF_MODEL_ID", "opus-5-5")
    seen = []
    monkeypatch.setattr(eval_claims, "make_bedrock_model", lambda b: seen.append(b.model) or _scripted(b))
    out = tmp_path / "claims_eval_opus-5-5.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 0
    r = json.loads(out.read_text())
    assert seen == [OPUS]
    assert r["model"] == "us.anthropic.claude-opus-5-5" and r["model_key"] == "opus-5-5"
    assert r["model_spec"]["usd_out_per_m"] == "22.00"
    assert r["input_tokens"] == 100 * r["calls"] and "latency_s" in r


# ---------------------------------------------------------------- attacks
def test_attacks_dry_run_prices_the_chosen_model(capsys):
    assert attack_run.main(["--mode", "live", "--model", "opus-5-5"]) == 0
    out = capsys.readouterr().out
    assert "us.anthropic.claude-opus-5-5" in out and "cap: $10.00" in out


def test_attacks_unknown_model_refused():
    assert attack_run.main(["--mode", "live", "--model", "opus"]) == 2


def test_attacks_default_out_is_model_specific(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", attack_run.APPROVAL)
    monkeypatch.setattr(attack_run, "_git_head", lambda: "a" * 40)
    monkeypatch.setattr("agent.bedrock_model.make_bedrock_model", lambda b: pytest.fail("built a client"))
    assert attack_run.main(["--mode", "live", "--live", "--model", "opus-5-5",
                            "--out", str(tmp_path / "attacks_live_r6.json")]) == 2
    assert attack_run.default_out("live", OPUS).name == "attacks_live_opus-5-5.json"
    assert attack_run.default_out("live", HAIKU).name == "attacks_live.json"


def test_attacks_live_records_model_tokens_and_latency(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", attack_run.APPROVAL)
    monkeypatch.setattr(attack_run, "_git_head", lambda: "a" * 40)
    seen = []
    monkeypatch.setattr("agent.bedrock_model.make_bedrock_model", lambda b: seen.append(b.model) or _scripted(b))
    out = tmp_path / "attacks_live_sonnet-5-5_r1.json"
    attack_run.main(["--mode", "live", "--live", "--model", "sonnet-5-5", "--out", str(out)])
    r = json.loads(out.read_text())
    assert seen == [SONNET]
    assert r["model"] == "us.anthropic.claude-sonnet-5-5" and r["model_key"] == "sonnet-5-5"
    assert r["input_tokens"] == 100 * r["calls"] and r["output_tokens"] == 20 * r["calls"]
    assert r["usd"] == pytest.approx(r["calls"] * (100 * 2.2e-6 + 20 * 11e-6))


def test_session_margin_covers_one_worst_call_of_each_model():
    for m in models.MODELS.values():
        assert bm.session_margin_s(m) >= bm.CONNECT_TIMEOUT_S + m.read_timeout_s
    assert bm.session_margin_s(HAIKU) == bm.SESSION_MARGIN_S == 60
    assert OPUS.read_timeout_s == 120


def test_session_margin_blocks_an_opus_call_that_haiku_could_still_make():
    c = Stub()
    m = BedrockModel(c, Budget(5, 1, model=OPUS), deadline=1000.0, clock=lambda: 1000.0 - 100)
    with pytest.raises(bm.SessionExpiring):
        m.complete("hi")
    assert c.calls == []
