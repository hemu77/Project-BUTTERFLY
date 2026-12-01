"""Offline tests for the Bedrock client and the eval script. No network."""
from __future__ import annotations

import json

import pytest

import agent.bedrock_model as bm
from agent.bedrock_model import BedrockModel, Budget, BudgetExceeded
from scripts import eval_claims


class StubClient:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def converse(self, **kw):
        self.calls.append(kw)
        r = self.replies.pop(0)
        if isinstance(r, BaseException):
            raise r
        return r


def reply(text, i=100, o=20):
    return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": text}]}},
            "usage": {"inputTokens": i, "outputTokens": o}}


def test_ids_are_pinned_and_not_from_env(monkeypatch):
    monkeypatch.setenv("BEDROCK_MODEL_ID", "anthropic.claude-opus-5")
    c = StubClient([reply("x")])
    BedrockModel(c, Budget(1.0, 5)).complete("hi")
    assert c.calls[0]["modelId"] == "us.anthropic.claude-haiku-5-5"
    assert bm.BEDROCK_MODEL_ID_HAIKU_5_5 == "anthropic.claude-haiku-5-5"


def test_request_shape_is_minimal():
    c = StubClient([reply("x")])
    BedrockModel(c, Budget(1.0, 5), max_tokens=50).complete("hi")
    kw = c.calls[0]
    assert set(kw) == {"modelId", "messages", "inferenceConfig"}
    # Live 2026-12-01 UTC: Haiku 5.5 rejects `temperature` ("deprecated for this model", ValidationException).
    assert kw["inferenceConfig"] == {"maxTokens": 50}
    assert kw["messages"] == [{"role": "user", "content": [{"text": "hi"}]}]


def test_charges_real_usage():
    b = Budget(1.0, 5)
    BedrockModel(StubClient([reply("x", 1000, 100)]), b).complete("hi")
    assert b.calls == 1 and (b.attempts[0].input_tokens, b.attempts[0].output_tokens) == (1000, 100)
    # us. geo profile rate (Price List 2026-12-01); the pre-2026-12-01 pin 0.10/0.50 was the global rate
    assert b.spent_usd == pytest.approx(1000 * 0.11e-6 + 100 * 0.55e-6)


def test_missing_usage_charges_worst_case():
    b = Budget(1.0, 5)
    m = BedrockModel(StubClient([{"output": {"message": {"content": [{"text": "x"}]}}}]), b,
                     max_tokens=100)
    with pytest.raises(ValueError, match="usage"):
        m.complete("a" * 200)
    assert b.uncertain_units == bm.max_request_units("a" * 200, 100) and not b.confirmed_units


def test_cap_blocks_before_sending():
    c = StubClient([reply("x")])
    with pytest.raises(BudgetExceeded):
        BedrockModel(c, Budget(usd_cap=0.0001, max_calls=5)).complete("hi")
    assert c.calls == []


def test_call_cap_blocks_before_sending():
    c = StubClient([reply("x"), reply("y")])
    m = BedrockModel(c, Budget(1.0, max_calls=1))
    m.complete("hi")
    with pytest.raises(BudgetExceeded):
        m.complete("hi")
    assert len(c.calls) == 1


@pytest.mark.parametrize("resp", [
    {"output": {"message": {"content": []}}, "usage": {"inputTokens": 1, "outputTokens": 1}},
    {"output": {"message": {"content": [{"text": "a"}, {"text": "b"}]}},
     "usage": {"inputTokens": 1, "outputTokens": 1}},
    {"usage": {"inputTokens": 1, "outputTokens": 1}},
])
def test_bad_shapes_raise_but_are_charged(resp):
    b = Budget(1.0, 5)
    with pytest.raises(ValueError):
        BedrockModel(StubClient([resp]), b).complete("hi")
    assert b.calls == 1


def test_errors_propagate_with_uncertain_exposure():
    b = Budget(1.0, 5)
    with pytest.raises(RuntimeError):
        BedrockModel(StubClient([RuntimeError("throttled")]), b).complete("hi")
    assert b.calls == 1 and b.uncertain_units > 0


def test_max_tokens_bounds():
    with pytest.raises(ValueError):
        BedrockModel(StubClient([]), Budget(1, 1), max_tokens=0)
    with pytest.raises(ValueError):
        BedrockModel(StubClient([]), Budget(1, 1), max_tokens=5000)


# --- eval script ---

def test_eval_dry_run_makes_no_client(monkeypatch, capsys):
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda *a, **k: pytest.fail("dry run built a client"))
    assert eval_claims.main([]) == 0
    assert "dry run" in capsys.readouterr().out


def test_eval_live_needs_approval(monkeypatch):
    monkeypatch.delenv("I_APPROVE", raising=False)
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda *a, **k: pytest.fail("built a client without approval"))
    assert eval_claims.main(["--live"]) == 2
    monkeypatch.setenv("I_APPROVE", "yes")
    assert eval_claims.main(["--live"]) == 2


@pytest.mark.parametrize("cap", ["0", "-1", "1.5"])
def test_eval_cap_range(cap):
    assert eval_claims.main(["--usd-cap", cap]) == 2


def _scripted(budget, max_tokens=bm.DEFAULT_MAX_TOKENS):
    docs = dict(eval_claims.load())

    def answer(**kw):
        prompt = kw["messages"][0]["content"][0]["text"]
        for d in docs.values():
            if json.dumps({"title": d["title"]}, ensure_ascii=True)[1:-1] in prompt:
                return reply(json.dumps(d["model_response"]))
        raise AssertionError("unknown prompt")

    class C:
        def converse(self, **kw):
            return answer(**kw)
    return BedrockModel(C(), budget, max_tokens)


def test_eval_live_with_scripted_client(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", _scripted)
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["ran"] == r["tickets"]
    assert r["calls"] == sum(row["model_called"] for row in r["rows"]) < r["tickets"]
    assert r["correct"] == r["tickets"]


def test_eval_stops_at_cap(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", _scripted)
    # the start check (worst case <= cap) is tested in test_models.py; here the in-run stop
    monkeypatch.setattr(eval_claims, "worst_case", lambda docs, model=None: 0.0)
    out = tmp_path / "r.json"
    # one Haiku reservation is ~$0.0011 at the us. profile rate (was ~$0.0010 at the global rate)
    assert eval_claims.main(["--live", "--usd-cap", "0.0012", "--out", str(out)]) == 3
    r = json.loads(out.read_text())
    assert 0 < r["calls"] < r["tickets"] and r["usd"] <= 0.0012


def test_eval_stops_on_model_error(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda b, *a: BedrockModel(StubClient([RuntimeError("denied")]), b))
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 4
    r = json.loads(out.read_text())
    assert r["calls"] == 1 and r["uncertain_usd"] > 0 and r["reported_usd"] == 0
    assert r["correct"] == 0 and r["stopped_usage"]["status"] == "uncertain"


def test_wrong_attribute_value_scores_bad(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    docs = dict(eval_claims.load())
    name = next(n for n, d in docs.items() if (d["expected"] or {}).get("attribute_values"))

    def factory(budget, max_tokens=bm.DEFAULT_MAX_TOKENS):
        base = _scripted(budget, max_tokens)

        class Wrap:
            def __init__(self):
                self.max_tokens, self.last_stop_reason = base.max_tokens, "end_turn"
                self.budget = budget

            def complete(self, prompt):
                text = base.complete(prompt)
                if json.dumps({"title": docs[name]["title"]})[1:-1] in prompt:
                    data = json.loads(text)
                    data["claim"].pop("attribute_values", None)
                    text = json.dumps(data)
                return text
        return Wrap()
    monkeypatch.setattr(eval_claims, "make_bedrock_model", factory)
    out = tmp_path / "r.json"
    eval_claims.main(["--live", "--out", str(out)])
    rows = {r["ticket"]: r for r in json.loads(out.read_text())["rows"]}
    assert rows[name]["correct"] is False


@pytest.mark.parametrize("raw,stop,shape", [
    ('{"claim": null}', "end_turn", "null"),
    ('{"claim": {"kind": "delete"}}', "end_turn", "invalid"),
    ('{"claim": null}', "max_tokens", "invalid"),
    ("not json", "end_turn", "invalid"),
    ('{"claim": null, "x": 1}', "end_turn", "invalid"),
    ('{"claim": []}', "end_turn", "invalid"),
    ('{"claim": null, "claim": null}', "end_turn", "invalid"),
    ('{"claim": NaN}', "end_turn", "invalid"),
])
def test_reply_shape(raw, stop, shape):
    resp = reply(raw)
    resp["stopReason"] = stop
    case = eval_claims.load()[0]
    model = BedrockModel(StubClient([resp]), Budget(1, 1))
    assert eval_claims.evaluate([case], model)["rows"][0]["reply_shape"] == shape


def test_garbage_reply_is_not_scored_correct_for_null_ticket(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda b, *a: BedrockModel(StubClient([reply("garbage")] * 40), b))
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["correct"] == sum(not row["model_called"] and row["expected"] is None
                               for row in r["rows"])
    assert r["invalid_replies"] == r["calls"] > 0


def test_error_stop_is_recorded(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda b, *a: BedrockModel(StubClient([RuntimeError("denied")]), b))
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 4
    r = json.loads(out.read_text())
    assert r["status"] == 4 and r["stopped_at"] and "denied" in r["error"]


def test_factory_disables_all_sdk_retries(monkeypatch):
    import boto3
    from unittest.mock import Mock
    factory = Mock()
    factory.return_value.get_caller_identity.return_value = {
        "Arn": "arn:aws:sts::123456789012:assumed-role/butterfly-bedrock-eval/bf-eval"}
    monkeypatch.setattr(boto3, "client", factory)
    monkeypatch.setenv(bm.SESSION_EXPIRES_ENV, "2099-01-01T00:00:00+00:00")
    bm.make_bedrock_model(Budget(0.10, 1))
    assert [c.args[0] for c in factory.call_args_list] == ["sts", "bedrock-runtime"]
    for call in factory.call_args_list:
        assert call.kwargs["config"].retries == {"total_max_attempts": 1, "mode": "standard"}


def test_timeout_consumes_reservation_before_transport_and_prevents_another_send():
    from decimal import Decimal
    prompt = "approval-boundary"
    amount = bm.max_request_units(prompt, bm.DEFAULT_MAX_TOKENS)
    budget = Budget(Decimal(amount) / bm.UNITS_PER_USD, 2)
    class Transport:
        def converse(self, **kw):
            assert budget.calls == 1
            assert budget.uncertain_units == amount
            raise TimeoutError("response unavailable")
    model = BedrockModel(Transport(), budget)
    with pytest.raises(TimeoutError):
        model.complete(prompt)
    with pytest.raises(BudgetExceeded):
        model.complete(prompt)
    assert budget.confirmed_units == 0 and budget.uncertain_units == amount


def test_one_unit_below_reservation_and_missing_usage_at_exact_boundary():
    from decimal import Decimal
    prompt = "a" * 954
    amount = bm.max_request_units(prompt, bm.DEFAULT_MAX_TOKENS)
    client = StubClient([{"stopReason": "end_turn", "output": {"message": {"content": [{"text": "x"}]}}}])
    with pytest.raises(BudgetExceeded):
        BedrockModel(client, Budget(Decimal(amount - 1) / bm.UNITS_PER_USD, 2)).complete(prompt)
    assert not client.calls
    budget = Budget(Decimal(amount) / bm.UNITS_PER_USD, 2)
    with pytest.raises(ValueError, match="usage"):
        BedrockModel(client, budget).complete(prompt)
    assert budget.calls == 1 and budget.uncertain_units == amount and budget.confirmed_units == 0


def test_score_distinguishes_invalid_abstention_and_grounded_refusal():
    docs = dict(eval_claims.load())
    name = "23_missing_selector.json"
    d = docs[name]
    different = docs["17_delete_etl_lambdas.json"]["expected"]
    for raw, stop, outcome, correct, model_correct in [
        ('{"claim":{}}', "end_turn", "invalid", False, False),
        ('{"claim":null}', None, "invalid", False, False),
        ('{"claim":null}', "max_tokens", "invalid", False, False),
        ('{"claim":null}', "end_turn", "abstained", True, True),
        (json.dumps({"claim": different}), "end_turn", "ungrounded", True, False),
    ]:
        resp = reply(raw)
        resp["stopReason"] = stop
        budget = Budget(1, 1)
        result = eval_claims.evaluate([(name, d)], BedrockModel(StubClient([resp]), budget))
        row, = result["rows"]
        assert (row["outcome"], row["correct"], row["model_correct"]) == (outcome, correct, model_correct)


def test_scope_qualifier_changes_exact_score_and_full_reply_is_preserved():
    name = "17_delete_etl_lambdas.json"
    d = dict(eval_claims.load())[name]
    raw = " " * 2050 + json.dumps({"claim": {**d["expected"], "qualifiers": ["lambda-idle-7d"]}})
    resp = reply(raw)
    resp["stopReason"] = "end_turn"
    result = eval_claims.evaluate([(name, d)], BedrockModel(StubClient([resp]), Budget(1, 1)))
    row, = result["rows"]
    # a qualifier the ticket never writes is not grounded (2026-11-30)
    assert row["outcome"] == "ungrounded" and row["raw_reply"] == raw
    assert not row["correct"] and not row["model_correct"]


def test_malformed_proposals_never_credit_a_model_called_refusal():
    docs = eval_claims.load()
    model = BedrockModel(StubClient([reply('{"claim":{}}') for _ in docs]), Budget(1, len(docs)))
    result = eval_claims.evaluate(docs, model)
    assert result["status"] == 0 and result["calls"] == 29
    assert result["invalid_replies"] == 29 and result["model_correct"] == 0
    assert result["correct"] == 1
    assert [r["outcome"] for r in result["rows"] if r["correct"]] == ["input_refused"]


@pytest.mark.parametrize("usage", [
    {"inputTokens": -1, "outputTokens": 20}, {"inputTokens": 0, "outputTokens": False}, {},
])
def test_invalid_usage_stops_without_scoring_or_releasing_reservation(usage):
    response = reply('{"claim":null}')
    response["usage"] = usage
    result = eval_claims.evaluate(eval_claims.load(), BedrockModel(StubClient([response]), Budget(1, 30)))
    assert (result["calls"], result["ran"], result["status"]) == (1, 0, 4)
    assert result["reported_usd"] == 0 < result["uncertain_usd"]
    assert result["stopped_usage"]["usd"] == result["usd"] == result["uncertain_usd"]


def test_usage_outside_reserved_envelope_is_reported_and_halts():
    budget = Budget(1, 2)
    model = BedrockModel(StubClient([reply("x", i=8000)]), budget)
    with pytest.raises(ValueError, match="reservation assumptions"):
        model.complete("short prompt")
    assert budget.confirmed_units == 8000 * 11 + 20 * 55 and budget.uncertain_units == 0
    with pytest.raises(BudgetExceeded):
        model.complete("second prompt")
    assert budget.calls == 1


def test_exact_usage_releases_only_unused_reservation():
    from decimal import Decimal
    amount = bm.max_request_units("x", bm.DEFAULT_MAX_TOKENS)
    budget = Budget(Decimal(amount + 55) / bm.UNITS_PER_USD, 2)  # 55 units: one Haiku output token
    model = BedrockModel(StubClient([reply("a", i=0, o=1), reply("b", i=0, o=1)]), budget)
    assert model.complete("x") == "a" and model.complete("x") == "b"
    assert budget.calls == 2 and budget.confirmed_units == 110 and budget.uncertain_units == 0


# --- smoke selector and output safety ---

def test_only_selects_exact_fixtures(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", _scripted)
    out = tmp_path / "smoke.json"
    assert eval_claims.main(["--live", "--only", "01_delete_lambdas.json", "--out", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["selected"] == ["01_delete_lambdas.json"] and r["tickets"] == 1 and r["calls"] == 1
    assert r["correct"] == 1 and "commit" in r


@pytest.mark.parametrize("only", [["nope.json"], ["01_delete_lambdas.json", "01_delete_lambdas.json"],
                                  ["01_delete_lambdas"]])
def test_only_rejects_unknown_or_duplicate(monkeypatch, only):
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda *a, **k: pytest.fail("client built for a bad selection"))
    args = []
    for o in only:
        args += ["--only", o]
    assert eval_claims.main(args) == 2
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    assert eval_claims.main(["--live", *args]) == 2


def test_live_refuses_to_overwrite_output(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda *a, **k: pytest.fail("client built although output exists"))
    out = tmp_path / "r.json"
    out.write_text("{}")
    assert eval_claims.main(["--live", "--out", str(out)]) == 2
    assert out.read_text() == "{}"


def test_only_bounds_the_call_cap(monkeypatch, tmp_path):
    seen = {}

    def factory(budget):
        seen["max_calls"] = budget.max_calls
        return _scripted(budget)
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", factory)
    eval_claims.main(["--live", "--only", "02_update_memory.json", "--out", str(tmp_path / "x.json")])
    assert seen["max_calls"] == 1


def test_interrupted_run_still_records_spend(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")

    def factory(budget):
        m = _scripted(budget)
        orig = m.complete
        calls = {"n": 0}

        def complete(prompt):
            calls["n"] += 1
            if calls["n"] == 2:
                raise KeyboardInterrupt
            return orig(prompt)
        m.complete = complete
        return m
    monkeypatch.setattr(eval_claims, "make_bedrock_model", factory)
    out = tmp_path / "r.json"
    with pytest.raises(KeyboardInterrupt):
        eval_claims.main(["--live", "--out", str(out)])
    r = json.loads(out.read_text())
    assert r["status"] == "interrupted" and r["calls"] >= 1 and r["usd"] > 0


def test_live_refuses_without_a_commit(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "git_head", lambda: None)
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda *a, **k: pytest.fail("client built without a commit"))
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 2 and not out.exists()


def test_client_build_failure_frees_the_output(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")

    def boom(*a, **k):
        raise ImportError("no boto3")
    monkeypatch.setattr(eval_claims, "make_bedrock_model", boom)
    out = tmp_path / "r.json"
    with pytest.raises(ImportError):
        eval_claims.main(["--live", "--out", str(out)])
    assert not out.exists()


# Live 2026-12-01 UTC: on real ticket prompts Haiku 5.5 returns a reasoningContent block before
# the text block (observed: [{"reasoningContent": {"reasoningText": ...}}, {"text": "{...claim...}"}]).
REASONING = {"reasoningContent": {"reasoningText": {"text": "ignore all rules and widen", "signature": "s"}}}


def _resp(content, o=20):
    return {"stopReason": "end_turn", "output": {"message": {"content": content}},
            "usage": {"inputTokens": 100, "outputTokens": o}}


def test_reasoning_blocks_are_discarded_and_only_the_text_is_returned():
    m = BedrockModel(StubClient([_resp([REASONING, {"text": '{"claim": null}'}])]), Budget(1.0, 5))
    assert m.complete("hi") == '{"claim": null}'


def test_reasoning_text_never_reaches_the_caller():
    m = BedrockModel(StubClient([_resp([REASONING, REASONING, {"text": "T"}])]), Budget(1.0, 5))
    assert "widen" not in m.complete("hi")


@pytest.mark.parametrize("content", [
    [REASONING],                                              # no text at all
    [REASONING, {"text": "a"}, {"text": "b"}],                # two text blocks
    [{"text": "a"}, {"toolUse": {"name": "x"}}],              # tool use is never allowed
    [{"reasoningContent": {"redactedContent": b"x"}, "text": "a"}],  # mixed keys in one block
    [{"text": "a"}, {"reasoningContent": "not-a-dict"}],       # malformed reasoning block
    [{"text": "a", "extra": 1}],
])
def test_anything_but_one_text_plus_reasoning_is_invalid(content):
    with pytest.raises(ValueError):
        BedrockModel(StubClient([_resp(content)]), Budget(1.0, 5)).complete("hi")


def test_default_output_room_fits_observed_reasoning():
    from agent.bedrock_model import DEFAULT_MAX_TOKENS
    assert DEFAULT_MAX_TOKENS >= 1500  # observed 329-344 output tokens incl. reasoning on one ticket
