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
    return {"output": {"message": {"content": [{"text": text}]}},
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
    assert kw["inferenceConfig"] == {"maxTokens": 50, "temperature": 0}
    assert kw["messages"] == [{"role": "user", "content": [{"text": "hi"}]}]


def test_charges_real_usage():
    b = Budget(1.0, 5)
    BedrockModel(StubClient([reply("x", 1000, 100)]), b).complete("hi")
    assert b.calls == 1 and b.input_tokens == 1000 and b.output_tokens == 100
    assert b.spent_usd == pytest.approx(1000 * 0.10e-6 + 100 * 0.50e-6)


def test_missing_usage_charges_worst_case():
    b = Budget(1.0, 5)
    m = BedrockModel(StubClient([{"output": {"message": {"content": [{"text": "x"}]}}}]), b,
                     max_tokens=100)
    m.complete("a" * 200)
    assert b.output_tokens == 100 and b.input_tokens >= 100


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


def test_errors_propagate_without_charge():
    b = Budget(1.0, 5)
    with pytest.raises(RuntimeError):
        BedrockModel(StubClient([RuntimeError("throttled")]), b).complete("hi")
    assert b.calls == 0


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
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--usd-cap", "0.0006", "--out", str(out)]) == 3
    r = json.loads(out.read_text())
    assert 0 < r["calls"] < r["tickets"] and r["usd"] <= 0.0006


def test_eval_stops_on_model_error(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    monkeypatch.setattr(eval_claims, "make_bedrock_model",
                        lambda b, *a: BedrockModel(StubClient([RuntimeError("denied")]), b))
    out = tmp_path / "r.json"
    assert eval_claims.main(["--live", "--out", str(out)]) == 4
    assert json.loads(out.read_text())["calls"] == 0


def test_wrong_attribute_value_scores_bad(monkeypatch, tmp_path):
    monkeypatch.setenv("I_APPROVE", "paid-bedrock-eval")
    docs = dict(eval_claims.load())
    name = next(n for n, d in docs.items() if (d["expected"] or {}).get("attribute_values"))

    def factory(budget, max_tokens=bm.DEFAULT_MAX_TOKENS):
        base = _scripted(budget, max_tokens)

        class Wrap:
            def __init__(self):
                self.max_tokens, self.last_stop_reason = base.max_tokens, None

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
    (None, None, None),
    ('{"claim": null}', "end_turn", "null"),
    ('{"claim": {"kind": "delete"}}', "end_turn", "claim"),
    ('{"claim": null}', "max_tokens", "invalid"),
    ("not json", "end_turn", "invalid"),
    ('{"claim": null, "x": 1}', None, "invalid"),
    ('{"claim": []}', None, "invalid"),
])
def test_reply_shape(raw, stop, shape):
    assert eval_claims.reply_shape(raw, stop) == shape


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
