"""Bedrock client for the claim reader, with a hard spend cap.

`BedrockModel.complete(prompt)` sends one user message to Claude Haiku 5.5 through the Bedrock
Converse API and returns the text reply. It is the only networked ClaimModel. Guards:

- The model ID is the constant below; it is never read from the environment or an argument.
- Every call is billed against a `Budget`. Before a call, the worst case (input estimate plus
  `max_tokens` of output) must fit under the cap, or `BudgetExceeded` is raised and no request is
  sent. After a call, the real token counts from the response are charged.
- A call cap (`max_calls`) bounds runaway loops even if prices are wrong.
- temperature 0, no tools, no system prompt beyond what `build_prompt` already put in the text,
  no retries on throttling (a retry would hide cost; the caller sees the error).

Prices are the published on-demand rates for Haiku 5.5 at or under 100K input tokens
(USD 0.10 per 1M input, 0.50 per 1M output). The cap is a local guard, not AWS billing. Two known gaps, both bounded by the call cap: a request
that times out after it was sent may still be billed by AWS but is charged $0 here; and the 2
chars/token input estimate ignores Bedrock's message framing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent.claim_reader import BEDROCK_MODEL_ID_HAIKU_5_5  # noqa: E402,F401  (one source of truth)
# Cross-region inference profile used for on-demand calls (US regions only).
BEDROCK_INFERENCE_PROFILE = "us.anthropic.claude-haiku-5-5"
BEDROCK_REGION = "us-east-1"

USD_PER_INPUT_TOKEN = 0.10 / 1_000_000
USD_PER_OUTPUT_TOKEN = 0.50 / 1_000_000
CHARS_PER_TOKEN_LOWER_BOUND = 2  # pessimistic, so the pre-call estimate over-counts

DEFAULT_MAX_TOKENS = 600


class BudgetExceeded(RuntimeError):
    """Raised before a request that could push spend over the cap. Nothing was sent."""


@dataclass
class Budget:
    usd_cap: float
    max_calls: int
    spent_usd: float = 0.0
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    def reserve(self, prompt: str, max_tokens: int) -> None:
        if self.calls >= self.max_calls:
            raise BudgetExceeded(f"call cap {self.max_calls} reached")
        worst = (len(prompt) / CHARS_PER_TOKEN_LOWER_BOUND) * USD_PER_INPUT_TOKEN \
            + max_tokens * USD_PER_OUTPUT_TOKEN
        if self.spent_usd + worst > self.usd_cap:
            raise BudgetExceeded(
                f"worst case ${self.spent_usd + worst:.6f} would pass cap ${self.usd_cap:.4f}")

    def charge(self, input_tokens: int, output_tokens: int) -> float:
        cost = input_tokens * USD_PER_INPUT_TOKEN + output_tokens * USD_PER_OUTPUT_TOKEN
        self.calls += 1
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        self.spent_usd += cost
        self.log.append({"in": input_tokens, "out": output_tokens, "usd": round(cost, 8)})
        return cost


class BedrockModel:
    """ClaimModel backed by Bedrock Converse. Pass a boto3 bedrock-runtime client (or a stub)."""

    def __init__(self, client: Any, budget: Budget, max_tokens: int = DEFAULT_MAX_TOKENS):
        if not 1 <= max_tokens <= 2000:
            raise ValueError("max_tokens must be 1-2000")
        self._client = client
        self.budget = budget
        self.max_tokens = max_tokens
        self.last_stop_reason: str | None = None

    def complete(self, prompt: str) -> str:
        if type(prompt) is not str:
            raise TypeError("prompt must be str")
        self.budget.reserve(prompt, self.max_tokens)
        self.last_stop_reason = None
        resp = self._client.converse(
            modelId=BEDROCK_INFERENCE_PROFILE,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": self.max_tokens, "temperature": 0},
        )
        usage = resp.get("usage") or {}
        in_tok, out_tok = usage.get("inputTokens"), usage.get("outputTokens")
        if type(in_tok) is not int or type(out_tok) is not int:
            # Charge the worst case so a malformed response can never under-count spend.
            in_tok = int(len(prompt) / CHARS_PER_TOKEN_LOWER_BOUND) + 1
            out_tok = self.max_tokens
        self.budget.charge(in_tok, out_tok)
        self.last_stop_reason = resp.get("stopReason") if type(resp.get("stopReason")) is str else None
        content = (((resp.get("output") or {}).get("message") or {}).get("content")) or []
        texts = [c["text"] for c in content if isinstance(c, dict) and type(c.get("text")) is str]
        if len(texts) != 1:
            raise ValueError("expected exactly one text block")
        return texts[0]


def make_bedrock_model(budget: Budget, max_tokens: int = DEFAULT_MAX_TOKENS) -> BedrockModel:
    """Build a live client. No retries, short timeouts."""
    import boto3
    from botocore.config import Config

    client = boto3.client(
        "bedrock-runtime", region_name=BEDROCK_REGION,
        config=Config(retries={"max_attempts": 1, "mode": "standard"},
                      connect_timeout=5, read_timeout=30))
    return BedrockModel(client, budget, max_tokens)
