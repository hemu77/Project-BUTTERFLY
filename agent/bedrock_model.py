"""Single-attempt Bedrock Converse client with a per-invocation budget at the pinned rates."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
import os
import re
import time
from typing import Any, Callable

from agent.claim_reader import BEDROCK_MODEL_ID_HAIKU_5_5  # re-exported model ID
from agent.models import DEFAULT as DEFAULT_MODEL, UNITS_PER_USD, ModelSpec

BEDROCK_INFERENCE_PROFILE = "us." + BEDROCK_MODEL_ID_HAIKU_5_5
assert BEDROCK_INFERENCE_PROFILE == DEFAULT_MODEL.profile_id
BEDROCK_REGION = "us-east-1"
DEFAULT_MAX_TOKENS = DEFAULT_MODEL.max_tokens  # room for Haiku 5.5 reasoning (observed 34-792)
CONNECT_TIMEOUT_S = 5
READ_TIMEOUT_S = 30
# A call is not started unless the session outlives one worst-case call by this much.
SESSION_MARGIN_S = 60
# scripts/bedrock_eval_role.sh starts the only session a paid run may use, and passes its expiry.
SESSION_EXPIRES_ENV = "BF_SCOPED_SESSION_EXPIRES"
SCOPED_ROLE_ARN = re.compile(r"arn:aws:sts::\d{12}:assumed-role/butterfly-bedrock-eval/bf-eval", re.ASCII)

# One unit is $0.00000001 (agent.models). Rates per token come from the budget's model; at the
# Haiku 5.5 us. profile rate input costs 11 units/token, output 55.
# Single text message, no tools or attachments. Allow one token per UTF-8 byte
# plus an allowance for service framing. This is a local exposure estimate.
FRAMING_TOKENS = 1024


def max_request_units(prompt: str, max_tokens: int, model: ModelSpec = DEFAULT_MODEL) -> int:
    return ((len(prompt.encode("utf-8")) + FRAMING_TOKENS) * model.in_units
            + max_tokens * model.out_units)


def session_margin_s(model: ModelSpec) -> int:
    """A call is not started unless the session outlives one worst-case call of this model."""
    return max(SESSION_MARGIN_S, CONNECT_TIMEOUT_S + model.read_timeout_s + 25)  # Haiku: 60


class BudgetExceeded(RuntimeError):
    """The next request was refused before transmission."""


class SessionExpiring(RuntimeError):
    """The scoped session could expire during the next call; it was not sent."""


class ScopedSessionRequired(RuntimeError):
    """A paid run outside the butterfly-bedrock-eval session from scripts/bedrock_eval_role.sh."""


class InvalidModelReply(ValueError):
    """Bedrock returned an incomplete or unsupported reply."""

    def __init__(self, text: str | None = None):
        super().__init__("invalid Bedrock completion")
        self.text = text


@dataclass
class Attempt:
    reserved_units: int
    model: ModelSpec = DEFAULT_MODEL
    input_tokens: int | None = None
    output_tokens: int | None = None
    seconds: float | None = None  # wall time of the converse call, when it returned

    @property
    def confirmed_units(self) -> int:
        if self.input_tokens is None or self.output_tokens is None:
            return 0
        return self.input_tokens * self.model.in_units + self.output_tokens * self.model.out_units

    def report(self) -> dict:
        confirmed = self.input_tokens is not None
        units = self.confirmed_units if confirmed else self.reserved_units
        return {"in": self.input_tokens, "out": self.output_tokens, "usd": units / UNITS_PER_USD,
                "status": "reported" if confirmed else "uncertain", "seconds": self.seconds}


@dataclass
class Budget:
    """Owned by one sequential evaluation. An attempted send keeps its slot even on error."""
    usd_cap: Decimal | float
    max_calls: int
    model: ModelSpec = DEFAULT_MODEL  # the one model this budget pays for; the client sends it
    attempts: list[Attempt] = field(default_factory=list, init=False)
    halted: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.model, ModelSpec):
            raise ValueError("invalid budget model")
        cap = Decimal(str(self.usd_cap))
        if (not cap.is_finite() or not 0 < cap <= self.model.cap_ceiling_usd
                or type(self.max_calls) is not int or self.max_calls < 0):
            raise ValueError("invalid budget")
        self.usd_cap = cap

    @property
    def calls(self) -> int:
        return len(self.attempts)

    @property
    def confirmed_units(self) -> int:
        return sum(a.confirmed_units for a in self.attempts)

    @property
    def uncertain_units(self) -> int:
        return sum(a.reserved_units for a in self.attempts if a.input_tokens is None)

    def usage_summary(self) -> dict:
        """Reported token totals and call latency over every attempt, for the result files."""
        secs = sorted(a.seconds for a in self.attempts if a.seconds is not None)
        return {"model_key": self.model.key, "model_spec": self.model.describe(),
                "input_tokens": sum(a.input_tokens or 0 for a in self.attempts),
                "output_tokens": sum(a.output_tokens or 0 for a in self.attempts),
                "latency_s": {"n": len(secs), "total": round(sum(secs), 3),
                              "median": secs[len(secs) // 2] if secs else None,
                              "max": secs[-1] if secs else None}}

    @property
    def spent_usd(self) -> float:
        return (self.confirmed_units + self.uncertain_units) / UNITS_PER_USD

    def reserve(self, prompt: str, max_tokens: int) -> Attempt:
        if self.halted or self.calls >= self.max_calls:
            raise BudgetExceeded("budget halted or call cap reached")
        units = max_request_units(prompt, max_tokens, self.model)
        exposure = self.confirmed_units + self.uncertain_units + units
        if Decimal(exposure) / UNITS_PER_USD > self.usd_cap:
            raise BudgetExceeded("next request would exceed the local spend cap")
        attempt = Attempt(units, self.model)
        self.attempts.append(attempt)
        return attempt

    def settle(self, attempt: Attempt, usage: Any, max_tokens: int) -> None:
        if not isinstance(usage, dict):
            raise ValueError("missing Bedrock usage")
        counts = (usage.get("inputTokens"), usage.get("outputTokens"))
        if any(type(count) is not int or count < 0 for count in counts):
            raise ValueError("invalid Bedrock usage")
        attempt.input_tokens, attempt.output_tokens = counts
        if (attempt.confirmed_units > attempt.reserved_units or counts[1] > max_tokens
                or counts[0] * self.model.in_units > attempt.reserved_units - max_tokens * self.model.out_units):
            self.halted = True
            raise ValueError("reported usage exceeds the reservation assumptions")


class BedrockModel:
    def __init__(self, client: Any, budget: Budget, max_tokens: int | None = None, *,
                 deadline: float | None = None, clock: Callable[[], float] = time.time,
                 timer: Callable[[], float] = time.monotonic):
        """The model is the budget's: one object decides both what is sent and what it costs.
        max_tokens defaults to the model's and may not exceed max(model's, 2000)."""
        self.model = budget.model
        if max_tokens is None:
            max_tokens = self.model.max_tokens
        if type(max_tokens) is not int or not 1 <= max_tokens <= max(self.model.max_tokens, 2000):
            raise ValueError("max_tokens out of range for this model")
        self._timer = timer
        self._client = client
        self.deadline = deadline  # the credential expiry, epoch seconds; None: no session check
        self._clock = clock
        self.budget = budget
        self.max_tokens = max_tokens
        self.last_stop_reason: str | None = None

    def complete(self, prompt: str) -> str:
        if type(prompt) is not str:
            raise TypeError("prompt must be str")
        self.last_stop_reason = None
        if self.deadline is not None and self.deadline - self._clock() < session_margin_s(self.model):
            raise SessionExpiring("scoped session expires before the next call could finish; not sent")
        attempt = self.budget.reserve(prompt, self.max_tokens)
        started = self._timer()
        resp = self._client.converse(
            modelId=self.model.profile_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            # no temperature for any model: Haiku 5.5 rejects it (live 2026-12-01 UTC); the 5.5 model
            # cards for Sonnet and Opus do not document it
            inferenceConfig={"maxTokens": self.max_tokens},
        )
        attempt.seconds = round(self._timer() - started, 3)
        self.budget.settle(attempt, resp.get("usage"), self.max_tokens)
        reason = resp.get("stopReason")
        self.last_stop_reason = reason if type(reason) is str else None
        content = ((resp.get("output") or {}).get("message") or {}).get("content")
        text = _single_text(content)
        if self.last_stop_reason not in ("end_turn", "stop_sequence"):
            raise InvalidModelReply(text)
        return text


def _single_text(content: Any) -> str:
    """Exactly one {"text": str} block, plus any number of blocks that are only {"reasoningContent":
    dict}. Haiku 5.5 adds a reasoning block before the answer on real ticket prompts (live
    2026-12-01 UTC). Reasoning is discarded unread: it never reaches the caller or any log.
    Anything else (no text, two texts, tool use, mixed keys) is invalid."""
    if type(content) is not list:
        raise InvalidModelReply()
    texts = []
    for block in content:
        if type(block) is not dict:
            raise InvalidModelReply()
        if block.keys() == {"text"} and type(block["text"]) is str:
            texts.append(block["text"])
        elif block.keys() == {"reasoningContent"} and type(block["reasoningContent"]) is dict:
            continue
        else:
            raise InvalidModelReply()
    if len(texts) != 1:
        raise InvalidModelReply()
    return texts[0]


def _session_deadline(environ, sts) -> float:
    raw = environ.get(SESSION_EXPIRES_ENV)
    try:
        expires = datetime.fromisoformat(raw or "")
    except ValueError:
        expires = None
    if expires is None or expires.tzinfo is None:
        raise ScopedSessionRequired(f"{SESSION_EXPIRES_ENV} is missing or not a zoned time")
    try:
        arn = sts.get_caller_identity()["Arn"]
    except Exception as exc:
        raise ScopedSessionRequired(f"cannot read the caller identity ({type(exc).__name__})") from None
    if not isinstance(arn, str) or not SCOPED_ROLE_ARN.fullmatch(arn):
        raise ScopedSessionRequired("caller is not the butterfly-bedrock-eval session")
    return expires.timestamp()


def make_bedrock_model(budget: Budget) -> BedrockModel:
    """The paid entry point has no external model, temperature or token-limit settings. It runs
    only inside the scoped session (checked with sts:GetCallerIdentity, which needs no
    permission) and stops before any call that could outlive that session."""
    import boto3
    from botocore.config import Config

    config = Config(retries={"total_max_attempts": 1, "mode": "standard"},
                    connect_timeout=CONNECT_TIMEOUT_S, read_timeout=budget.model.read_timeout_s,
                    ignore_configured_endpoint_urls=True)
    deadline = _session_deadline(os.environ, boto3.client("sts", region_name=BEDROCK_REGION, config=config))
    client = boto3.client("bedrock-runtime", region_name=BEDROCK_REGION, config=config)
    return BedrockModel(client, budget, deadline=deadline)
