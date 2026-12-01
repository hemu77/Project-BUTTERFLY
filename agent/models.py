"""Claim-reader model registry for the paid evaluations ("bring your own Claude model").

The production claim reader stays Claude Haiku 5.5 (AGENTS.md, fixed decision). Other models exist
here only so scripts/eval_claims.py and attacks/run.py --mode live can measure them side by side.
The registry is a closed allow-list: an id that is not here is refused, never passed through.

Each entry is the Bedrock US geo cross-region inference profile (`us.` prefix, routes to us-east-1,
us-east-2, us-west-2) that the scoped eval role (scripts/bedrock_eval_role.sh) is allowed to invoke.

Prices are USD per 1M tokens for that profile, on-demand, Standard tier, from the AWS Price List
offer file AmazonBedrockFoundationModels, region us-east-1, publication 2026-12-01T14:51:17Z
(https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrockFoundationModels/current/us-east-1/index.json,
the data behind https://aws.amazon.com/bedrock/pricing/). Usage types `USE1_input_tokens_standard`
and `USE1_output_tokens_standard` are the geo/in-region rates; `..._global_standard` (the global.
profile) is 10% lower and is not used. Haiku 5.5 was pinned at $0.10/$0.50 before 2026-12-01: that
is the GLOBAL rate; the us. profile this repo calls is billed $0.11/$0.55 (FAILURES.md 2026-12-01).

Money is counted in integer units of $0.00000001 (1e-8 USD) so every rate is exact.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Mapping

UNITS_PER_USD = 100_000_000  # one unit is $0.00000001
ENV_VAR = "BF_MODEL_ID"
PRICE_SOURCE = ("AWS Price List, offer AmazonBedrockFoundationModels us-east-1, publication "
                "2026-12-01T14:51:17Z, usage types USE1_{input,output}_tokens_standard")
# The cost-cap ceiling scales with the output price: Haiku's $1.00 ceiling times price / Haiku price.
HAIKU_CAP_CEILING_USD = Decimal("1.00")
EVAL_DEFAULT_CAP_HAIKU = Decimal("0.10")      # scripts/eval_claims.py default for Haiku
ATTACKS_DEFAULT_CAP_HAIKU = Decimal("0.25")   # attacks/run.py default for Haiku


@dataclass(frozen=True)
class ModelSpec:
    key: str                 # short name used on the command line and in file names
    display: str
    model_id: str            # foundation model id (what the inference profile routes to)
    usd_in_per_m: Decimal    # USD per 1M input tokens, us. geo profile, on demand
    usd_out_per_m: Decimal   # USD per 1M output tokens
    temperature_allowed: bool  # False: never send `temperature` (the request never sends it anyway)
    max_tokens: int          # maxTokens sent; reasoning comes out of this budget
    verified: str            # where the id and price were checked
    read_timeout_s: int = 30  # one call's read timeout; a thinking model writing maxTokens needs longer

    @property
    def profile_id(self) -> str:
        return "us." + self.model_id

    @property
    def in_units(self) -> int:
        """Units per input token."""
        return _units(self.usd_in_per_m)

    @property
    def out_units(self) -> int:
        return _units(self.usd_out_per_m)

    @property
    def cap_ceiling_usd(self) -> Decimal:
        return HAIKU_CAP_CEILING_USD * self.usd_out_per_m / HAIKU.usd_out_per_m

    def default_cap(self, haiku_default: Decimal) -> Decimal:
        return haiku_default * self.usd_out_per_m / HAIKU.usd_out_per_m

    def usd(self, input_tokens: int, output_tokens: int) -> Decimal:
        return (Decimal(input_tokens) * self.usd_in_per_m + Decimal(output_tokens) * self.usd_out_per_m) / 1_000_000

    def describe(self) -> dict:
        return {"key": self.key, "display": self.display, "model_id": self.model_id,
                "inference_profile": self.profile_id, "usd_in_per_m": str(self.usd_in_per_m),
                "usd_out_per_m": str(self.usd_out_per_m), "max_tokens": self.max_tokens,
                "temperature_allowed": self.temperature_allowed, "price_source": PRICE_SOURCE}


def _units(usd_per_m: Decimal) -> int:
    units = usd_per_m * UNITS_PER_USD / 1_000_000
    if units != units.to_integral_value() or units <= 0:
        raise ValueError("price is not a whole number of units per token")
    return int(units)


HAIKU = ModelSpec(
    key="haiku-5-5", display="Claude Haiku 5.5", model_id="anthropic.claude-haiku-5-5",
    usd_in_per_m=Decimal("0.11"), usd_out_per_m=Decimal("0.55"),
    temperature_allowed=False,  # live 2026-12-01 UTC: ValidationException "deprecated for this model"
    max_tokens=1500,  # observed 34-792 output tokens per ticket over 145 live calls
    verified="model id: list-foundation-models 2026-11-24 and 725 live calls 2026-12-01; price: Price List 2026-12-01")
SONNET = ModelSpec(
    key="sonnet-5-5", display="Claude Sonnet 5.5", model_id="anthropic.claude-sonnet-5-5",
    usd_in_per_m=Decimal("2.20"), usd_out_per_m=Decimal("11.00"),
    temperature_allowed=False,  # not documented on the model card: treated as not allowed
    max_tokens=3000,  # adaptive thinking is on and cannot be disabled (model card)
    verified="model id and us. profile: Bedrock model card model-card-anthropic-claude-sonnet-5-5 (read 2026-12-01); "
             "price: Price List 2026-12-01; us. profile ACTIVE in us-east-1 (read-only listing 2026-12-01); not yet called live",
    read_timeout_s=120)
OPUS = ModelSpec(
    key="opus-5-5", display="Claude Opus 5.5", model_id="anthropic.claude-opus-5-5",
    usd_in_per_m=Decimal("4.40"), usd_out_per_m=Decimal("22.00"),
    temperature_allowed=False,  # not documented on the model card: treated as not allowed
    max_tokens=3000,  # adaptive thinking always on, default effort medium (model card)
    verified="model id and us. profile: Bedrock model card model-card-anthropic-claude-opus-5-5 (read 2026-12-01); "
             "price: Price List 2026-12-01; us. profile ACTIVE in us-east-1 (read-only listing 2026-12-01); not yet called live",
    read_timeout_s=120)

MODELS: dict[str, ModelSpec] = {m.key: m for m in (HAIKU, SONNET, OPUS)}
DEFAULT = HAIKU


class UnknownModel(ValueError):
    """Not in the registry, or the flag and the environment disagree."""


def resolve(name: str) -> ModelSpec:
    """A registry key, model id or us. profile id; anything else is refused."""
    for m in MODELS.values():
        if name in (m.key, m.model_id, m.profile_id):
            return m
    raise UnknownModel(f"unknown model {name!r}; known: {', '.join(MODELS)}")


def select(flag: str | None, environ: Mapping[str, str]) -> ModelSpec:
    """--model wins only if BF_MODEL_ID is unset or names the same model; neither: Haiku 5.5."""
    env = environ.get(ENV_VAR) or None
    chosen = [resolve(v) for v in (flag, env) if v is not None]
    if len({m.key for m in chosen}) > 1:
        raise UnknownModel(f"--model and {ENV_VAR} name different models")
    return chosen[0] if chosen else DEFAULT


def out_name_ok(model: ModelSpec, filename: str) -> bool:
    """A non-default model's result file must carry its key, so Haiku files are never overwritten
    or mistaken for another model's. Haiku files must not carry another model's key."""
    if model is DEFAULT:
        return not any(k in filename for k in MODELS if k != DEFAULT.key)
    return model.key in filename
