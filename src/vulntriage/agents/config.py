"""Settings for the agent workflow, all in one place."""

import os

# The model used unless --model or the VULNTRIAGE_MODEL env var says otherwise.
DEFAULT_MODEL = "claude-opus-5-5"
MODEL_ENV_VAR = "VULNTRIAGE_MODEL"

# How hard the model thinks (output_config.effort). Thinking itself stays on
# (adaptive is the default on this model); effort is the only dial we turn.
EFFORT = {"analyst": "medium", "writer": "medium", "critic": "medium"}

# Most output tokens per call (thinking counts toward this too).
MAX_TOKENS = {"analyst": 12000, "writer": 12000, "critic": 8000}

# Server-side refusal fallback: if the model declines, the API itself retries on
# the fallback model it recommends for that refusal category. One try, no loops.
# Only these models offer it; for any other model the request is sent without it,
# and a refusal simply comes back as a refusal (which the code already handles).
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = ("claude-opus-5-5", "claude-sonnet-5-5")

# Dollars per million tokens: (input, output). Used only to ESTIMATE cost.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-opus-4-8": (5.00, 25.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),  # for prompts up to 100K tokens, which ours always are
}
UNKNOWN_MODEL_PRICE = (10.00, 50.00)  # unknown model: assume an expensive one

DEFAULT_TOP = 10
DEFAULT_MAX_COST = 1.00
MAX_REVISIONS = 2

NOT_FINAL_LINE = "Draft for analyst review: not final until approved."
DECLINED_TEXT = "model declined: analyst must write this item"

KEY_ENV_VAR = "ANTHROPIC_API_KEY"
KEY_FILE_ENV_VAR = "VULNTRIAGE_KEY_FILE"
DEFAULT_KEY_FILE = "~/.config/vulntriage/anthropic_api_key"


def choose_model(cli_value: str | None) -> str:
    """--model wins, then the VULNTRIAGE_MODEL env var, then DEFAULT_MODEL."""
    return cli_value or os.environ.get(MODEL_ENV_VAR) or DEFAULT_MODEL


def price_for(model: str) -> tuple[float, float]:
    """(input, output) dollars per million tokens for a model name."""
    return PRICES.get(model, UNKNOWN_MODEL_PRICE)


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimated dollars for one call."""
    input_price, output_price = price_for(model)
    return (input_tokens * input_price + output_tokens * output_price) / 1_000_000
