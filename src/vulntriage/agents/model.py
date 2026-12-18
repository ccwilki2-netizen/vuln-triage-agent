"""The model boundary: every call to Claude goes through ClaudeModel.

FakeModel has the same three methods and returns deterministic output built from
its input, so tests and --dry-run need no network and no key.

Each method returns a CallResult: the validated output, or None plus the reason
(declined, cut off, failed validation). Problems become issues, not crashes.
API errors (bad key, network down, ...) raise ModelCallError and stop the run.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import anthropic
from pydantic import ValidationError

from vulntriage.agents import prompts
from vulntriage.agents.basic_brief import render_brief_body
from vulntriage.agents.config import (
    EFFORT, FALLBACK_BETA, FALLBACK_MODELS, MAX_TOKENS, estimate_cost,
)
from vulntriage.agents.schemas import (
    AnalystOutput, BriefDraft, CritiqueOutput, FindingAnalysis, Issue,
)


class ModelCallError(Exception):
    """The API call failed (bad key, unknown model, network, ...). The run stops."""


class CostLimitError(Exception):
    """The next call could push the estimated cost past --max-cost."""


@dataclass
class CallResult:
    """What one model call produced."""

    output: Any = None  # the validated pydantic object, or None
    declined: bool = False  # True when the final answer was a refusal
    problem: str = ""  # why output is None, in plain English


@dataclass
class CallRecord:
    """One line of out/run_log.jsonl for a model call. Never holds a prompt or the key."""

    node: str
    model: str
    served_by: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    stop_reason: str
    request_id: str
    note: str = ""
    time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def as_log(self) -> dict:
        return {"event": "model_call", **self.__dict__}


class ClaudeModel:
    """Calls Claude through the official SDK, with structured outputs and a cost guard."""

    def __init__(self, client, model: str, max_cost: float):
        self.client = client  # an anthropic.Anthropic, or a stub in tests
        self.model = model
        self.max_cost = max_cost
        self.calls: list[CallRecord] = []

    @property
    def spent(self) -> float:
        return sum(call.cost_usd for call in self.calls)

    # --- the three jobs -------------------------------------------------------
    def analyze(self, findings_data: list[dict]) -> CallResult:
        return self._call("analyst", prompts.ANALYST_SYSTEM,
                          prompts.analyst_message(findings_data), AnalystOutput)

    def write_brief(self, context: dict, issues: list[Issue], previous_draft: str) -> CallResult:
        return self._call("writer", prompts.WRITER_SYSTEM,
                          prompts.writer_message(context, issues, previous_draft), BriefDraft)

    def critique(self, brief: str, data: dict) -> CallResult:
        return self._call("critic", prompts.CRITIC_SYSTEM,
                          prompts.critic_message(brief, data), CritiqueOutput)

    # --- one request ----------------------------------------------------------
    def _worst_case_cost(self, node: str, system: str, user: str) -> float:
        """Upper estimate for the next call: ~3 characters per input token, full max_tokens out."""
        input_guess = (len(system) + len(user)) // 3
        return estimate_cost(self.model, input_guess, MAX_TOKENS[node])

    def _call(self, node: str, system: str, user: str, output_type) -> CallResult:
        worst = self._worst_case_cost(node, system, user)
        if self.spent + worst > self.max_cost:
            raise CostLimitError(
                f"stopped before the {node} call: spent ${self.spent:.4f}, the call could cost up "
                f"to ${worst:.4f}, limit ${self.max_cost:.2f}"
            )
        # The refusal fallback is only sent to the models that offer it.
        fallback = ({"betas": [FALLBACK_BETA], "fallbacks": "default"}
                    if self.model in FALLBACK_MODELS else {})
        try:
            response = self.client.beta.messages.parse(
                model=self.model,
                max_tokens=MAX_TOKENS[node],
                system=system,
                messages=[{"role": "user", "content": user}],
                thinking={"type": "adaptive"},
                output_config={"effort": EFFORT[node]},
                output_format=output_type,
                **fallback,
            )
        except ValidationError:
            # The answer came back but did not fit the schema (or was cut off).
            # Usage is lost with the exception, so book the worst case as spent.
            self.calls.append(CallRecord(node, self.model, "unknown", 0, 0, round(worst, 6),
                                         "invalid_output", "", note="cost is the worst-case estimate"))
            return CallResult(problem=f"{node} output failed validation")
        except anthropic.AuthenticationError as error:
            raise ModelCallError("the API key was rejected (401)") from error
        except anthropic.PermissionDeniedError as error:
            raise ModelCallError("the API key may not use this model (403)") from error
        except anthropic.NotFoundError as error:
            raise ModelCallError(f"model {self.model!r} not found (404)") from error
        except anthropic.BadRequestError as error:
            raise ModelCallError(f"bad request (400): {error.message}") from error
        except anthropic.RateLimitError as error:
            raise ModelCallError("rate limited (429) after the SDK's retries; try later") from error
        except anthropic.APIStatusError as error:
            raise ModelCallError(f"API error {error.status_code} after the SDK's retries") from error
        except anthropic.APITimeoutError as error:
            raise ModelCallError("the request timed out") from error
        except anthropic.APIConnectionError as error:
            raise ModelCallError("could not reach the API (network)") from error

        return self._read(node, response)

    def _read(self, node: str, response) -> CallResult:
        """Log the call, then check stop_reason before touching the content."""
        usage = response.usage
        served_by = response.model or self.model
        record = CallRecord(
            node=node,
            model=self.model,
            served_by=served_by,
            input_tokens=usage.input_tokens or 0,
            output_tokens=usage.output_tokens or 0,
            cost_usd=round(estimate_cost(served_by, usage.input_tokens or 0, usage.output_tokens or 0), 6),
            stop_reason=str(response.stop_reason),
            request_id=getattr(response, "_request_id", None) or "",
        )
        self.calls.append(record)

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            record.note = f"refusal (category: {category})"
            return CallResult(declined=True, problem=f"{node}: model declined (category: {category})")
        if response.stop_reason == "max_tokens":
            return CallResult(problem=f"{node}: answer cut off at max_tokens")
        if response.parsed_output is None:
            return CallResult(problem=f"{node}: no structured output in the answer")
        if served_by != self.model:
            record.note = f"served by fallback model {served_by}"
        return CallResult(output=response.parsed_output)


class FakeModel:
    """Same methods as ClaudeModel, no network: deterministic output built from the input."""

    model = "fake"

    def __init__(self):
        self.calls: list[CallRecord] = []

    @property
    def spent(self) -> float:
        return 0.0

    def _record(self, node: str) -> None:
        self.calls.append(CallRecord(node, "fake", "fake", 0, 0, 0.0, "end_turn", "dry-run"))

    def analyze(self, findings_data: list[dict]) -> CallResult:
        self._record("analyst")
        analyses = []
        for f in findings_data:
            exposure = "internet-facing" if f["internet_facing"] else "internal"
            if f["version_status"] == "affected":
                action_type = "patch"
                action = f"Apply the vendor fix. KEV required action: {f['kev_required_action']}"
            else:
                action_type = "confirm_version"
                action = ("Confirm the installed version against the vendor advisory, then act. "
                          f"KEV required action: {f['kev_required_action']}")
            analyses.append(FindingAnalysis(
                cve_id=f["cve_id"],
                asset_id=f["asset_id"],
                why_it_matters=(f"{f['asset_name']} runs {f['product']} {f['installed_version']}, "
                                f"is {exposure} and has criticality {f['criticality_1_to_5']} of 5. "
                                f"CISA lists {f['cve_id']} as exploited in the wild."),
                action_type=action_type,
                recommended_action=action,
                analyst_question=(f"Check: {f['judgment_reason']}"
                                  if f["needs_analyst_judgment"] else None),
                confidence="high" if not f["needs_analyst_judgment"] else "medium",
                confidence_reason="dry run: built from the data without a model",
            ))
        return CallResult(output=AnalystOutput(analyses=analyses, data_warnings=[]))

    def write_brief(self, context: dict, issues: list[Issue], previous_draft: str) -> CallResult:
        self._record("writer")
        return CallResult(output=BriefDraft(markdown=render_brief_body(context)))

    def critique(self, brief: str, data: dict) -> CallResult:
        self._record("critic")
        return CallResult(output=CritiqueOutput(issues=[]))
