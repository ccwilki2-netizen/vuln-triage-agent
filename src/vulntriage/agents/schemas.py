"""The shapes the model must answer in (structured outputs), plus Issue.

The SDK turns each pydantic model into a JSON schema, the API makes the model
answer in that shape, and the SDK validates the answer back into the model.
"""

from typing import Literal

from pydantic import BaseModel


class FindingAnalysis(BaseModel):
    """The analyst's explanation of one selected finding."""

    cve_id: str
    asset_id: str
    why_it_matters: str  # 2-3 sentences about THIS asset
    action_type: Literal["patch", "mitigate", "confirm_version"]
    recommended_action: str
    analyst_question: str | None  # required when the finding needs analyst judgment
    confidence: Literal["high", "medium", "low"]
    confidence_reason: str  # one line


class AnalystOutput(BaseModel):
    """Everything the analyst returns in one call."""

    analyses: list[FindingAnalysis]
    data_warnings: list[str]  # e.g. instructions found inside the feed data


class BriefDraft(BaseModel):
    """The writer's draft: the whole brief as Markdown."""

    markdown: str


class Issue(BaseModel):
    """One problem found in the brief or the analyses."""

    kind: str  # e.g. unknown_cve, wrong_score, missing_p1, unsupported_claim
    text: str
    where: str = ""


class CritiqueOutput(BaseModel):
    """The model check: claims in the brief that the data does not support."""

    issues: list[Issue]
