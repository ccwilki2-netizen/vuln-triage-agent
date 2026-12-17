"""The data shapes used everywhere in the project.

Pydantic checks every field when an object is created, so bad data fails early
with a clear message instead of causing strange results later.
"""

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

# affected     = inside a vulnerable range, or equal to a listed vulnerable version
# not_affected = NVD gives ranges only, and the version is outside all of them
# not_listed   = NVD names specific versions and this one is not among them (likely safe)
# unknown      = the data cannot settle it; an analyst must look
VersionStatus = Literal["affected", "not_affected", "not_listed", "unknown"]


class Asset(BaseModel):
    """One piece of software the company runs (one row of the inventory CSV)."""

    asset_id: str
    asset_name: str
    vendor: str
    product: str
    version: str
    criticality: int = Field(ge=1, le=5)  # 1 = minor, 5 = business-critical
    internet_facing: bool
    environment: Literal["prod", "test"]
    owner_team: str


class KevEntry(BaseModel):
    """One vulnerability from the CISA Known Exploited Vulnerabilities catalog."""

    cve_id: str
    vendor: str
    product: str
    name: str
    date_added: date
    short_description: str
    required_action: str
    due_date: date | None
    ransomware_use: bool  # True only when CISA says "Known"
    cwes: list[str] = []


class VersionRange(BaseModel):
    """One 'vulnerable software' line from NVD (a cpeMatch entry).

    Either `exact_version` is set (one specific version is vulnerable), or the
    start/end bounds describe a range. A bound left as None means "no limit".
    """

    cpe_vendor: str
    cpe_product: str
    exact_version: str | None = None  # e.g. "8.0"; None when the CPE says "*"
    update: str | None = None  # CPE update field, e.g. "update1"; None for "*" or "-"
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None


class NvdRecord(BaseModel):
    """What we keep from the NVD entry of one CVE: severity and affected versions."""

    cve_id: str
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_version: str | None = None
    ranges: list[VersionRange] = []


class Finding(BaseModel):
    """One asset that is (or may be) exposed to one known-exploited vulnerability."""

    asset: Asset
    kev: KevEntry
    epss: float | None = None  # probability of exploitation in the next 30 days (0-1)
    epss_percentile: float | None = None
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_version: str | None = None
    version_status: VersionStatus = "unknown"
    version_detail: str = ""  # plain-English explanation of the version decision
    needs_analyst_judgment: bool = False
    judgment_reason: str = ""
    overdue: bool = False  # KEV due date has passed (information only, no points)
    suppressed: bool = False  # True when version_status is "not_affected"
    score: float = 0.0
    score_breakdown: dict[str, float] = {}
    band: str = ""
    sources: list[str] = []
