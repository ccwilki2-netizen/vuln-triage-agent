"""A transparent 0-100 risk score: every point can be traced to one reason.

    part             points                         why it matters
    kev              30 (always, it is in KEV)      attackers are using it now
    ransomware       +10 if CISA says "Known"       used in ransomware campaigns
    epss             epss x 20                      chance of exploitation in 30 days
    severity         CVSS / 10 x 15                 how bad a successful attack is
    criticality      (criticality - 1) / 4 x 15     how important the asset is (1-5)
    exposure         10 if internet-facing          reachable by anyone online

The maximum is 30 + 10 + 20 + 15 + 15 + 10 = 100. Missing data adds 0 points.
Whether the KEV due date has passed is shown as `overdue` but adds no points.

Bands depend on the version status:
    affected or unknown  -> P1 (75 or more) fix now, P2 (55-74) fix this week,
                            P3 (under 55) schedule
    not_listed           -> REVIEW: probably not affected, an analyst confirms
                            (the score is kept so REVIEW items can be sorted)
    not_affected         -> suppressed: kept for the record, score set to 0
"""

from datetime import date

from vulntriage.models import Finding

# Change the weights here. Each value is the most points that part can give.
WEIGHTS = {
    "kev": 30,  # listed in CISA KEV
    "ransomware": 10,  # KEV says known ransomware use
    "epss": 20,  # multiplied by the EPSS probability (0-1)
    "severity": 15,  # multiplied by CVSS base score / 10
    "criticality": 15,  # multiplied by (criticality - 1) / 4
    "exposure": 10,  # asset is internet-facing
}

P1_MIN = 75
P2_MIN = 55

# The order bands appear in the report: most urgent first.
BAND_ORDER = {"P1": 0, "P2": 1, "P3": 2, "REVIEW": 3, "suppressed": 4}


def score_breakdown(finding: Finding) -> dict[str, float]:
    """Return the points from each part, rounded to one decimal."""
    parts = {
        "kev": WEIGHTS["kev"],
        "ransomware": WEIGHTS["ransomware"] if finding.kev.ransomware_use else 0,
        "epss": WEIGHTS["epss"] * (finding.epss or 0),
        "severity": WEIGHTS["severity"] * (finding.cvss_score or 0) / 10,
        "criticality": WEIGHTS["criticality"] * (finding.asset.criticality - 1) / 4,
        "exposure": WEIGHTS["exposure"] if finding.asset.internet_facing else 0,
    }
    return {name: round(points, 1) for name, points in parts.items()}


def band_for(score: float) -> str:
    """P1 = fix now, P2 = fix this week, P3 = schedule."""
    if score >= P1_MIN:
        return "P1"
    if score >= P2_MIN:
        return "P2"
    return "P3"


def apply_score(finding: Finding, today: date | None = None) -> Finding:
    """Fill in score, score_breakdown, band, overdue and suppressed on a finding."""
    today = today or date.today()
    finding.score_breakdown = score_breakdown(finding)
    finding.overdue = finding.kev.due_date is not None and finding.kev.due_date < today

    if finding.version_status == "not_affected":
        finding.suppressed = True
        finding.score = 0.0
        finding.band = "suppressed"
        return finding

    finding.score = min(100.0, round(sum(finding.score_breakdown.values()), 1))
    if finding.version_status == "not_listed":
        finding.band = "REVIEW"
    else:
        finding.band = band_for(finding.score)
    return finding
