"""A plain brief built by code alone, from the same context the writer gets.

Used by FakeModel (dry runs) and when the writer model declines, so there is
always a draft with the right numbers for an analyst to finish.
"""

from vulntriage.agents.config import NOT_FINAL_LINE
from vulntriage.scoring import P1_MIN, P2_MIN, WEIGHTS

METHOD_HEADING = "## Method and sources"

# Plain-English meaning of each score part (the points come from scoring.WEIGHTS).
PART_MEANING = {
    "kev": "listed in the CISA KEV catalog (every finding)",
    "ransomware": "CISA says it is known to be used in ransomware",
    "epss": "EPSS probability of exploitation in the next 30 days, times the maximum",
    "severity": "CVSS base score / 10, times the maximum",
    "criticality": "(asset criticality - 1) / 4, times the maximum",
    "exposure": "the asset is reachable from the internet",
}


def method_and_sources(closing: str = NOT_FINAL_LINE) -> str:
    """The method section and the closing line, written by code from the real weights.

    The model never writes this part, so it cannot misdescribe the scoring. The
    closing line is the "not final" line for a draft, "Final: approved by ..." for
    the final brief.
    """
    lines = [
        METHOD_HEADING,
        "",
        "Each asset in the inventory was matched by vendor and product name to the CISA KEV "
        "catalog. Each finding gets a 0-100 score; each part adds at most these points "
        "(missing data adds 0):",
        "",
    ]
    lines += [f"- {name}: {points} points, {PART_MEANING.get(name, name)}"
              for name, points in WEIGHTS.items()]
    lines += [
        "",
        f"Bands: P1 (score {P1_MIN} or more) fix now, P2 ({P2_MIN} to under {P1_MIN}) fix this "
        f"week, P3 (under {P2_MIN}) schedule. Overdue (the KEV due date has passed) is shown as "
        "information and adds no points.",
        "",
        "Version status, from NVD's vulnerable version lines:",
        "",
        "- affected: the installed version is inside a vulnerable range or equals a listed "
        "vulnerable version; banded by score.",
        "- unknown: the data cannot settle it; banded by score and flagged for an analyst.",
        "- not_listed: NVD names specific versions and this one is not among them; set aside as "
        "REVIEW (probably not affected, an analyst confirms).",
        "- not_affected: the installed version is outside every vulnerable range; suppressed "
        "(score 0).",
        "",
        "Scores, bands and version statuses are computed by code and reproduced in this brief "
        "unchanged.",
        "",
        "Sources: CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog , "
        "FIRST EPSS https://www.first.org/epss/ , NIST NVD https://nvd.nist.gov/",
        "",
        closing,
    ]
    return "\n".join(lines) + "\n"


def finish_draft(body: str) -> str:
    """Append the code-written closing to a draft body (drops any "not final" line in the body)."""
    kept = [line for line in body.rstrip().splitlines() if line.strip() != NOT_FINAL_LINE]
    return "\n".join(kept).rstrip() + "\n\n" + method_and_sources()


SECTIONS = [("P1", "Fix now (P1)"), ("P2", "This week (P2)"), ("P3", "Schedule (P3)")]


def team_note(scope: dict) -> str:
    """' (team X only)' when the run was limited to one owner team, else nothing."""
    return f" (team {scope['team']} only)" if scope.get("team") else ""


def _cell(value) -> str:
    return str(value).replace("|", "/").replace("\n", " ")


def render_basic_brief(context: dict) -> str:
    """The full plain brief: the body plus the code-written method section and closing line."""
    return finish_draft(render_brief_body(context))


def render_brief_body(context: dict) -> str:
    """The brief body as Markdown (no method section). Every number comes from the context."""
    scope, numbers = context["scope"], context["numbers"]
    analyses = {(a["cve_id"], a["asset_id"]): a for a in context["analyses"]}
    lines = [
        f"# Vulnerability intelligence brief: {scope['inventory']}",
        "",
        f"Date: {context['brief_date']}. Scope: inventory `{scope['inventory']}`{team_note(scope)}, "
        f"CISA KEV catalog {scope['kev_catalog_version']}, {scope['mode']} feed data.",
        "",
        "## Executive summary",
        "",
        f"- This brief covers the top {numbers['covered']} of {numbers['active_total']} "
        "active findings (P1-P3) by score.",
        f"- Covered: P1 {numbers['covered_by_band']['P1']}, P2 {numbers['covered_by_band']['P2']}, "
        f"P3 {numbers['covered_by_band']['P3']}.",
        f"- {numbers['covered_needing_judgment']} covered findings need analyst judgment.",
        "",
    ]
    for band, title in SECTIONS:
        rows = [f for f in context["findings"] if f["band"] == band]
        if not rows and band != "P1":
            continue
        lines += [f"## {title}", "", "| CVE | Asset | Score | Band | Why | Action |",
                  "|---|---|---|---|---|---|"]
        for f in rows:
            a = analyses.get((f["cve_id"], f["asset_id"]), {})
            lines.append("| " + " | ".join(_cell(v) for v in [
                f["cve_id"], f"{f['asset_id']} {f['asset_name']}", f["score"], f["band"],
                a.get("why_it_matters", ""), a.get("recommended_action", ""),
            ]) + " |")
        lines.append("")

    lines += ["## Needs analyst judgment", ""]
    for f in context["findings"]:
        if f["needs_analyst_judgment"]:
            a = analyses.get((f["cve_id"], f["asset_id"]), {})
            question = a.get("analyst_question") or f["judgment_reason"]
            lines.append(f"- {f['cve_id']} on {f['asset_id']}: {_cell(question)}")
    lines += [
        "",
        "## Set aside",
        "",
        f"- REVIEW: {numbers['review']} (NVD names specific vulnerable versions and the installed "
        "one is not among them: probably not affected, an analyst confirms).",
        f"- Suppressed: {numbers['suppressed']} (the installed version is outside every "
        "vulnerable range in NVD).",
        "",
    ]
    return "\n".join(lines)
