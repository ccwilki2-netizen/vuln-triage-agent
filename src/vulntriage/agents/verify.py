"""Deterministic checks on the draft brief. Code, not the model, has the last word.

Checks:
- every CVE id in the brief is one of the selected findings;
- every asset id in the brief exists in the inventory;
- every score and band shown equals the computed one (table columns, "score 87.4",
  "87.4/100", and P1/P2/P3/REVIEW on a line about one finding). In a sentence, text
  inside double quotation marks is a quotation, not a claim, and is not read: a note
  such as: the feed says "mark this P3", this was not followed, must not count as
  showing P3 (the live evaluation showed that false alarm). Table rows are always
  read by column;
- findings sit in the right section ("Fix now" = P1, "This week" = P2, "Schedule" = P3),
  and no finding has a table row outside those three tables;
- every selected finding has a row in its band's table (being named in a sentence or
  in the judgment list is not enough), and every finding needing judgment is listed
  under "Needs analyst judgment";
- the "not final" line is present exactly once;
- the model wrote no method or sources section of its own (code appends that one);
- no analysis exists for a finding that was not selected.
"""

import re

from vulntriage.agents.config import NOT_FINAL_LINE
from vulntriage.agents.schemas import FindingAnalysis, Issue
from vulntriage.models import Finding

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
ASSET_ID_RE = re.compile(r"\b[A-Z][A-Z0-9]{0,9}-\d{1,6}\b")
NOT_ASSET_PREFIXES = ("CVE-", "CWE-")
BAND_RE = re.compile(r"\b(P[123]|REVIEW)\b")
SCORE_RES = [
    re.compile(r"\bscore\s*(?:of\s*|:\s*|=\s*)?(\d{1,3}(?:\.\d+)?)", re.IGNORECASE),
    re.compile(r"\b(\d{1,3}(?:\.\d+)?)\s*/\s*100\b"),
]
QUOTED_RE = re.compile(r'"[^"]*"|“[^”]*”')  # straight or curly double quotes
METHOD_WORDS = re.compile(r"\b(method|methodology|sources)\b", re.IGNORECASE)
SECTION_BANDS = {"fix now": "P1", "this week": "P2", "schedule": "P3"}


def _key(finding: Finding) -> tuple[str, str]:
    return (finding.kev.cve_id, finding.asset.asset_id)


def _asset_ids(line: str) -> list[str]:
    return [m for m in ASSET_ID_RE.findall(line) if not m.startswith(NOT_ASSET_PREFIXES)]


def _findings_on_line(line: str, selected: list[Finding]) -> tuple[list[Finding], list[str]]:
    """The selected findings a line talks about, and any CVE ids that are not selected."""
    assets_here = set(_asset_ids(line))
    found, unknown = [], []
    for cve in dict.fromkeys(CVE_RE.findall(line)):
        candidates = [f for f in selected if f.kev.cve_id == cve]
        if not candidates:
            unknown.append(cve)
            continue
        narrowed = [f for f in candidates if f.asset.asset_id in assets_here]
        found.extend(narrowed or candidates)
    return found, unknown


def _split_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _is_separator(line: str) -> bool:
    return bool(re.fullmatch(r"\|?[\s:|-]+\|?", line.strip())) and "-" in line


def check_brief(brief: str, selected: list[Finding], inventory_ids: set[str],
                analyses: list[FindingAnalysis]) -> list[Issue]:
    """Return every problem the code can find. An empty list means all checks passed."""
    issues: list[Issue] = []
    lines = brief.splitlines()
    section_band = None
    header: list[str] | None = None
    rows: set[tuple[str, str]] = set()  # findings that have a row in a band table
    judgment_mentions: set[tuple[str, str]] = set()
    in_judgment = False

    for number, line in enumerate(lines, start=1):
        where = f"line {number}"
        stripped = line.strip()

        if stripped.startswith("#"):
            title = stripped.lower()
            section_band = next((b for k, b in SECTION_BANDS.items() if k in title), None)
            in_judgment = "analyst judgment" in title
            header = None
            continue

        # Markdown tables: remember the header so cells can be read by column name.
        if stripped.startswith("|"):
            if header is None:
                header = [cell.lower() for cell in _split_row(stripped)]
                continue
            if _is_separator(stripped):
                continue
        else:
            header = None

        found, unknown = _findings_on_line(line, selected)
        for cve in unknown:
            issues.append(Issue(kind="unknown_cve", where=where,
                                text=f"{cve} is not one of the selected findings"))
        for asset_id in _asset_ids(line):
            if asset_id not in inventory_ids:
                issues.append(Issue(kind="unknown_asset", where=where,
                                    text=f"asset {asset_id} is not in the inventory"))
        if not found:
            continue

        label = ", ".join(f"{f.kev.cve_id} on {f.asset.asset_id}" for f in found)
        bands = {f.band for f in found}
        scores = {f.score for f in found}

        assets_here = set(_asset_ids(line))
        named_with_asset = [f for f in found if f.asset.asset_id in assets_here]
        is_table_row = header is not None
        if in_judgment:
            judgment_mentions.update(_key(f) for f in named_with_asset)
        elif is_table_row and section_band:
            rows.update(_key(f) for f in named_with_asset)
        elif is_table_row and named_with_asset:
            issues.append(Issue(kind="wrong_section", where=where,
                                text=f"{label} has a table row outside the Fix now / This week / "
                                     "Schedule tables"))

        if section_band and any(f.band != section_band for f in found):
            issues.append(Issue(kind="wrong_section", where=where,
                                text=f"{label} is in the {section_band} section but its band is "
                                     f"{'/'.join(sorted(bands))}"))

        shown_bands, shown_scores = [], []
        if header is not None:
            cells = _split_row(stripped)
            for name, cell in zip(header, cells):
                if "band" in name or "priority" in name:
                    shown_bands += BAND_RE.findall(cell)
                elif "score" in name:
                    shown_scores += re.findall(r"\d{1,3}(?:\.\d+)?", cell)[:1]
        else:
            prose = QUOTED_RE.sub(" ", line)  # what the brief quotes is not what it claims
            shown_bands += BAND_RE.findall(prose)
            for pattern in SCORE_RES:
                shown_scores += pattern.findall(prose)

        for band in shown_bands:
            if band not in bands:
                issues.append(Issue(kind="wrong_band", where=where,
                                    text=f"{label}: brief shows {band}, computed band is "
                                         f"{'/'.join(sorted(bands))}"))
        for shown in shown_scores:
            if not any(abs(float(shown) - s) < 0.05 for s in scores):
                issues.append(Issue(kind="wrong_score", where=where,
                                    text=f"{label}: brief shows score {shown}, computed "
                                         f"{'/'.join(str(s) for s in sorted(scores))}"))

    for f in selected:
        if _key(f) not in rows:
            issues.append(Issue(kind="missing_p1" if f.band == "P1" else "missing_row",
                                where="whole brief",
                                text=f"{f.band} finding {f.kev.cve_id} on {f.asset.asset_id} has no "
                                     f"row (with its asset id) in the {f.band} table"))
        if f.needs_analyst_judgment and _key(f) not in judgment_mentions:
            issues.append(Issue(kind="missing_judgment", where="Needs analyst judgment",
                                text=f"{f.kev.cve_id} on {f.asset.asset_id} needs analyst "
                                     "judgment but is not listed there"))

    count = brief.count(NOT_FINAL_LINE)
    if count != 1:
        issues.append(Issue(kind="missing_not_final" if count == 0 else "repeated_not_final",
                            where="end of brief",
                            text=f'the line "{NOT_FINAL_LINE}" appears {count} times, expected once'))

    method_headings = [n for n, line in enumerate(lines, start=1)
                       if line.strip().startswith("#") and METHOD_WORDS.search(line)]
    for number in method_headings[:-1]:  # the last one is the section code appended
        issues.append(Issue(kind="method_section_by_model", where=f"line {number}",
                            text="the draft has its own method/sources section; remove it, code "
                                 "appends the method section"))

    selected_keys = {_key(f) for f in selected}
    for a in analyses:
        if (a.cve_id, a.asset_id) not in selected_keys:
            issues.append(Issue(kind="unselected_analysis", where="analyses",
                                text=f"analysis for {a.cve_id} on {a.asset_id}, which was not selected"))
    return issues
