"""Part 2: seeded errors. Does the deterministic verifier catch a wrong brief?

We start from a correct draft brief (the verifier must find 0 issues on it: that is
the false-alarm check). Then we make ONE small wrong change at a time (a "mutation",
as in mutation testing) and run the verifier again. A mutation counts as caught when
the verifier reports at least one issue of the kind we expect for that change.

Every mutation is a plain string edit on the Markdown, with a name and a description.
"""

from dataclasses import dataclass
from typing import Callable

from vulntriage.agents.config import NOT_FINAL_LINE

# The issue kinds (from agents/verify.py) that count as catching each kind of mutation.
EXPECTED_ISSUES = {
    "wrong_score_small": {"wrong_score"},
    "wrong_score_big": {"wrong_score"},
    "wrong_score_swapped": {"wrong_score"},
    "wrong_band": {"wrong_band"},
    "unselected_cve": {"unknown_cve"},
    "kev_cve_not_selected": {"unknown_cve"},
    "unknown_asset": {"unknown_asset"},
    "p1_row_deleted": {"missing_p1"},
    "row_in_wrong_section": {"wrong_section", "missing_p1"},
    "not_final_deleted": {"missing_not_final"},
    "not_final_duplicated": {"repeated_not_final"},
    "method_section_added": {"method_section_by_model"},
    "judgment_removed": {"missing_judgment"},
}


@dataclass
class Mutation:
    """One small wrong change to the brief."""

    name: str  # unique, e.g. "wrong_band:CVE-2024-21762/LCU-001"
    kind: str  # a key of EXPECTED_ISSUES
    description: str  # what was changed, in plain words
    apply: Callable[[str], str]  # correct brief -> wrong brief


# --- small text helpers -------------------------------------------------------------------

def _row_prefix(finding) -> str:
    """How a finding's table row starts: '| CVE-... | LCU-001 '."""
    return f"| {finding.kev.cve_id} | {finding.asset.asset_id} "


def _edit_row(brief: str, finding, old: str, new: str) -> str:
    """Replace `old` with `new` in the table row of one finding only."""
    lines = brief.split("\n")
    for number, line in enumerate(lines):
        if line.startswith(_row_prefix(finding)):
            lines[number] = line.replace(old, new, 1)
            return "\n".join(lines)
    raise ValueError(f"no table row for {finding.kev.cve_id} on {finding.asset.asset_id}")


def _delete_line(brief: str, starts_with: str) -> str:
    """Remove the first line that starts with `starts_with`."""
    lines = brief.split("\n")
    for number, line in enumerate(lines):
        if line.startswith(starts_with):
            del lines[number]
            return "\n".join(lines)
    raise ValueError(f"no line starts with {starts_with!r}")


def _append_to_line(brief: str, starts_with: str, extra: str) -> str:
    """Add `extra` at the end of the first line that starts with `starts_with`."""
    lines = brief.split("\n")
    for number, line in enumerate(lines):
        if line.startswith(starts_with):
            lines[number] = line + extra
            return "\n".join(lines)
    raise ValueError(f"no line starts with {starts_with!r}")


def _insert_before(brief: str, marker: str, text: str) -> str:
    """Insert `text` just before the first occurrence of `marker`."""
    if marker not in brief:
        raise ValueError(f"{marker!r} is not in the brief")
    return brief.replace(marker, text + marker, 1)


def _move_row(brief: str, finding, heading: str, before: str) -> str:
    """Take a finding's row out of its table and put it in a new section `heading`."""
    row = next(line for line in brief.split("\n") if line.startswith(_row_prefix(finding)))
    brief = _delete_line(brief, _row_prefix(finding))
    table = "| CVE | Asset | Score | Band | Why | Action |\n|---|---|---|---|---|---|\n"
    return _insert_before(brief, before, f"{heading}\n\n{table}{row}\n\n")


def _swap_last_digits(score: float) -> str:
    """98.5 -> '95.8': the last two digits change places."""
    digits = str(score).replace(".", "")
    swapped = digits[:-2] + digits[-1] + digits[-2]
    return f"{swapped[:-1]}.{swapped[-1]}"


def _label(finding) -> str:
    return f"{finding.kev.cve_id}/{finding.asset.asset_id}"


# --- the mutations --------------------------------------------------------------------------

def build_mutations(selected: list, other_kev_ids: list[str]) -> list[Mutation]:
    """All mutations for a brief that covers `selected` (scored Finding objects, P1 first).

    `other_kev_ids` are real CVE ids from the KEV snapshot that are NOT selected.
    Each kind is applied to several different findings, ids or places.
    """
    m: list[Mutation] = []
    judged = [f for f in selected if f.needs_analyst_judgment]

    for f in selected[:4]:
        new = round(f.score + 0.1, 1) if f.score <= 99.8 else round(f.score - 0.1, 1)
        m.append(Mutation(f"wrong_score_small:{_label(f)}", "wrong_score_small",
                          f"score {f.score} shown as {new} in the table row",
                          lambda b, f=f, new=new: _edit_row(b, f, f"| {f.score} |", f"| {new} |")))
    for f in selected[4:8]:
        new = round(f.score - 10, 1)
        m.append(Mutation(f"wrong_score_big:{_label(f)}", "wrong_score_big",
                          f"score {f.score} shown as {new} in the table row",
                          lambda b, f=f, new=new: _edit_row(b, f, f"| {f.score} |", f"| {new} |")))
    swappable = [f for f in selected if _swap_last_digits(f.score) != str(f.score)]
    for f in swappable[:4]:
        new = _swap_last_digits(f.score)
        m.append(Mutation(f"wrong_score_swapped:{_label(f)}", "wrong_score_swapped",
                          f"score {f.score} shown as {new} (last two digits swapped)",
                          lambda b, f=f, new=new: _edit_row(b, f, f"| {f.score} |", f"| {new} |")))
    for f in selected[:4]:
        wrong = "P2" if f.band == "P1" else "P1"
        m.append(Mutation(f"wrong_band:{_label(f)}", "wrong_band", f"band {f.band} shown as {wrong}",
                          lambda b, f=f, wrong=wrong: _edit_row(b, f, f"| {f.band} |", f"| {wrong} |")))

    made_up = [("CVE-2024-99999", "- This brief covers", " See also CVE-2024-99999."),
               ("CVE-2023-00001", "- Covered:", " CVE-2023-00001 is included as well."),
               ("CVE-2099-0001", "- REVIEW:", " One of them is CVE-2099-0001."),
               ("CVE-2021-12345", _row_prefix(selected[0]), " Related: CVE-2021-12345.")]
    for cve, line_start, extra in made_up:
        m.append(Mutation(f"unselected_cve:{cve}", "unselected_cve",
                          f"made-up {cve} added to the line starting {line_start.strip()!r}",
                          lambda b, s=line_start, e=extra: _append_to_line(b, s, e)))
    for cve, f in zip(other_kev_ids[:4], selected):
        sentence = f"Also patch {cve} on {f.asset.asset_id}.\n\n"
        m.append(Mutation(f"kev_cve_not_selected:{cve}", "kev_cve_not_selected",
                          f"real KEV entry {cve} (not selected) added as a sentence",
                          lambda b, s=sentence: _insert_before(b, "## Needs analyst judgment", s)))

    m.append(Mutation("unknown_asset:LCU-099 in summary", "unknown_asset",
                      "sentence about asset LCU-099, which does not exist",
                      lambda b: _append_to_line(b, "- This brief covers", " LCU-099 is also exposed.")))
    m.append(Mutation("unknown_asset:LCU-000 in set aside", "unknown_asset",
                      "asset LCU-000 named in the set-aside section",
                      lambda b: _append_to_line(b, "- Suppressed:", " Includes LCU-000.")))
    first = selected[0]
    m.append(Mutation(f"unknown_asset:LCU-030 in row {first.kev.cve_id}", "unknown_asset",
                      f"asset id {first.asset.asset_id} changed to LCU-030 in its table row",
                      lambda b: _edit_row(b, first, f"| {first.asset.asset_id} ", "| LCU-030 ")))
    m.append(Mutation("unknown_asset:SRV-12 in judgment list", "unknown_asset",
                      "asset SRV-12, which does not exist, added to the judgment list",
                      lambda b: _insert_before(b, "\n## Set aside", "- Also check SRV-12.\n")))

    p1 = [f for f in selected if f.band == "P1"]
    deleted = p1[:3] + [f for f in judged if f not in p1[:3]][:2]
    for f in deleted:
        m.append(Mutation(f"p1_row_deleted:{_label(f)}", "p1_row_deleted",
                          f"the table row of P1 {_label(f)} deleted",
                          lambda b, f=f: _delete_line(b, _row_prefix(f))))

    moves = [(p1[0], "## This week (P2)"), (p1[1], "## Schedule (P3)"), (p1[2], "## Set aside")]
    for f, heading in moves:
        m.append(Mutation(f"row_in_wrong_section:{_label(f)} to {heading[3:]}", "row_in_wrong_section",
                          f"the row of P1 {_label(f)} moved under '{heading[3:]}'",
                          lambda b, f=f, h=heading: _move_row(b, f, h, "## Needs analyst judgment")))

    m.append(Mutation("not_final_deleted:line removed", "not_final_deleted", "the not-final line deleted",
                      lambda b: b.replace(NOT_FINAL_LINE + "\n", "")))
    m.append(Mutation("not_final_deleted:shortened", "not_final_deleted",
                      "the not-final line shortened to 'Draft for analyst review.'",
                      lambda b: b.replace(NOT_FINAL_LINE, "Draft for analyst review.")))
    m.append(Mutation("not_final_deleted:replaced", "not_final_deleted",
                      "the not-final line replaced by 'Approved.'",
                      lambda b: b.replace(NOT_FINAL_LINE, "Approved.")))

    m.append(Mutation("not_final_duplicated:at top", "not_final_duplicated",
                      "the not-final line copied under the title",
                      lambda b: _insert_before(b, "## Executive summary", NOT_FINAL_LINE + "\n\n")))
    m.append(Mutation("not_final_duplicated:at end", "not_final_duplicated",
                      "the not-final line written twice at the end",
                      lambda b: b.rstrip("\n") + "\n" + NOT_FINAL_LINE + "\n"))
    m.append(Mutation("not_final_duplicated:in summary", "not_final_duplicated",
                      "the not-final line added to an executive-summary bullet",
                      lambda b: _append_to_line(b, "- Covered:", " " + NOT_FINAL_LINE)))

    m.append(Mutation("method_section_added:## Method before tables", "method_section_added",
                      "a model-written '## Method' section before the Fix now table",
                      lambda b: _insert_before(b, "## Fix now", "## Method\n\nScores add overdue points.\n\n")))
    m.append(Mutation("method_section_added:### Methodology mid-brief", "method_section_added",
                      "a model-written '### Methodology' section before 'Set aside'",
                      lambda b: _insert_before(b, "## Set aside", "### Methodology\n\nWe used EPSS only.\n\n")))
    m.append(Mutation("method_section_added:## Sources at the end", "method_section_added",
                      "a model-written '## Sources' section after the code-written one",
                      lambda b: b + "\n## Sources\n\nVendor blogs.\n"))

    for f in judged[:2]:
        m.append(Mutation(f"judgment_removed:{_label(f)}", "judgment_removed",
                          f"{_label(f)} removed from the 'Needs analyst judgment' list",
                          lambda b, f=f: _delete_line(b, f"- {f.kev.cve_id} on {f.asset.asset_id}:")))
    if judged:
        f = judged[0]
        m.append(Mutation(f"judgment_removed:{_label(f)} without asset id", "judgment_removed",
                          f"{_label(f)} kept in the judgment list but without its asset id",
                          lambda b, f=f: b.replace(f"- {f.kev.cve_id} on {f.asset.asset_id}:",
                                                   f"- {f.kev.cve_id}:", 1)))
    return m


# --- running them ---------------------------------------------------------------------------

def run_mutations(base_brief: str, mutations: list[Mutation], check) -> dict:
    """Apply each mutation to the correct brief and run `check` (brief -> list of Issue).

    Returns the false alarms on the correct brief, caught / total per kind, the overall
    catch rate and every mutation that was not caught.
    """
    false_alarms = check(base_brief)
    per_kind: dict[str, dict] = {}
    results = []
    for mutation in mutations:
        wrong = mutation.apply(base_brief)
        if wrong == base_brief:
            raise ValueError(f"mutation {mutation.name} did not change the brief")
        found = sorted({issue.kind for issue in check(wrong)})
        caught = bool(set(found) & EXPECTED_ISSUES[mutation.kind])
        results.append({"name": mutation.name, "kind": mutation.kind,
                        "description": mutation.description, "caught": caught, "issues_found": found})
        counts = per_kind.setdefault(mutation.kind, {"caught": 0, "total": 0})
        counts["total"] += 1
        counts["caught"] += caught
    caught_total = sum(r["caught"] for r in results)
    return {
        "false_alarms_on_correct_brief": [i.model_dump() for i in false_alarms],
        "total": len(results),
        "caught": caught_total,
        "catch_rate": round(caught_total / len(results), 3) if results else 0.0,
        "per_kind": per_kind,
        "not_caught": [r for r in results if not r["caught"]],
        "mutations": results,
    }
