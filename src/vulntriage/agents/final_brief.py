"""The final brief, built by code from the approved material only. No model call.

Input: the merged review (see review.merge_answer): every covered finding with its
code-owned facts (score, band, version status, taken from the graph state) and the
analyst's decision, note and optional action text; every open issue with its
resolution. Output: the Markdown of out/final_brief.md.

Rules:
- the Fix now / This week / Schedule tables list approved findings only;
- an action the analyst rewrote is shown with "(analyst edit)";
- rejected findings appear only under "Rejected by the analyst", with the reason;
- the executive numbers are counted again from what was approved;
- the method section is the same code-written one as the draft, but it ends with
  "Final: approved by <analyst>." instead of the "not final" line;
- a CVE id that is not in this run's data (the review lists them per item as
  `unverified_cves`) is never printed: code replaces it with a marker. Such a finding
  can only be approved with an action the analyst wrote (see review.approval_problem).
"""

from collections import Counter

from vulntriage.agents.basic_brief import SECTIONS, _cell, method_and_sources, team_note

ACTIVE_BANDS = ("P1", "P2", "P3")
REMOVED = "[CVE id removed: not in this run's data]"


def agent_text(text: str, item: dict) -> str:
    """Text the agent or the checker wrote, with any CVE id outside this run's data replaced."""
    for cve in item.get("unverified_cves") or []:
        text = text.replace(cve, REMOVED)
    return _cell(text)


def final_line(analyst: str) -> str:
    return f"Final: approved by {analyst}."


def render_final_brief(merged: dict, scope: dict, numbers: dict, run_id: str, approved_at: str) -> str:
    """The whole final brief as Markdown. `approved_at` is a UTC date and time as text."""
    analyst = merged["analyst"]
    approved = [f for f in merged["findings"] if f["decision"] == "approved"]
    rejected = [f for f in merged["findings"] if f["decision"] == "rejected"]
    by_band = Counter(f["band"] for f in approved)
    judged = [f for f in approved if f["needs_analyst_judgment"]]

    lines = [
        f"# Vulnerability intelligence brief: {scope['inventory']}",
        "",
        f"Approved by {_cell(analyst)} on {approved_at}. Run id: `{run_id}`.",
        "",
        f"Scope: inventory `{scope['inventory']}`{team_note(scope)}, CISA KEV catalog {scope['kev_catalog_version']}, "
        f"{scope['mode']} feed data.",
        "",
        "## Executive summary",
        "",
        f"- The analyst reviewed the top {len(merged['findings'])} of {numbers['active_total']} "
        f"active findings (P1-P3) by score: {len(approved)} approved, {len(rejected)} rejected.",
        "- Approved: " + ", ".join(f"{b} {by_band[b]}" for b in ACTIVE_BANDS) + ".",
        f"- {len(judged)} approved findings needed analyst judgment; the answers are below.",
        "",
    ]

    for band, title in SECTIONS:
        rows = [f for f in approved if f["band"] == band]
        if not rows and band != "P1":
            continue
        lines += [f"## {title}", ""]
        if not rows:
            lines += ["No approved findings in this band.", ""]
            continue
        lines += ["| CVE | Asset | Score | Band | Why | Action |", "|---|---|---|---|---|---|"]
        for f in rows:
            action = (f"{f['action_override']} (analyst edit)" if f["action_override"]
                      else agent_text(f["action"], f))
            lines.append("| " + " | ".join(_cell(v) for v in [
                f["cve_id"], f"{f['asset_id']} {f['asset_name']}", f["score"], f["band"],
                agent_text(f["why"], f), action]) + " |")
        lines.append("")

    lines += ["## Analyst notes", ""]
    notes = [f"- {f['cve_id']} on {f['asset_id']}: {_cell(f['note'])}"
             for f in approved if f["note"] and not f["needs_analyst_judgment"]]
    notes += [f"- Issue {i['id']} [{i['kind']}] {agent_text(i['text'], i)}: {i['resolution']}. {_cell(i['note'])}"
              for i in merged["issues"]]
    lines += (notes or ["None."]) + [""]

    lines += ["## Needs analyst judgment", ""]
    lines += [f"- {f['cve_id']} on {f['asset_id']}: {agent_text(f['question'] or '', f)}\n"
              f"  - Analyst's answer: {_cell(f['note'])}" for f in judged] or ["None."]
    lines.append("")

    lines += ["## Rejected by the analyst", ""]
    if rejected:
        lines += ["| CVE | Asset | Score | Band | Reason | By | When (UTC) |", "|---|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(_cell(v) for v in [
            f["cve_id"], f"{f['asset_id']} {f['asset_name']}", f["score"], f["band"],
            f["note"], f["decided_by"], f["decided_at"]]) + " |" for f in rejected]
    else:
        lines.append("None.")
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
    return "\n".join(lines) + "\n" + method_and_sources(closing=final_line(_cell(analyst)))
