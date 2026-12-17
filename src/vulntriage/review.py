"""The analyst's review: out/review.json, the decisions in it, and the terminal walk-through.

Flow:
1. `brief` pauses the graph in the human_review node and writes review.json from the
   interrupt value: one item per covered finding, one per open verifier issue, all
   with empty decision fields.
2. `review` fills the decision fields (one answer at a time, saved after each one)
   and writes one `analyst_decision` line to the audit log per answer.
3. `finalize` checks that nothing is missing and that review.json still matches the
   decisions in the audit log, then resumes the graph with the decisions.

What the analyst can change: the decision (approved / rejected), a note (the reason
for a rejection, the answer to an analyst question), and the action text. Nothing
else: scores, bands and version statuses are taken from the graph state, never from
review.json, so editing them in the file changes nothing.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from vulntriage import audit

REVIEW_NAME = "review.json"
WAITING = "waiting for analyst review"
DECISIONS = ("approved", "rejected")
RESOLUTIONS = ("resolved", "accepted")


class ReviewError(Exception):
    """A decision that cannot be accepted (bad value, reason missing, unknown finding...)."""


# --- building the review request (pure functions, used inside the graph node) -----------

def build_request(selected, analyses, open_issues) -> dict:
    """The items the analyst must decide on, built by code from the graph state.

    `selected` are Finding objects, `analyses` FindingAnalysis objects and
    `open_issues` Issue objects. Returns plain JSON-ready dicts.
    """
    by_key = {(a.cve_id, a.asset_id): a for a in analyses}
    findings = []
    for f in selected:
        a = by_key.get((f.kev.cve_id, f.asset.asset_id))
        findings.append({
            "cve_id": f.kev.cve_id,
            "asset_id": f.asset.asset_id,
            "asset_name": f.asset.asset_name,
            "band": f.band,
            "score": f.score,
            "version_status": f.version_status,
            "needs_analyst_judgment": f.needs_analyst_judgment,
            "why": a.why_it_matters if a else "",
            "action": a.recommended_action if a else "",
            "question": (a.analyst_question if a else None) or (
                f.judgment_reason if f.needs_analyst_judgment else None),
            "decision": "", "note": "", "action_override": "", "decided_by": "", "decided_at": "",
        })
    issues = [{"id": f"I{n}", "kind": i.kind, "text": i.text, "where": i.where,
               "resolution": "", "note": "", "decided_by": "", "decided_at": ""}
              for n, i in enumerate(open_issues, start=1)]
    return {"findings": findings, "issues": issues}


def merge_answer(request: dict, answer: dict) -> dict:
    """Combine the code-built request with the analyst's answer (the resume value).

    Only the analyst-owned fields are taken from the answer; everything else comes
    from the request, which the graph built from its own state. Raises ReviewError
    if the answer is incomplete.
    """
    by_key = {(d["cve_id"], d["asset_id"]): d for d in answer.get("findings", [])}
    by_id = {d["id"]: d for d in answer.get("issues", [])}
    merged = {"analyst": answer.get("analyst", ""), "findings": [], "issues": []}
    for item in request["findings"]:
        given = by_key.get((item["cve_id"], item["asset_id"]), {})
        merged["findings"].append(dict(item, **{k: given.get(k, "") for k in (
            "decision", "note", "action_override", "decided_by", "decided_at")}))
    for item in request["issues"]:
        given = by_id.get(item["id"], {})
        merged["issues"].append(dict(item, **{k: given.get(k, "") for k in (
            "resolution", "note", "decided_by", "decided_at")}))
    missing = missing_items(merged)
    if missing:
        raise ReviewError("the review is not complete: " + "; ".join(missing))
    return merged


# --- review.json on disk -----------------------------------------------------------------

def write_review(out_dir: str | Path, review: dict) -> None:
    path = Path(out_dir) / REVIEW_NAME
    path.write_text(json.dumps(review, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_review(out_dir: str | Path) -> dict:
    path = Path(out_dir) / REVIEW_NAME
    if not path.exists():
        raise ReviewError(f"no {REVIEW_NAME} in {out_dir}: run the brief command first")
    return json.loads(path.read_text(encoding="utf-8"))


def label(item: dict) -> str:
    """A short name for an item in messages: "CVE-... on A-01" or "issue I1"."""
    if "cve_id" in item:
        return f"{item['cve_id']} on {item['asset_id']}"
    return f"issue {item['id']}"


def missing_items(review: dict) -> list[str]:
    """Everything that still blocks finalizing, in plain English. Empty = complete."""
    missing = []
    if not str(review.get("analyst", "")).strip():
        missing.append("no analyst name (use --analyst)")
    for item in review["findings"]:
        if item["decision"] not in DECISIONS:
            missing.append(f"{label(item)}: no decision")
        elif item["decision"] == "rejected" and not item["note"].strip():
            missing.append(f"{label(item)}: rejected without a reason")
        elif item["needs_analyst_judgment"] and not item["note"].strip():
            missing.append(f"{label(item)}: needs an answer to the analyst question (in the note)")
    for item in review["issues"]:
        if item["resolution"] not in RESOLUTIONS:
            missing.append(f"{label(item)}: no resolution")
        elif not item["note"].strip():
            missing.append(f"{label(item)}: no note")
    return missing


# --- recording one decision ----------------------------------------------------------------

def decision_details(run_id: str, item: dict) -> dict:
    """What the audit log keeps about one decision (never the prompts, never a key)."""
    if "cve_id" in item:
        override = item["action_override"]
        return {"run_id": run_id, "item": "finding", "cve_id": item["cve_id"],
                "asset_id": item["asset_id"], "decision": item["decision"], "note": item["note"],
                "action_edited": bool(override),
                "action_sha256": audit.sha256_text(override) if override else None}
    return {"run_id": run_id, "item": "issue", "issue_id": item["id"], "kind": item["kind"],
            "resolution": item["resolution"], "note": item["note"]}


def _clean_name(analyst: str) -> str:
    name = " ".join(str(analyst).split())
    if not name:
        raise ReviewError("an analyst name is required")
    return name


def _record(out_dir: Path, review: dict, item: dict, analyst: str) -> None:
    """Stamp the item, save review.json, then add the decision to the audit log."""
    item["decided_by"] = analyst
    item["decided_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    review["analyst"] = analyst
    write_review(out_dir, review)
    audit.append_event(out_dir, "analyst_decision", f"analyst:{analyst}",
                       decision_details(review["run_id"], item))


def decide_finding(out_dir, review: dict, item: dict, analyst: str, decision: str,
                   note: str = "", action_override: str = "") -> None:
    """Approve or reject one finding. A rejection needs a reason; a finding that needs
    analyst judgment needs an answer (both go in the note)."""
    analyst = _clean_name(analyst)
    note, action_override = note.strip(), action_override.strip()
    if decision not in DECISIONS:
        raise ReviewError(f"{label(item)}: decision must be one of {', '.join(DECISIONS)}")
    if decision == "rejected" and not note:
        raise ReviewError(f"{label(item)}: a rejection needs a reason")
    if decision == "approved" and item["needs_analyst_judgment"] and not note:
        raise ReviewError(f"{label(item)}: answer the analyst question in the note")
    if decision == "rejected":
        action_override = ""  # a rejected finding has no action
    item.update(decision=decision, note=note, action_override=action_override)
    _record(Path(out_dir), review, item, analyst)


def resolve_issue(out_dir, review: dict, item: dict, analyst: str, resolution: str, note: str) -> None:
    """Mark one open verifier issue as resolved or accepted, with a note."""
    analyst = _clean_name(analyst)
    note = note.strip()
    if resolution not in RESOLUTIONS:
        raise ReviewError(f"{label(item)}: resolution must be one of {', '.join(RESOLUTIONS)}")
    if not note:
        raise ReviewError(f"{label(item)}: a note is required")
    item.update(resolution=resolution, note=note)
    _record(Path(out_dir), review, item, analyst)


# --- the two ways to review ----------------------------------------------------------------

def apply_decisions_file(out_dir, review: dict, decisions: dict, analyst: str) -> int:
    """Apply a JSON file of decisions without prompting. Returns how many were applied.

    Shape: {"findings": [{"cve_id", "asset_id", "decision", "note", "action_override"}],
            "issues": [{"id", "resolution", "note"}]}
    Every entry is checked before anything is written, so a bad file changes nothing.
    """
    _clean_name(analyst)
    findings = {(f["cve_id"], f["asset_id"]): f for f in review["findings"]}
    issues = {i["id"]: i for i in review["issues"]}
    planned = []
    for d in decisions.get("findings", []):
        key = (d.get("cve_id"), d.get("asset_id"))
        if key not in findings:
            raise ReviewError(f"{key[0]} on {key[1]} is not in {REVIEW_NAME}")
        if d.get("decision") not in DECISIONS:
            raise ReviewError(f"{key[0]} on {key[1]}: decision must be one of {', '.join(DECISIONS)}")
        planned.append(("finding", findings[key], d))
    for d in decisions.get("issues", []):
        if d.get("id") not in issues:
            raise ReviewError(f"issue {d.get('id')} is not in {REVIEW_NAME}")
        planned.append(("issue", issues[d["id"]], d))

    # Check every entry first, then apply them: a bad entry stops the whole file.
    for kind, item, d in planned:
        if kind == "finding":
            _check_finding(item, d)
        else:
            _check_issue(item, d)
    for kind, item, d in planned:
        if kind == "finding":
            decide_finding(out_dir, review, item, analyst, d["decision"], d.get("note", ""),
                           d.get("action_override", ""))
        else:
            resolve_issue(out_dir, review, item, analyst, d.get("resolution", ""), d.get("note", ""))
    return len(planned)


def _check_finding(item: dict, d: dict) -> None:
    note = d.get("note", "").strip()
    if d["decision"] == "rejected" and not note:
        raise ReviewError(f"{label(item)}: a rejection needs a reason")
    if d["decision"] == "approved" and item["needs_analyst_judgment"] and not note:
        raise ReviewError(f"{label(item)}: answer the analyst question in the note")


def _check_issue(item: dict, d: dict) -> None:
    if d.get("resolution") not in RESOLUTIONS:
        raise ReviewError(f"{label(item)}: resolution must be one of {', '.join(RESOLUTIONS)}")
    if not d.get("note", "").strip():
        raise ReviewError(f"{label(item)}: a note is required")


def _ask(prompt: str) -> str:
    return input(prompt).strip()


def interactive_review(out_dir, review: dict, analyst: str) -> None:
    """Walk through every undecided finding, then every unresolved issue.

    Each answer is saved straight away, so the walk-through can be stopped (Ctrl-D,
    Ctrl-C) and continued later. [s]kip leaves an item for later.
    """
    _clean_name(analyst)
    todo = [f for f in review["findings"] if not f["decision"]]
    try:
        for number, item in enumerate(todo, start=1):
            print(f"\n[{number}/{len(todo)}] {label(item)} {item['asset_name']}")
            print(f"  Band {item['band']}, score {item['score']}, version status {item['version_status']}")
            print(f"  Why:    {item['why']}")
            print(f"  Action: {item['action']}")
            if item["question"]:
                print(f"  Question for you: {item['question']}")
            _review_one_finding(out_dir, review, item, analyst)
        for item in [i for i in review["issues"] if not i["resolution"]]:
            print(f"\n{label(item)} [{item['kind']}] {item['text']} ({item['where']})")
            _review_one_issue(out_dir, review, item, analyst)
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Your answers so far are saved; run review again to continue.")


def _review_one_finding(out_dir, review: dict, item: dict, analyst: str) -> None:
    while True:
        choice = _ask("  [a]pprove, [e]dit, [r]eject, [s]kip: ").lower()
        if choice == "s":
            return
        if choice in ("a", "e"):
            override = _ask("  New action text (Enter keeps the agent's): ") if choice == "e" else ""
            prompt = "  Your answer to the question: " if item["needs_analyst_judgment"] else "  Note (optional): "
            note = _ask(prompt)
            while item["needs_analyst_judgment"] and not note:
                note = _ask("  An answer is required: ")
            decide_finding(out_dir, review, item, analyst, "approved", note, override)
            return
        if choice == "r":
            reason = _ask("  Reason (e.g. not applicable: version confirmed patched / accepted risk / duplicate): ")
            while not reason:
                reason = _ask("  A reason is required: ")
            decide_finding(out_dir, review, item, analyst, "rejected", reason)
            return
        print("  Please type a, e, r or s.")


def _review_one_issue(out_dir, review: dict, item: dict, analyst: str) -> None:
    while True:
        choice = _ask("  [r]esolved, [a]ccepted, [s]kip: ").lower()
        if choice == "s":
            return
        if choice in ("r", "a"):
            note = _ask("  Note: ")
            while not note:
                note = _ask("  A note is required: ")
            resolve_issue(out_dir, review, item, analyst, "resolved" if choice == "r" else "accepted", note)
            return
        print("  Please type r, a or s.")


# --- before finalizing ---------------------------------------------------------------------

def check_against_log(out_dir, review: dict) -> list[str]:
    """Every decision in review.json must equal the last one the audit log holds for it.

    This catches decisions typed into review.json by hand instead of through `review`.
    """
    latest = {}
    for entry in audit.read_entries(out_dir):
        details = entry.get("details", {})
        if entry.get("event") != "analyst_decision" or details.get("run_id") != review["run_id"]:
            continue
        key = details.get("issue_id") or (details.get("cve_id"), details.get("asset_id"))
        latest[key] = (entry["actor"], details)
    problems = []
    for item in review["findings"] + review["issues"]:
        key = item.get("id") or (item["cve_id"], item["asset_id"])
        expected = (f"analyst:{item['decided_by']}", decision_details(review["run_id"], item))
        if latest.get(key) != expected:
            problems.append(f"{label(item)}: review.json does not match the audit log "
                            "(was it edited by hand? use the review command)")
    return problems


def resume_value(review: dict) -> dict:
    """The analyst's answer, as passed to Command(resume=...): analyst-owned fields only."""
    return {
        "analyst": review["analyst"],
        "findings": [{k: f[k] for k in ("cve_id", "asset_id", "decision", "note", "action_override",
                                        "decided_by", "decided_at")} for f in review["findings"]],
        "issues": [{k: i[k] for k in ("id", "resolution", "note", "decided_by", "decided_at")}
                   for i in review["issues"]],
    }
