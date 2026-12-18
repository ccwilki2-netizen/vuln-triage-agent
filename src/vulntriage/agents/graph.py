"""The agent workflow as a LangGraph graph (stage 2 drafting, stage 3 human review).

    collect -> select -> analyst -> writer -> verify --(no issues)--------------> finish
                                      ^          |
                                      |          +--(issues, revisions < 2)--> writer
                                      |          +--(issues, revisions = 2)--> finish (needs_human)

    finish -> human_review (PAUSES: interrupt) ...analyst decides... -> finalize -> END

collect runs stage 1; select picks the top N; analyst (Claude) explains each
finding; writer (Claude) drafts the brief; verify checks it in code and then asks
the model for unsupported claims; finish writes out/brief.md, out/analysis.json
and appends to out/run_log.jsonl.

human_review calls LangGraph's interrupt(): the run stops there and its state is
saved by the SQLite checkpointer in out/checkpoint.sqlite (thread id = run id).
A later command (`finalize`) builds the graph again, opens the same file and
resumes the thread with Command(resume=<the analyst's decisions>). finalize then
writes out/final_brief.md from the approved findings only (code, no model).

If the cost guard trips, the run jumps to finish with status needs_human.
"""

import json
import operator
import sqlite3
import time
import uuid
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from contextlib import contextmanager
from typing import Annotated, TypedDict

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from vulntriage import audit

from vulntriage.agents.basic_brief import METHOD_HEADING, finish_draft, render_basic_brief
from vulntriage.agents.config import DECLINED_TEXT, DEFAULT_TOP, MAX_REVISIONS
from vulntriage.agents.final_brief import render_final_brief
from vulntriage.agents.model import CostLimitError
from vulntriage.agents.prompts import finding_data
from vulntriage.agents.schemas import FindingAnalysis, Issue
from vulntriage.agents.verify import check_brief
from vulntriage.inventory import load_inventory
from vulntriage.models import Finding
from vulntriage.pipeline import DEFAULT_SNAPSHOTS, run as run_stage1
from vulntriage.review import (
    WAITING, ReviewError, build_request, check_against_log, load_review, merge_answer,
    missing_items, resume_value, write_review,
)

ACTIVE_BANDS = ("P1", "P2", "P3")
CHECKPOINT_NAME = "checkpoint.sqlite"
# The only classes the checkpointer may rebuild when it reads a saved state back.
STATE_CLASSES = [Finding, FindingAnalysis, Issue]


class BriefState(TypedDict, total=False):
    """Everything the nodes share. Each node returns only the keys it changes."""

    findings: list[Finding]  # all stage-1 findings
    inventory_ids: set[str]
    scope: dict  # inventory name, KEV catalog version, mode
    selected: list[Finding]
    numbers: dict  # deterministic counts for the brief
    analyses: list[FindingAnalysis]
    analysis_issues: list[Issue]  # problems with the analyst's answer
    draft: str
    issues: list[Issue]  # verifier result for the current draft
    revisions: int
    status: str  # "verified" or "needs_human"
    halt_reason: str  # set when the run must stop early (cost guard)
    rounds: Annotated[list[dict], operator.add]  # every verify round's issues, kept for the record
    run_log: Annotated[list[dict], operator.add]  # node timings (appended by every node)
    run_id: str  # also the checkpointer's thread id
    review: dict  # stage 3: the code-built review items merged with the analyst's decisions
    approved_at: str  # stage 3: when finalize ran (UTC)


def select_findings(findings: list[Finding], top: int) -> tuple[list[Finding], dict]:
    """Top N active findings (P1/P2/P3) by score, plus the counts the brief needs.

    Ties are broken by CVE id, then asset id, so the result never changes between runs.
    """
    active = [f for f in findings if f.band in ACTIVE_BANDS]
    active.sort(key=lambda f: (-f.score, f.kev.cve_id, f.asset.asset_id))
    selected = active[:top]
    bands = Counter(f.band for f in findings)
    covered = Counter(f.band for f in selected)
    numbers = {
        "findings_total": len(findings),
        "active_total": len(active),
        "all_by_band": {b: bands[b] for b in ACTIVE_BANDS},
        "covered": len(selected),
        "covered_by_band": {b: covered[b] for b in ACTIVE_BANDS},
        "covered_needing_judgment": sum(f.needs_analyst_judgment for f in selected),
        "review": bands["REVIEW"],
        "suppressed": bands["suppressed"],
    }
    return selected, numbers


def declined_analysis(finding: Finding, reason: str = DECLINED_TEXT) -> FindingAnalysis:
    """A placeholder when the model gave nothing usable for a finding."""
    return FindingAnalysis(
        cve_id=finding.kev.cve_id, asset_id=finding.asset.asset_id,
        why_it_matters=reason, action_type="confirm_version", recommended_action=reason,
        analyst_question=reason, confidence="low", confidence_reason=reason,
    )


def _round(state: BriefState, issues: list[Issue]) -> list[dict]:
    """One record for the verifier history: which draft was checked and what was found."""
    return [{"draft": state["revisions"], "issues": [i.model_dump() for i in issues]}]


def _timed(name: str, node):
    """Wrap a node so it also adds one run-log line with its duration."""
    def wrapper(state: BriefState) -> dict:
        start = time.perf_counter()
        update = node(state)
        seconds = round(time.perf_counter() - start, 3)
        update["run_log"] = [{"event": "node", "node": name, "seconds": seconds}]
        return update
    return wrapper


REPORT_ONLY_KINDS = ("model:injection",)


def fixable(issues: list[Issue]) -> list[Issue]:
    """The issues a rewrite of the brief can fix.

    "model:injection" means the checker saw instructions inside the data. That is a
    report for the human reviewer: the writer cannot make it go away, so sending the
    draft back would cost model calls and change nothing (seen in the first live
    evaluation run). Such an issue stays open and the run ends as needs_human.
    """
    return [i for i in issues if i.kind not in REPORT_ONLY_KINDS]


def open_issues(state: BriefState) -> list[Issue]:
    """Everything still open when drafting ended: verifier issues, analyst problems, an early stop."""
    issues = state.get("issues", []) + state.get("analysis_issues", [])
    if state.get("halt_reason"):
        issues = issues + [Issue(kind="run_stopped", text=state["halt_reason"], where="run")]
    return issues


@contextmanager
def open_checkpointer(out_dir: str | Path):
    """The SQLite checkpointer in out/checkpoint.sqlite. It keeps a paused run between
    command-line runs. Only STATE_CLASSES may be rebuilt from it (strict allow-list)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(out_dir / CHECKPOINT_NAME), check_same_thread=False)
    try:
        yield SqliteSaver(conn, serde=JsonPlusSerializer(allowed_msgpack_modules=STATE_CLASSES))
    finally:
        conn.close()


def build_graph(model, inventory_path: str | Path, out_dir: str | Path, offline: bool = False,
                top: int = DEFAULT_TOP, snapshot_dir: str | Path = DEFAULT_SNAPSHOTS,
                cache_dir: str | Path = "cache", today: date | None = None, checkpointer=None,
                team: str | None = None):
    """Build and compile the graph. `model` is a ClaudeModel or a FakeModel.

    The human_review pause needs a checkpointer (see open_checkpointer). When the
    graph is rebuilt only to resume a paused run, model and inventory_path can be
    None: the nodes that use them already ran and are not run again.
    """
    out_dir = Path(out_dir)
    brief_date = (today or date.today()).isoformat()

    def collect(state: BriefState) -> dict:
        result = run_stage1(inventory_path, out_dir, offline=offline, snapshot_dir=snapshot_dir,
                            cache_dir=cache_dir, today=today, team=team)
        meta = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
        return {
            "findings": result.findings,
            "inventory_ids": {a.asset_id for a in load_inventory(inventory_path)},
            "scope": {"inventory": Path(inventory_path).name,
                      "team": team,  # None = the whole inventory
                      "kev_catalog_version": meta.get("kev_catalog_version"),
                      "mode": meta.get("mode")},
        }

    def select(state: BriefState) -> dict:
        selected, numbers = select_findings(state["findings"], top)
        return {"selected": selected, "numbers": numbers, "revisions": 0, "issues": [],
                "analysis_issues": [], "halt_reason": ""}

    def analyst(state: BriefState) -> dict:
        selected = state["selected"]
        try:
            result = model.analyze([finding_data(f) for f in selected])
        except CostLimitError as error:
            return {"halt_reason": str(error),
                    "analyses": [declined_analysis(f, "not analyzed: cost limit") for f in selected]}

        problems: list[Issue] = []
        by_key = {}
        if result.output is None:
            text = DECLINED_TEXT if result.declined else f"{result.problem}: analyst must write this item"
            problems.append(Issue(kind="analyst_failed", text=result.problem, where="analyst"))
            return {"analyses": [declined_analysis(f, text) for f in selected],
                    "analysis_issues": problems}

        for warning in result.output.data_warnings:
            problems.append(Issue(kind="data_warning", text=warning, where="feed data"))
        selected_keys = {(f.kev.cve_id, f.asset.asset_id) for f in selected}
        for a in result.output.analyses:
            key = (a.cve_id, a.asset_id)
            if key not in selected_keys:
                problems.append(Issue(kind="unselected_analysis", where="analyst",
                                      text=f"dropped analysis for {a.cve_id} on {a.asset_id} (not selected)"))
            else:
                by_key[key] = a

        analyses = []
        for f in selected:
            key = (f.kev.cve_id, f.asset.asset_id)
            a = by_key.get(key)
            if a is None:
                problems.append(Issue(kind="missing_analysis", where="analyst",
                                      text=f"no analysis returned for {key[0]} on {key[1]}"))
                a = declined_analysis(f, "no analysis returned: analyst must write this item")
            elif f.needs_analyst_judgment and not a.analyst_question:
                problems.append(Issue(kind="missing_question", where="analyst",
                                      text=f"{key[0]} on {key[1]} needs judgment but has no question"))
            analyses.append(a)
        return {"analyses": analyses, "analysis_issues": problems}

    def writer_context(state: BriefState) -> dict:
        return {
            "brief_date": brief_date,
            "scope": state["scope"],
            "numbers": state["numbers"],
            "findings": [finding_data(f) for f in state["selected"]],
            "analyses": [a.model_dump() for a in state["analyses"]],
        }

    def writer(state: BriefState) -> dict:
        issues = fixable(state.get("issues", []))
        revisions = state["revisions"] + (1 if issues else 0)
        context = writer_context(state)
        try:
            result = model.write_brief(context, issues, state.get("draft", ""))
        except CostLimitError as error:
            return {"halt_reason": str(error), "revisions": revisions,
                    "draft": state.get("draft") or render_basic_brief(context)}
        if result.output is None:
            # Fall back to the plain code-built brief so the numbers are still right.
            note = DECLINED_TEXT if result.declined else result.problem
            draft = render_basic_brief(context).replace(
                METHOD_HEADING, f"> Writer note: {note}. This is the plain code-built draft.\n\n{METHOD_HEADING}")
            return {"draft": draft, "revisions": revisions}
        # Code, not the model, writes the method section and the "not final" line.
        return {"draft": finish_draft(result.output.markdown), "revisions": revisions}

    def verify(state: BriefState) -> dict:
        issues = check_brief(state["draft"], state["selected"], state["inventory_ids"],
                             state["analyses"])
        # The model check judges only what the model wrote. The method section is written by
        # code from the real rules, so it is not something to check: it is handed to the checker
        # as data ("tool_rules"), next to the findings. Two earlier versions were measured on
        # three models: with the method section inside the text to check, one model reported it
        # as "unsupported"; with it left out entirely, the checker no longer knew the rules and
        # reported correct sentences about bands and set-aside findings.
        model_written, method_text = state["draft"].rsplit(METHOD_HEADING, 1)
        data = dict(writer_context(state), tool_rules=METHOD_HEADING + method_text)
        try:
            result = model.critique(model_written, data)
        except CostLimitError as error:
            return {"issues": issues, "halt_reason": str(error), "rounds": _round(state, issues)}
        if result.output is not None:
            issues += [i.model_copy(update={"kind": f"model:{i.kind}"}) for i in result.output.issues]
        else:
            issues.append(Issue(kind="critic_failed", where="verify",
                                text=f"{result.problem}: an analyst must check the claims by hand"))
            return {"issues": issues, "halt_reason": "the claim check did not run",
                    "rounds": _round(state, issues)}
        return {"issues": issues, "rounds": _round(state, issues)}

    def finish(state: BriefState) -> dict:
        open_issues = state.get("issues", []) + state.get("analysis_issues", [])
        status = "needs_human" if open_issues or state.get("halt_reason") else "verified"
        draft = state.get("draft", "")
        if status == "needs_human":
            notes = ["", "## Review notes (open issues)", ""]
            if state.get("halt_reason"):
                notes.append(f"- Run stopped early: {state['halt_reason']}")
            notes += [f"- [{i.kind}] {i.text} ({i.where})" for i in open_issues]
            draft = draft.rstrip("\n") + "\n" + "\n".join(notes) + "\n"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "brief.md").write_text(draft, encoding="utf-8")
        analysis = {
            "status": status,
            "revisions": state.get("revisions", 0),
            "halt_reason": state.get("halt_reason", ""),
            "selected": [{"cve_id": f.kev.cve_id, "asset_id": f.asset.asset_id, "score": f.score,
                          "band": f.band} for f in state.get("selected", [])],
            "numbers": state.get("numbers", {}),
            "analyses": [a.model_dump() for a in state.get("analyses", [])],
            "analysis_issues": [i.model_dump() for i in state.get("analysis_issues", [])],
            "verifier": {"open_issues": [i.model_dump() for i in state.get("issues", [])],
                         "rounds": state.get("rounds", [])},
        }
        (out_dir / "analysis.json").write_text(json.dumps(analysis, indent=2), encoding="utf-8")
        return {"status": status, "draft": draft}

    def human_review(state: BriefState) -> dict:
        """Pause for the analyst. interrupt() stops the run here and hands `request` to
        the caller; when the run is resumed with Command(resume=answer), interrupt()
        returns `answer` and this node runs again from the top (it has no side effects)."""
        known_cves = {f.kev.cve_id for f in state["findings"]}
        request = build_request(state["selected"], state["analyses"], open_issues(state), known_cves)
        answer = interrupt(request)
        return {"review": merge_answer(request, answer)}

    def finalize(state: BriefState) -> dict:
        """Write out/final_brief.md by code from the approved findings only."""
        approved_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        text = render_final_brief(state["review"], state["scope"], state["numbers"],
                                  state["run_id"], approved_at)
        (out_dir / audit.FINAL_BRIEF_NAME).write_text(text, encoding="utf-8")
        return {"approved_at": approved_at}

    def after_model_node(state: BriefState) -> str:
        return "finish" if state.get("halt_reason") else "continue"

    def after_verify(state: BriefState) -> str:
        if state.get("halt_reason") or not fixable(state["issues"]):
            return "finish"
        if state["revisions"] < MAX_REVISIONS:
            return "writer"
        return "finish"

    graph = StateGraph(BriefState)
    for name, node in [("collect", collect), ("select", select), ("analyst", analyst),
                       ("writer", writer), ("verify", verify), ("finish", finish)]:
        graph.add_node(name, _timed(name, node))
    graph.add_edge(START, "collect")
    graph.add_edge("collect", "select")
    graph.add_edge("select", "analyst")
    graph.add_conditional_edges("analyst", after_model_node, {"continue": "writer", "finish": "finish"})
    graph.add_conditional_edges("writer", after_model_node, {"continue": "verify", "finish": "finish"})
    graph.add_conditional_edges("verify", after_verify, {"writer": "writer", "finish": "finish"})
    graph.add_node("human_review", human_review)
    graph.add_node("finalize", finalize)
    graph.add_edge("finish", "human_review")
    graph.add_edge("human_review", "finalize")
    graph.add_edge("finalize", END)
    return graph.compile(checkpointer=checkpointer)


def append_run_log(out_dir: Path, lines: list[dict]) -> None:
    """Append one JSON object per line to out/run_log.jsonl."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "run_log.jsonl", "a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(json.dumps(line, sort_keys=True) + "\n")


def run_brief(model, inventory_path, out_dir, **options) -> dict:
    """Run the graph until it pauses for the analyst. Returns the state plus totals.

    Writes out/review.json (from the interrupt value), the run log (one line per node,
    one per model call, one summary line) and the audit log events of the run. If a
    model call fails, the calls made so far are still logged before the error is raised.
    """
    out_dir = Path(out_dir)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    config = {"configurable": {"thread_id": run_id}}
    with open_checkpointer(out_dir) as saver:
        graph = build_graph(model, inventory_path, out_dir, checkpointer=saver, **options)
        try:
            state = graph.invoke({"run_id": run_id, "run_log": [], "rounds": []}, config)
        except Exception as error:
            append_run_log(out_dir, [dict(c.as_log(), run_id=run_id) for c in model.calls]
                           + [{"event": "run_failed", "run_id": run_id, "error": type(error).__name__}])
            audit.append_event(out_dir, "run_failed", "system",
                               {"run_id": run_id, "error": type(error).__name__})
            raise
    totals = {
        "input_tokens": sum(c.input_tokens for c in model.calls),
        "output_tokens": sum(c.output_tokens for c in model.calls),
        "cost_usd": round(sum(c.cost_usd for c in model.calls), 4),
        "model_calls": len(model.calls),
    }
    summary = {"event": "run", "run_id": run_id, "model": model.model, "status": state["status"],
               "covered": len(state["selected"]), "open_issues": len(state.get("issues", [])),
               "issues_found": sum(len(r["issues"]) for r in state["rounds"]),
               "revisions": state["revisions"], **totals}
    append_run_log(out_dir, [dict(line, run_id=run_id) for line in state["run_log"]]
                   + [dict(c.as_log(), run_id=run_id) for c in model.calls] + [summary])

    # The graph is now paused in human_review; the interrupt value is the review request.
    request = state.pop("__interrupt__")[0].value
    write_review(out_dir, {"run_id": run_id, "status": WAITING, "analyst": "", **request})
    audit_run(out_dir, run_id, model, state, inventory_path, options.get("top", DEFAULT_TOP))
    state["totals"] = totals
    state["review_status"] = WAITING
    return state


def audit_run(out_dir: Path, run_id: str, model, state: dict, inventory_path, top: int) -> None:
    """Add the events of one `brief` run to the audit log, in the order they happened.

    They are written when the graph pauses; each model_call keeps its own time in details.
    No prompt and no key is ever written: CallRecord holds neither.
    """
    scope = state["scope"]
    audit.append_event(out_dir, "run_started", "system", {
        "run_id": run_id, "inventory_file": scope["inventory"], "team": scope.get("team"),
        "inventory_sha256": audit.sha256_file(inventory_path),
        "kev_catalog_version": scope["kev_catalog_version"], "feed_mode": scope["mode"],
        "model": model.model, "top": top})
    audit.append_event(out_dir, "findings_selected", "system", {
        "run_id": run_id,
        "findings": [{"cve_id": f.kev.cve_id, "asset_id": f.asset.asset_id, "score": f.score,
                      "band": f.band, "version_status": f.version_status} for f in state["selected"]]})
    for call in model.calls:
        details = {k: v for k, v in call.as_log().items() if k != "event"}
        audit.append_event(out_dir, "model_call", f"model:{call.model}", dict(details, run_id=run_id))
    audit.append_event(out_dir, "verifier_result", "system", {
        "run_id": run_id, "status": state["status"], "revisions": state["revisions"],
        "issues_found": sum(len(r["issues"]) for r in state["rounds"]),
        "open_issues": [i.model_dump() for i in open_issues(state)]})
    audit.append_event(out_dir, "review_requested", "system", {
        "run_id": run_id, "findings": len(state["selected"]), "open_issues": len(open_issues(state)),
        "draft_sha256": audit.sha256_file(out_dir / "brief.md")})


def finalize_review(out_dir) -> dict:
    """Resume the paused run with the analyst's decisions; finalize writes final_brief.md.

    Refuses (ReviewError, listing every reason) when a decision, a resolution or the
    analyst name is missing, when review.json does not match the decisions in the
    audit log, or when the run is not waiting for review. Returns the final state.
    """
    out_dir = Path(out_dir)
    review = load_review(out_dir)
    problems = missing_items(review)
    if problems:
        raise ReviewError("cannot finalize yet:\n- " + "\n- ".join(problems))
    problems = check_against_log(out_dir, review)
    if problems:
        raise ReviewError("cannot finalize:\n- " + "\n- ".join(problems))

    config = {"configurable": {"thread_id": review["run_id"]}}
    with open_checkpointer(out_dir) as saver:
        graph = build_graph(None, None, out_dir, checkpointer=saver)  # a NEW graph object
        if graph.get_state(config).next != ("human_review",):
            raise ReviewError(f"run {review['run_id']} is not waiting for review "
                              "(already finalized, or not in this out folder)")
        state = graph.invoke(Command(resume=resume_value(review)), config)

    review["status"] = "finalized"
    write_review(out_dir, review)
    decisions = [f["decision"] for f in review["findings"]]
    audit.append_event(out_dir, "finalized", f"analyst:{review['analyst']}", {
        "run_id": review["run_id"], "approved_at": state["approved_at"],
        "approved": decisions.count("approved"), "rejected": decisions.count("rejected"),
        "final_brief_sha256": audit.sha256_file(out_dir / audit.FINAL_BRIEF_NAME)})
    return state
