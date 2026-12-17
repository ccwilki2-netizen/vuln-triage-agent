"""The stage-2 workflow as a LangGraph graph.

    collect -> select -> analyst -> writer -> verify --(no issues)--------------> finish
                                      ^          |
                                      |          +--(issues, revisions < 2)--> writer
                                      |          +--(issues, revisions = 2)--> finish (needs_human)

collect runs stage 1; select picks the top N; analyst (Claude) explains each
finding; writer (Claude) drafts the brief; verify checks it in code and then asks
the model for unsupported claims; finish writes out/brief.md, out/analysis.json
and appends to out/run_log.jsonl.

If the cost guard trips, the run jumps to finish with status needs_human.
"""

import json
import operator
import time
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph

from vulntriage.agents.basic_brief import METHOD_HEADING, finish_draft, render_basic_brief
from vulntriage.agents.config import DECLINED_TEXT, MAX_REVISIONS
from vulntriage.agents.model import CostLimitError
from vulntriage.agents.prompts import finding_data
from vulntriage.agents.schemas import FindingAnalysis, Issue
from vulntriage.agents.verify import check_brief
from vulntriage.inventory import load_inventory
from vulntriage.models import Finding
from vulntriage.pipeline import DEFAULT_SNAPSHOTS, run as run_stage1

ACTIVE_BANDS = ("P1", "P2", "P3")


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


def build_graph(model, inventory_path: str | Path, out_dir: str | Path, offline: bool = False,
                top: int = 10, snapshot_dir: str | Path = DEFAULT_SNAPSHOTS,
                cache_dir: str | Path = "cache", today: date | None = None):
    """Build and compile the graph. `model` is a ClaudeModel or a FakeModel."""
    out_dir = Path(out_dir)
    brief_date = (today or date.today()).isoformat()

    def collect(state: BriefState) -> dict:
        result = run_stage1(inventory_path, out_dir, offline=offline, snapshot_dir=snapshot_dir,
                            cache_dir=cache_dir, today=today)
        meta = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))
        return {
            "findings": result.findings,
            "inventory_ids": {a.asset_id for a in load_inventory(inventory_path)},
            "scope": {"inventory": Path(inventory_path).name,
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
        issues = state.get("issues", [])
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
        try:
            result = model.critique(state["draft"], writer_context(state))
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

    def after_model_node(state: BriefState) -> str:
        return "finish" if state.get("halt_reason") else "continue"

    def after_verify(state: BriefState) -> str:
        if state.get("halt_reason") or not state["issues"]:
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
    graph.add_edge("finish", END)
    return graph.compile()


def append_run_log(out_dir: Path, lines: list[dict]) -> None:
    """Append one JSON object per line to out/run_log.jsonl."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "run_log.jsonl", "a", encoding="utf-8") as handle:
        for line in lines:
            handle.write(json.dumps(line, sort_keys=True) + "\n")


def run_brief(model, inventory_path, out_dir, **options) -> dict:
    """Run the whole graph and write the run log. Returns the final state plus totals.

    The run log gets one line per node (with its duration), one per model call
    (tokens, estimated cost, stop_reason, request id) and one summary line. If a
    model call fails, the calls made so far are still logged before the error is raised.
    """
    out_dir = Path(out_dir)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    graph = build_graph(model, inventory_path, out_dir, **options)
    try:
        state = graph.invoke({"run_log": [], "rounds": []})
    except Exception as error:
        append_run_log(out_dir, [dict(c.as_log(), run_id=run_id) for c in model.calls]
                       + [{"event": "run_failed", "run_id": run_id, "error": type(error).__name__}])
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
    state["totals"] = totals
    return state
