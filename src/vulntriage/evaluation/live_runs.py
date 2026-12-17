"""Part 5: full brief runs with the real model (only with --live), plus the shared budget.

Each run is the normal `brief` workflow on the offline feed snapshot and the sample
inventory. Per run we record the first draft's verifier issues by kind, how many
revisions were needed, the final status, how many issues the model check (critic)
raised, tokens, cost, seconds and which model served the calls. Then the averages.
"""

import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from vulntriage.agents.graph import run_brief
from vulntriage.agents.model import ClaudeModel, ModelCallError
from vulntriage.evaluation.injection import SAMPLE_INVENTORY


@dataclass
class Budget:
    """One spending limit shared by every live part of the evaluation (--max-cost)."""

    limit: float
    spent: float = 0.0

    @property
    def remaining(self) -> float:
        return max(0.0, self.limit - self.spent)


def summarize_run(state: dict, model, seconds: float) -> dict:
    """The numbers we keep from one finished brief run."""
    first = state["rounds"][0]["issues"] if state["rounds"] else []
    all_issues = [i for r in state["rounds"] for i in r["issues"]]
    return {
        "first_draft_issues": dict(Counter(i["kind"] for i in first if not i["kind"].startswith("model:"))),
        "revisions": state["revisions"],
        "status": state["status"],
        "critic_issues": sum(i["kind"].startswith("model:") for i in all_issues),
        "input_tokens": state["totals"]["input_tokens"],
        "output_tokens": state["totals"]["output_tokens"],
        "cost_usd": state["totals"]["cost_usd"],
        "seconds": round(seconds, 1),
        "served_by": sorted({c.served_by for c in model.calls}),
        "halt_reason": state.get("halt_reason", ""),
    }


def _average(runs: list[dict], key: str) -> float:
    return round(sum(r[key] for r in runs) / len(runs), 3) if runs else 0.0


def run_quality(client, model_name: str, runs: int, top: int, budget: Budget, workdir: Path) -> dict:
    """Up to `runs` full brief runs. Stops cleanly when the budget or the cost guard says so."""
    done, stopped = [], ""
    for number in range(1, runs + 1):
        if budget.remaining <= 0:
            stopped = f"budget used up before run {number}"
            break
        model = ClaudeModel(client, model_name, budget.remaining)
        start = time.perf_counter()
        try:
            state = run_brief(model, SAMPLE_INVENTORY, workdir / f"run_{number}", offline=True, top=top)
        except ModelCallError as error:
            budget.spent += model.spent
            stopped = f"API error in run {number}: {error}"
            break
        budget.spent += model.spent
        done.append(summarize_run(state, model, time.perf_counter() - start))
        if "stopped before" in state.get("halt_reason", ""):
            stopped = f"cost guard in run {number}: {state['halt_reason']}"
            break
    first_draft_kinds = Counter()
    for r in done:
        first_draft_kinds.update(r["first_draft_issues"])
    return {
        "model": model_name, "runs_planned": runs, "runs_finished": len(done), "stopped": stopped,
        "averages": {key: _average(done, key) for key in (
            "revisions", "critic_issues", "input_tokens", "output_tokens", "cost_usd", "seconds")},
        "first_draft_issues_total": dict(first_draft_kinds),
        "statuses": dict(Counter(r["status"] for r in done)),
        "runs": done,
    }
