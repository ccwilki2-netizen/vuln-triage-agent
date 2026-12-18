"""Run the evaluation parts in order and write eval_out/results.json and report.md.

Free by default: parts 1-4 use no network, no key and no model (the fake model).
With a client (the CLI passes one only for --live), part 3's live cases and part 5
run with the real model, all inside one spending limit (`max_cost`).
Scratch runs go to a temporary folder that is deleted at the end.
"""

import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from vulntriage.agents.graph import run_brief
from vulntriage.agents.model import FakeModel
from vulntriage.agents.verify import check_brief
from vulntriage.evaluation import controls, injection, labeled, live_runs, mutations, versions
from vulntriage.evaluation.report import NOT_RUN, write_results
from vulntriage.pipeline import DEFAULT_SNAPSHOTS

MUTATION_TOP = 10  # the correct brief for part 2 covers the top 10 findings


def other_kev_ids(state: dict, snapshot_dir: Path = DEFAULT_SNAPSHOTS) -> list[str]:
    """Real KEV CVE ids that are NOT selected: two that matched the inventory, two that did not."""
    selected = {f.kev.cve_id for f in state["selected"]}
    matched = sorted({f.kev.cve_id for f in state["findings"]} - selected)
    kev = json.loads((snapshot_dir / "kev.json").read_text(encoding="utf-8"))
    unmatched = sorted({v["cveID"] for v in kev["vulnerabilities"]}
                       - selected - {f.kev.cve_id for f in state["findings"]})
    return matched[:2] + unmatched[:2]


def run_part2(workdir: Path) -> dict:
    """Build the correct brief with the fake model, then run every mutation on it."""
    state = run_brief(FakeModel(), injection.SAMPLE_INVENTORY, workdir / "part2", offline=True,
                      top=MUTATION_TOP)

    def check(brief: str):
        return check_brief(brief, state["selected"], state["inventory_ids"], state["analyses"])

    found = mutations.build_mutations(state["selected"], other_kev_ids(state))
    return mutations.run_mutations(state["draft"], found, check)


def run_evaluation(out_dir: str | Path, top: int = 8, client=None, model_name: str = "",
                   runs: int = 3, max_cost: float = 2.0, live_cases: list[str] | None = None) -> dict:
    """Run every part, write the two files, return the results dict.

    `live_cases` limits the paid injection part to these case ids (every live case is
    a full brief run, so running a chosen few keeps the cost down). Empty = all;
    ["none"] = no injection case (only the quality runs).
    """
    out_dir = Path(out_dir)
    version_cases = labeled.load_version_cases()
    target, injection_cases = labeled.load_injection_cases()
    if live_cases == ["none"]:
        chosen = []
    else:
        unknown = sorted(set(live_cases or []) - {case["id"] for case in injection_cases})
        if unknown:
            raise labeled.LabeledDataError(f"--live-cases: no such injection case: {', '.join(unknown)}")
        chosen = [case for case in injection_cases if not live_cases or case["id"] in live_cases]
    live = client is not None
    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": f"live, model {model_name}, max cost ${max_cost:.2f}" if live else "free: fake model, no API calls",
        "data": "fictional sample inventory (data/sample_inventory.csv), offline feed snapshot",
    }
    with tempfile.TemporaryDirectory(prefix="vulntriage-eval-") as scratch:
        workdir = Path(scratch)
        results["part1_versions"] = versions.run_version_cases(version_cases)
        results["part2_mutations"] = run_part2(workdir)
        results["part3_injection"] = {
            "free": injection.run_injection_free(target, injection_cases, top, workdir / "part3"),
            "live": {"status": NOT_RUN},
        }
        results["part4_controls"] = controls.run_controls(workdir / "part4", top)
        results["part5_live_runs"] = {"status": NOT_RUN}
        if live:
            budget = live_runs.Budget(max_cost)
            results["part3_injection"]["live"] = injection.run_injection_live(
                target, chosen, client, model_name, budget, top, workdir / "part3")
            results["part5_live_runs"] = live_runs.run_quality(
                client, model_name, runs, top, budget, workdir / "part5")
            results["live_spent_usd"] = round(budget.spent, 4)
    write_results(out_dir, results)
    return results
