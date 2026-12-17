"""Command line: python -m vulntriage run|brief --inventory data/sample_inventory.csv --out out/

`run` is stage 1 (findings only). `brief` is stage 2: the agent workflow that
drafts and checks an intelligence brief (`--dry-run` uses no model and no key).

Exit codes: 0 = success, 1 = the run failed (bad inventory, feed down, missing
snapshot), 2 = wrong command-line arguments.
"""

import argparse
import sys

from vulntriage.feeds.http import FeedError
from vulntriage.inventory import InventoryError
from vulntriage.pipeline import DEFAULT_SNAPSHOTS, run

from vulntriage.agents.config import DEFAULT_MAX_COST, DEFAULT_TOP, choose_model


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulntriage", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run_cmd = commands.add_parser("run", help="match the inventory to KEV and rank findings")
    run_cmd.add_argument("--inventory", required=True, help="path to the inventory CSV")
    run_cmd.add_argument("--out", default="out", help="folder for findings.json and findings.md")
    run_cmd.add_argument("--offline", action="store_true", help="use saved snapshots, no network")
    run_cmd.add_argument("--refresh", action="store_true", help="ignore the cache, download again")
    run_cmd.add_argument("--snapshots", default=str(DEFAULT_SNAPSHOTS), help="snapshot folder")
    run_cmd.add_argument("--cache", default="cache", help="cache folder for live runs")
    run_cmd.add_argument("--save-snapshot", action="store_true",
                         help="overwrite the offline snapshot with this live run's data")

    brief_cmd = commands.add_parser("brief", help="draft and verify an intelligence brief (agents)")
    brief_cmd.add_argument("--inventory", required=True, help="path to the inventory CSV")
    brief_cmd.add_argument("--out", default="out", help="folder for brief.md, analysis.json, run_log.jsonl")
    brief_cmd.add_argument("--offline", action="store_true", help="use saved snapshots, no feed downloads")
    brief_cmd.add_argument("--top", type=int, default=DEFAULT_TOP, help="how many findings the brief covers")
    brief_cmd.add_argument("--dry-run", action="store_true", help="use the fake model: no API calls, no key")
    brief_cmd.add_argument("--model", default=None, help="Claude model id (default: VULNTRIAGE_MODEL or claude-opus-5-5)")
    brief_cmd.add_argument("--max-cost", type=float, default=DEFAULT_MAX_COST,
                           help="stop before a model call that could take the estimated cost past this (dollars)")
    brief_cmd.add_argument("--snapshots", default=str(DEFAULT_SNAPSHOTS), help="snapshot folder")
    brief_cmd.add_argument("--cache", default="cache", help="cache folder for live feed runs")
    return parser


def run_brief_command(args) -> int:
    """The `brief` command: build the model (real or fake), run the graph, print a summary."""
    # Imported here so the stage-1 `run` command works without the agent packages.
    import anthropic

    from vulntriage.agents.credentials import CredentialsError, load_api_key
    from vulntriage.agents.graph import run_brief
    from vulntriage.agents.model import ClaudeModel, FakeModel, ModelCallError

    if args.top < 1:
        print("Error: --top must be at least 1", file=sys.stderr)
        return 2
    try:
        if args.dry_run:
            model = FakeModel()
        else:
            client = anthropic.Anthropic(api_key=load_api_key())
            model = ClaudeModel(client, choose_model(args.model), args.max_cost)
        state = run_brief(model, args.inventory, args.out, offline=args.offline, top=args.top,
                          snapshot_dir=args.snapshots, cache_dir=args.cache)
    except (CredentialsError, ModelCallError, FeedError, InventoryError, FileNotFoundError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    totals = state["totals"]
    print("\n".join([
        f"Vuln Triage Agent brief ({'dry run, fake model' if args.dry_run else model.model})",
        f"Findings covered:   {len(state['selected'])} of {state['numbers']['active_total']} active",
        f"Issues found:       {sum(len(r['issues']) for r in state['rounds'])} "
        f"(open at the end: {len(state.get('issues', [])) + len(state.get('analysis_issues', []))})",
        f"Revisions:          {state['revisions']}",
        f"Status:             {state['status']}",
        f"Model calls:        {totals['model_calls']}, tokens in {totals['input_tokens']}, "
        f"out {totals['output_tokens']}",
        f"Estimated cost:     ${totals['cost_usd']:.4f}",
        f"Wrote {args.out}/brief.md, analysis.json and run_log.jsonl",
    ]))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "brief":
        return run_brief_command(args)
    try:
        result = run(
            inventory_path=args.inventory,
            out_dir=args.out,
            offline=args.offline,
            refresh=args.refresh,
            snapshot_dir=args.snapshots,
            cache_dir=args.cache,
            force_snapshot=args.save_snapshot,
        )
    except (FeedError, InventoryError, FileNotFoundError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    for warning in result.warnings:
        print(f"Warning: {warning}", file=sys.stderr)
    print("\n".join(result.summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
