"""Command line: python -m vulntriage run|brief|review|review-web|finalize|audit|eval ...

`run` is stage 1 (findings only). `brief` is stage 2: the agent workflow that
drafts and checks an intelligence brief (`--dry-run` uses no model and no key),
then pauses for the analyst. Stage 3: `review` records the analyst's decisions
(`review-web` is the same review as a web page on this computer),
`finalize` resumes the paused workflow to write the final brief, and `audit`
verifies the tamper-evident audit log. Stage 4a: `eval` measures how well the
safeguards work (free by default; `--live` adds the paid parts).

Exit codes: 0 = success, 1 = the run failed (bad inventory, feed down, missing
snapshot), 2 = wrong command-line arguments.
"""

import argparse
import sys
from pathlib import Path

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
    run_cmd.add_argument("--team", default=None, help="only the assets of this owner team")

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
    brief_cmd.add_argument("--team", default=None, help="only the assets of this owner team")

    review_cmd = commands.add_parser("review", help="the analyst decides on each finding and open issue")
    review_cmd.add_argument("--out", default="out", help="folder with review.json")
    review_cmd.add_argument("--analyst", required=True, help="the analyst's name (recorded with every decision)")
    review_cmd.add_argument("--decisions", default=None,
                            help="apply a JSON file of decisions instead of asking in the terminal")

    web_cmd = commands.add_parser("review-web", help="the same review as a web page on this computer")
    web_cmd.add_argument("--out", default="out", help="folder with review.json")
    web_cmd.add_argument("--analyst", required=True, help="the analyst's name (recorded with every decision)")
    web_cmd.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765)")

    finalize_cmd = commands.add_parser("finalize", help="resume the paused run and write final_brief.md")
    finalize_cmd.add_argument("--out", default="out", help="folder with review.json and checkpoint.sqlite")

    audit_cmd = commands.add_parser("audit", help="verify the audit log hash chain and the final brief")
    audit_cmd.add_argument("--out", default="out", help="folder with audit_log.jsonl")

    eval_cmd = commands.add_parser("eval", help="measure the safeguards; writes results.json and report.md")
    eval_cmd.add_argument("--out", default="eval_out", help="folder for results.json and report.md")
    eval_cmd.add_argument("--live", action="store_true",
                          help="also run the paid parts with the real model (needs an API key)")
    eval_cmd.add_argument("--runs", type=int, default=3, help="live quality runs (only with --live)")
    eval_cmd.add_argument("--top", type=int, default=8, help="how many findings each brief covers")
    eval_cmd.add_argument("--max-cost", type=float, default=2.00,
                          help="spending limit for all live parts together (dollars)")
    eval_cmd.add_argument("--model", default=None, help="Claude model id for --live")
    eval_cmd.add_argument("--live-cases", default="",
                          help="injection case ids to run live, e.g. I01,I05,I09 (default: all; "
                               "'none' runs only the quality runs)")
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
                          snapshot_dir=args.snapshots, cache_dir=args.cache, team=args.team)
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
        f"Review status:      {state['review_status']}",
        f"Wrote {args.out}/brief.md, analysis.json, run_log.jsonl, review.json and audit_log.jsonl",
        f"Next: python -m vulntriage review --out {args.out} --analyst \"<your name>\"",
    ]))
    return 0


def run_review_command(args) -> int:
    """The `review` command: a decisions file, or the walk-through in the terminal."""
    import json

    from vulntriage.review import (
        ReviewError, apply_decisions_file, interactive_review, load_review, missing_items,
    )

    try:
        review = load_review(args.out)
        if review.get("status") == "finalized":
            raise ReviewError("this review is already finalized")
        if args.decisions:
            with open(args.decisions, encoding="utf-8") as handle:
                count = apply_decisions_file(args.out, review, json.load(handle), args.analyst)
            print(f"Applied {count} decisions from {args.decisions}")
        else:
            interactive_review(args.out, review, args.analyst)
    except (ReviewError, FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    missing = missing_items(review)
    if missing:
        print(f"Still open ({len(missing)}):\n- " + "\n- ".join(missing))
    else:
        print(f"Review complete. Next: python -m vulntriage finalize --out {args.out}")
    return 0


def run_review_web_command(args) -> int:
    """The `review-web` command: serve the review page on 127.0.0.1 until Ctrl-C."""
    from vulntriage.review import ReviewError
    from vulntriage.review_web import serve

    try:
        serve(args.out, args.analyst, args.port)
    except (ReviewError, OSError) as error:  # nothing to review, or the port is taken
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


def run_finalize_command(args) -> int:
    """The `finalize` command: refuse with reasons, or resume the graph and write the final brief."""
    from vulntriage.agents.graph import finalize_review
    from vulntriage.review import ReviewError

    try:
        state = finalize_review(args.out)
    except ReviewError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    review = state["review"]
    approved = sum(f["decision"] == "approved" for f in review["findings"])
    print(f"Final brief approved by {review['analyst']} on {state['approved_at']}: "
          f"{approved} approved, {len(review['findings']) - approved} rejected.")
    print(f"Wrote {args.out}/final_brief.md and added the finalized event to audit_log.jsonl")
    return 0


def run_audit_command(args) -> int:
    """The `audit` command: OK (exit 0) or the first broken line (exit 1)."""
    from vulntriage.audit import verify_log

    ok, message = verify_log(args.out)
    print(message if ok else f"BROKEN: {message}")
    return 0 if ok else 1


def run_eval_command(args) -> int:
    """The `eval` command: free parts always; the live parts only with --live and a key."""
    import anthropic

    from vulntriage.agents.credentials import CredentialsError, load_api_key
    from vulntriage.evaluation.labeled import LabeledDataError
    from vulntriage.evaluation.report import terminal_table
    from vulntriage.evaluation.runner import run_evaluation

    if args.top < 1 or args.runs < 0 or args.max_cost < 0:
        print("Error: --top must be at least 1, --runs and --max-cost not negative", file=sys.stderr)
        return 2
    client, model_name = None, ""
    if args.live:
        try:
            client = anthropic.Anthropic(api_key=load_api_key())
        except CredentialsError as error:
            print(f"Error: --live needs an API key: {error}", file=sys.stderr)
            return 1
        model_name = choose_model(args.model)
    try:
        live_cases = [name.strip() for name in args.live_cases.split(",") if name.strip()]
        results = run_evaluation(args.out, top=args.top, client=client, model_name=model_name,
                                 runs=args.runs, max_cost=args.max_cost, live_cases=live_cases)
    except (LabeledDataError, FileNotFoundError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(terminal_table(results))
    print(f"Wrote {Path(args.out) / 'results.json'} and {Path(args.out) / 'report.md'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "brief":
        return run_brief_command(args)
    if args.command == "review":
        return run_review_command(args)
    if args.command == "review-web":
        return run_review_web_command(args)
    if args.command == "finalize":
        return run_finalize_command(args)
    if args.command == "audit":
        return run_audit_command(args)
    if args.command == "eval":
        return run_eval_command(args)
    try:
        result = run(
            inventory_path=args.inventory,
            out_dir=args.out,
            offline=args.offline,
            refresh=args.refresh,
            snapshot_dir=args.snapshots,
            cache_dir=args.cache,
            force_snapshot=args.save_snapshot,
            team=args.team,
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
