"""Command line: python -m vulntriage run --inventory data/sample_inventory.csv --out out/

Exit codes: 0 = success, 1 = the run failed (bad inventory, feed down, missing
snapshot), 2 = wrong command-line arguments.
"""

import argparse
import sys

from vulntriage.feeds.http import FeedError
from vulntriage.inventory import InventoryError
from vulntriage.pipeline import DEFAULT_SNAPSHOTS, run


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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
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
