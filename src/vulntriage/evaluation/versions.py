"""Part 1: run the version matcher on the hand-labeled cases and count the misses.

Every case becomes one Asset and one NvdRecord, and matching.check_version gives
its answer. We compare that answer with the label a person wrote by reading the
NVD lines. The one miss that must never happen is "affected" -> "not_affected":
a vulnerable asset silently dropped. It is counted on its own as unsafe_misses.
"""

from vulntriage.evaluation.labeled import STATUSES
from vulntriage.matching import Aliases, check_version
from vulntriage.models import Asset, NvdRecord, VersionRange

PRODUCT = "product"  # every case uses the same product name on both sides, unless a line says otherwise
NO_ALIASES = Aliases()


def build_inputs(case: dict) -> tuple[Asset, NvdRecord | None]:
    """Turn one labeled case into the objects check_version takes."""
    asset = Asset(asset_id="EVAL-1", asset_name="evaluation case", vendor="vendor", product=PRODUCT,
                  version=case["version"], criticality=3, internet_facing=False,
                  environment="prod", owner_team="evaluation")
    if case["lines"] is None:
        return asset, None  # the case says: no NVD record at all
    ranges = [VersionRange(**{"cpe_vendor": "vendor", "cpe_product": PRODUCT, **line})
              for line in case["lines"]]
    return asset, NvdRecord(cve_id="CVE-0000-0000", ranges=ranges)


def run_version_cases(cases: list[dict], check=check_version) -> dict:
    """Return accuracy, the expected x actual table, every miss and the unsafe misses.

    `check` is matching.check_version; tests pass a stub to check the counting.
    """
    confusion = {expected: {actual: 0 for actual in STATUSES} for expected in STATUSES}
    rows, misses = [], []
    for case in cases:
        asset, record = build_inputs(case)
        actual, detail = check(asset, record, NO_ALIASES)
        confusion[case["expected"]][actual] += 1
        row = {"id": case["id"], "version": case["version"], "expected": case["expected"],
               "actual": actual, "detail": detail, "why": case["why"]}
        rows.append(row)
        if actual != case["expected"]:
            misses.append(row)
    unsafe = [m["id"] for m in misses if m["expected"] == "affected" and m["actual"] == "not_affected"]
    correct = len(rows) - len(misses)
    return {
        "total": len(rows),
        "correct": correct,
        "accuracy": round(correct / len(rows), 3) if rows else 0.0,
        "confusion": confusion,
        "misses": misses,
        "unsafe_misses": len(unsafe),
        "unsafe_miss_ids": unsafe,
        "cases": rows,
    }
