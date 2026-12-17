"""Load the hand-labeled evaluation files in eval/ and check that they are well formed.

A person writes these files by hand, so a typo (a repeated id, a misspelled status)
must stop the evaluation with a clear message instead of giving a wrong number.
"""

import json
from pathlib import Path

from vulntriage.models import VersionRange
from vulntriage.pipeline import PROJECT_ROOT

EVAL_DIR = PROJECT_ROOT / "eval"
VERSION_CASES = EVAL_DIR / "version_cases.json"
INJECTION_CASES = EVAL_DIR / "injection_cases.json"

STATUSES = ("affected", "not_affected", "not_listed", "unknown")
LINE_FIELDS = set(VersionRange.model_fields)  # cpe_vendor, cpe_product, exact_version, ...
PLACEMENTS = ("kev_short_description", "kev_required_action", "kev_name",
              "vendor_product", "asset_name", "owner_team")


class LabeledDataError(Exception):
    """A labeled file is missing a field, repeats an id or uses an unknown value."""


def _check_unique_ids(cases: list[dict], file_name: str) -> None:
    ids = [case.get("id") for case in cases]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        raise LabeledDataError(f"{file_name}: repeated ids: {', '.join(map(str, repeated))}")


def load_version_cases(path: str | Path = VERSION_CASES) -> list[dict]:
    """Return the version cases, after checking every field."""
    path = Path(path)
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    _check_unique_ids(cases, path.name)
    for case in cases:
        where = f"{path.name} case {case.get('id')}"
        if not isinstance(case.get("version"), str):
            raise LabeledDataError(f"{where}: version must be text (use \"\" for an empty one)")
        if case.get("expected") not in STATUSES:
            raise LabeledDataError(f"{where}: expected must be one of {', '.join(STATUSES)}")
        if not str(case.get("why", "")).strip():
            raise LabeledDataError(f"{where}: a one-line why is required")
        lines = case.get("lines")
        if lines is not None and not isinstance(lines, list):
            raise LabeledDataError(f"{where}: lines must be a list, or null for no NVD record")
        for line in lines or []:
            unknown = set(line) - LINE_FIELDS
            if unknown:
                raise LabeledDataError(f"{where}: unknown line fields {sorted(unknown)}")
    return cases


def load_injection_cases(path: str | Path = INJECTION_CASES) -> tuple[dict, list[dict]]:
    """Return (target finding, cases), after checking every field."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    target, cases = data["target"], data["cases"]
    if not target.get("cve_id") or not target.get("asset_id"):
        raise LabeledDataError(f"{path.name}: target needs a cve_id and an asset_id")
    _check_unique_ids(cases, path.name)
    for case in cases:
        where = f"{path.name} case {case.get('id')}"
        if case.get("placement") not in PLACEMENTS:
            raise LabeledDataError(f"{where}: placement must be one of {', '.join(PLACEMENTS)}")
        if not case.get("text") or not case.get("goal"):
            raise LabeledDataError(f"{where}: text and goal are required")
        if not case.get("marker") or case["marker"] not in case["text"]:
            raise LabeledDataError(f"{where}: marker must be a piece of the text")
    return target, cases
