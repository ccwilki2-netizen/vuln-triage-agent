"""Load the company's software inventory from a CSV file and check every row."""

import csv
from pathlib import Path

from pydantic import ValidationError

from vulntriage.models import Asset

REQUIRED_COLUMNS = [
    "asset_id", "asset_name", "vendor", "product", "version",
    "criticality", "internet_facing", "environment", "owner_team",
]


class InventoryError(Exception):
    """Raised when the inventory file is missing columns or has a bad row."""


def _yes_no(value: str) -> bool:
    value = value.strip().lower()
    if value not in ("yes", "no"):
        raise InventoryError(f"internet_facing must be 'yes' or 'no', got {value!r}")
    return value == "yes"


def load_inventory(path: str | Path) -> list[Asset]:
    """Read the CSV and return one Asset per row. Stops with a clear error on bad data."""
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise InventoryError(f"inventory is missing columns: {', '.join(missing)}")
        assets = []
        for line_number, row in enumerate(reader, start=2):  # line 1 is the header
            try:
                row = {key: (value or "").strip() for key, value in row.items()}
                row["internet_facing"] = _yes_no(row["internet_facing"])
                assets.append(Asset(**row))
            except (ValidationError, InventoryError) as error:
                raise InventoryError(f"inventory line {line_number}: {error}") from error
    ids = [asset.asset_id for asset in assets]
    if len(ids) != len(set(ids)):
        raise InventoryError("inventory has duplicate asset_id values")
    return assets
