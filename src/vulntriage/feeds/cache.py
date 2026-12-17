"""A very small disk cache so we do not download the same data again and again.

Each cached item is one JSON file: {"fetched_at": "<UTC time>", "data": ...}.
An item is "fresh" while it is younger than the max age the caller asks for
(KEV and EPSS: 24 hours, NVD: 7 days). `--refresh` simply skips the read.
"""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

KEV_MAX_AGE = timedelta(hours=24)
EPSS_MAX_AGE = timedelta(hours=24)
NVD_MAX_AGE = timedelta(days=7)


class DiskCache:
    """Stores JSON data in files under one folder (by default `cache/`)."""

    def __init__(self, folder: str | Path = "cache", refresh: bool = False):
        self.folder = Path(folder)
        self.refresh = refresh  # True = ignore what is stored, always download again

    def _path(self, key: str) -> Path:
        safe_key = re.sub(r"[^A-Za-z0-9_.-]", "_", key)  # keys become safe file names
        return self.folder / f"{safe_key}.json"

    def get(self, key: str, max_age: timedelta):
        """Return the cached data for `key`, or None if missing, too old or refreshing."""
        if self.refresh:
            return None
        path = self._path(key)
        if not path.exists():
            return None
        stored = json.loads(path.read_text(encoding="utf-8"))
        fetched_at = datetime.fromisoformat(stored["fetched_at"])
        if datetime.now(timezone.utc) - fetched_at > max_age:
            return None
        return stored["data"]

    def put(self, key: str, data) -> None:
        """Save `data` for `key` together with the current time."""
        self.folder.mkdir(parents=True, exist_ok=True)
        stored = {"fetched_at": datetime.now(timezone.utc).isoformat(), "data": data}
        self._path(key).write_text(json.dumps(stored), encoding="utf-8")
