"""FIRST EPSS: the probability that a CVE is exploited in the next 30 days.

The API accepts up to 100 CVE ids per request. We cache each CVE's score
separately, so a later run only asks for the CVEs it has not seen recently.
"""

from vulntriage.feeds.cache import EPSS_MAX_AGE, DiskCache
from vulntriage.feeds.http import get_json

EPSS_URL = "https://api.first.org/data/v1/epss"
BATCH_SIZE = 100


def parse_epss(raw: dict) -> dict[str, tuple[float, float]]:
    """Turn one EPSS API response into {cve_id: (epss, percentile)}."""
    scores = {}
    for row in raw.get("data", []):
        scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return scores


def fetch_epss(cve_ids: list[str], cache: DiskCache) -> tuple[dict[str, tuple[float, float]], dict]:
    """Get EPSS scores for `cve_ids`.

    Returns (scores, raw) where `raw` is an API-shaped {"data": [...]} holding
    every row we used, so it can be saved as an offline snapshot.
    """
    rows = []
    missing = []
    for cve_id in sorted(set(cve_ids)):
        cached_row = cache.get(f"epss_{cve_id}", EPSS_MAX_AGE)
        if cached_row is None:
            missing.append(cve_id)
        elif cached_row:  # an empty dict means "EPSS has no score for this CVE"
            rows.append(cached_row)

    for start in range(0, len(missing), BATCH_SIZE):
        batch = missing[start : start + BATCH_SIZE]
        response = get_json(EPSS_URL, params={"cve": ",".join(batch)})
        found = {row["cve"]: row for row in response.get("data", [])}
        for cve_id in batch:
            row = found.get(cve_id, {})
            cache.put(f"epss_{cve_id}", row)
            if row:
                rows.append(row)

    raw = {"data": rows}
    return parse_epss(raw), raw
