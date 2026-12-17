"""CISA Known Exploited Vulnerabilities (KEV) catalog.

KEV lists vulnerabilities that attackers are actually using. It is one JSON file
with a "vulnerabilities" list. Text inside it (descriptions, notes) is treated
as plain data and is never acted on.
"""

from datetime import date

from vulntriage.feeds.cache import KEV_MAX_AGE, DiskCache
from vulntriage.feeds.http import get_json
from vulntriage.models import KevEntry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_kev_raw(cache: DiskCache) -> dict:
    """Return the raw KEV catalog, from the cache if it is under 24 hours old."""
    raw = cache.get("kev", KEV_MAX_AGE)
    if raw is None:
        raw = get_json(KEV_URL)
        cache.put("kev", raw)
    return raw


def _parse_date(text: str | None) -> date | None:
    return date.fromisoformat(text) if text else None


def parse_kev(raw: dict) -> list[KevEntry]:
    """Turn the raw catalog into a list of KevEntry objects."""
    entries = []
    for item in raw.get("vulnerabilities", []):
        entries.append(
            KevEntry(
                cve_id=item["cveID"],
                vendor=item.get("vendorProject", ""),
                product=item.get("product", ""),
                name=item.get("vulnerabilityName", ""),
                date_added=_parse_date(item["dateAdded"]),
                short_description=item.get("shortDescription", ""),
                required_action=item.get("requiredAction", ""),
                due_date=_parse_date(item.get("dueDate")),
                ransomware_use=item.get("knownRansomwareCampaignUse") == "Known",
                cwes=item.get("cwes") or [],
            )
        )
    return entries
