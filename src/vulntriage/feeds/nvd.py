"""NIST National Vulnerability Database (NVD), API 2.0.

For each CVE we keep two things:
  * the CVSS base score and severity (how bad it is), and
  * the affected version ranges (which versions are vulnerable).

Without an API key NVD allows about 5 requests per 30 seconds, so we wait
6.5 seconds between live requests, retry once after 30 seconds when NVD says
"slow down" or has a server error, and only ask for CVEs that matched the
inventory. Answers are cached for 7 days.
"""

import time

from vulntriage.feeds.cache import NVD_MAX_AGE, DiskCache
from vulntriage.feeds.http import FeedError, get_json
from vulntriage.models import NvdRecord, VersionRange

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DELAY_BETWEEN_CALLS = 6.5  # seconds
RETRY_WAIT = 30  # seconds

# Which CVSS version to use when NVD has several, best first.
CVSS_PREFERENCE = ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"]


def _pick_metric(metrics: list[dict]) -> dict:
    """NVD can list several scorers; prefer NVD's own ("Primary") score."""
    for metric in metrics:
        if metric.get("type") == "Primary":
            return metric
    return metrics[0]


def _cpe_field(value: str) -> str | None:
    """In a CPE, '*' means 'any' and '-' means 'not applicable'. Both become None."""
    return None if value in ("*", "-", "") else value


def parse_nvd(raw: dict) -> NvdRecord | None:
    """Turn one NVD API response (for one CVE) into an NvdRecord, or None if empty."""
    vulnerabilities = raw.get("vulnerabilities", [])
    if not vulnerabilities:
        return None
    cve = vulnerabilities[0]["cve"]
    record = NvdRecord(cve_id=cve["id"])

    metrics = cve.get("metrics", {})
    for key in CVSS_PREFERENCE:
        if metrics.get(key):
            metric = _pick_metric(metrics[key])
            data = metric["cvssData"]
            record.cvss_score = float(data["baseScore"])
            # CVSS v2 keeps the severity outside cvssData; newer versions inside it.
            record.cvss_severity = data.get("baseSeverity") or metric.get("baseSeverity")
            record.cvss_version = data.get("version")
            break

    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue  # e.g. "only when running on this OS" lines
                # CPE format: cpe:2.3:part:vendor:product:version:update:...
                parts = match["criteria"].split(":")
                record.ranges.append(
                    VersionRange(
                        cpe_vendor=parts[3],
                        cpe_product=parts[4],
                        exact_version=_cpe_field(parts[5]),
                        update=_cpe_field(parts[6]),
                        start_including=match.get("versionStartIncluding"),
                        start_excluding=match.get("versionStartExcluding"),
                        end_including=match.get("versionEndIncluding"),
                        end_excluding=match.get("versionEndExcluding"),
                    )
                )
    return record


METRIC_KEYS = ["type", "baseSeverity"]
CVSS_DATA_KEYS = ["version", "baseScore", "baseSeverity"]
CPE_MATCH_KEYS = ["vulnerable", "criteria", "versionStartIncluding", "versionStartExcluding",
                  "versionEndIncluding", "versionEndExcluding"]


def _keep(source: dict, keys: list[str]) -> dict:
    return {key: source[key] for key in keys if key in source}


def trim_nvd(raw: dict) -> dict:
    """Keep only the fields we use, in the same shape as the real NVD answer.

    This keeps the cache and the offline snapshot small. Running it twice
    gives the same result.
    """
    trimmed = []
    for item in raw.get("vulnerabilities", []):
        cve = item["cve"]
        metrics = {}
        for key in CVSS_PREFERENCE:
            if key in cve.get("metrics", {}):
                metrics[key] = [
                    {**_keep(m, METRIC_KEYS), "cvssData": _keep(m["cvssData"], CVSS_DATA_KEYS)}
                    for m in cve["metrics"][key]
                ]
        configurations = []
        for configuration in cve.get("configurations", []):
            nodes = []
            for node in configuration.get("nodes", []):
                matches = [_keep(m, CPE_MATCH_KEYS) for m in node.get("cpeMatch", []) if m.get("vulnerable")]
                if matches:
                    nodes.append({"cpeMatch": matches})
            if nodes:
                configurations.append({"nodes": nodes})
        trimmed.append({"cve": {"id": cve["id"], "metrics": metrics, "configurations": configurations}})
    return {"vulnerabilities": trimmed}


def _should_retry(error: FeedError) -> bool:
    """Retry on 'slow down' (403/429), server errors (5xx) and network timeouts."""
    return error.status is None or error.status in (403, 429) or error.status >= 500


def _download_one(cve_id: str, sleep) -> dict:
    try:
        return get_json(NVD_URL, params={"cveId": cve_id})
    except FeedError as error:
        if not _should_retry(error):
            raise
        sleep(RETRY_WAIT)
        return get_json(NVD_URL, params={"cveId": cve_id})


def fetch_nvd(
    cve_ids: list[str], cache: DiskCache, sleep=time.sleep
) -> tuple[dict[str, NvdRecord], dict[str, dict], list[str]]:
    """Get NVD data for each CVE.

    Returns (records, raw_by_cve, failed_ids). `sleep` can be replaced in tests
    so they run instantly.
    """
    records: dict[str, NvdRecord] = {}
    raw_by_cve: dict[str, dict] = {}
    failed: list[str] = []
    made_a_live_call = False

    for cve_id in sorted(set(cve_ids)):
        raw = cache.get(f"nvd_{cve_id}", NVD_MAX_AGE)
        if raw is None:
            if made_a_live_call:
                sleep(DELAY_BETWEEN_CALLS)  # be polite to NVD
            made_a_live_call = True
            try:
                raw = trim_nvd(_download_one(cve_id, sleep))
            except FeedError as error:
                print(f"  NVD: could not get {cve_id}: {error}")
                failed.append(cve_id)
                continue
            cache.put(f"nvd_{cve_id}", raw)
        raw_by_cve[cve_id] = raw
        record = parse_nvd(raw)
        if record is not None:
            records[cve_id] = record
    return records, raw_by_cve, failed
