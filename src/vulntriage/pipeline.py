"""The whole stage-1 workflow, start to finish.

    inventory CSV -> KEV -> name matching -> EPSS + NVD for matched CVEs
    -> version check -> score -> out/findings.json + out/findings.md

Live mode downloads the feeds (with the disk cache). Offline mode reads the
saved snapshots in data/snapshots/ instead, so it works without a network.
"""

import json
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from vulntriage.feeds.cache import DiskCache
from vulntriage.feeds.epss import EPSS_URL, fetch_epss, parse_epss
from vulntriage.feeds.http import FeedError
from vulntriage.feeds.kev import KEV_URL, fetch_kev_raw, parse_kev
from vulntriage.feeds.nvd import fetch_nvd, parse_nvd, trim_nvd
from vulntriage.inventory import InventoryError, load_inventory
from vulntriage.matching import (
    DEFAULT_ALIASES, Aliases, assets_without_match, check_version, match_assets,
)
from vulntriage.models import Asset, Finding, KevEntry, NvdRecord
from vulntriage.report import summary_lines, write_json, write_markdown
from vulntriage.scoring import BAND_ORDER, apply_score

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SNAPSHOTS = PROJECT_ROOT / "data" / "snapshots"
EXTRA_KEV_IN_SNAPSHOT = 50  # unmatched KEV entries kept in the snapshot, for realism


@dataclass
class RunResult:
    """What one run produced; the CLI prints `summary`."""

    findings: list[Finding]
    summary: list[str]
    warnings: list[str] = field(default_factory=list)
    unmatched: list[dict] = field(default_factory=list)  # assets with no KEV match (see matching.py)


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")  # compact: keeps the repo small


def build_finding(asset: Asset, kev: KevEntry, epss: dict, nvd: dict[str, NvdRecord],
                  aliases: Aliases) -> Finding:
    """Combine one (asset, KEV entry) match with its EPSS and NVD data."""
    record = nvd.get(kev.cve_id)
    status, detail = check_version(asset, record, aliases)
    epss_value, percentile = epss.get(kev.cve_id, (None, None))

    reasons = []
    if status == "unknown":
        reasons.append(f"version status unknown: {detail}")
    if status == "not_listed":
        reasons.append(detail)
    if status != "not_affected":
        if epss_value is None:
            reasons.append("no EPSS score available")
        if record is None or record.cvss_score is None:
            reasons.append("no CVSS score available from NVD")

    return Finding(
        asset=asset,
        kev=kev,
        epss=epss_value,
        epss_percentile=percentile,
        cvss_score=record.cvss_score if record else None,
        cvss_severity=record.cvss_severity if record else None,
        cvss_version=record.cvss_version if record else None,
        version_status=status,
        version_detail=detail,
        needs_analyst_judgment=bool(reasons),
        judgment_reason="; ".join(reasons),
        sources=[
            KEV_URL,
            f"{EPSS_URL}?cve={kev.cve_id}",
            f"https://nvd.nist.gov/vuln/detail/{kev.cve_id}",
        ],
    )


def _sort_key(finding: Finding):
    """P1, P2, P3, then REVIEW, then suppressed; highest score first within a band."""
    return (BAND_ORDER[finding.band], -finding.score, finding.kev.cve_id, finding.asset.asset_id)


def save_snapshot(folder: Path, kev_raw: dict, matched_ids: set[str], epss_raw: dict,
                  nvd_raw: dict[str, dict]) -> None:
    """Save the feed data this inventory needs, so offline runs give the same answer.

    KEV is trimmed to the matched entries plus 50 others to keep the repo small.
    """
    matched = [v for v in kev_raw["vulnerabilities"] if v["cveID"] in matched_ids]
    others = [v for v in kev_raw["vulnerabilities"] if v["cveID"] not in matched_ids]
    trimmed_kev = {key: value for key, value in kev_raw.items() if key != "vulnerabilities"}
    trimmed_kev["vulnerabilities"] = matched + others[:EXTRA_KEV_IN_SNAPSHOT]
    trimmed_kev["note"] = "Trimmed snapshot for the sample inventory; not the full catalog."
    _write_json(folder / "kev.json", trimmed_kev)
    _write_json(folder / "epss.json", epss_raw)
    _write_json(folder / "nvd.json", {cve: trim_nvd(raw) for cve, raw in nvd_raw.items()})


def run(
    inventory_path: str | Path,
    out_dir: str | Path,
    offline: bool = False,
    refresh: bool = False,
    snapshot_dir: str | Path = DEFAULT_SNAPSHOTS,
    cache_dir: str | Path = "cache",
    aliases_path: str | Path = DEFAULT_ALIASES,
    force_snapshot: bool = False,
    today: date | None = None,
    sleep=time.sleep,
    team: str | None = None,
) -> RunResult:
    """Run the full pipeline and write the output files. Returns the findings and summary.

    `team` limits the run to the assets one owner team is responsible for.
    """
    snapshot_dir = Path(snapshot_dir)
    out_dir = Path(out_dir)
    assets = load_inventory(inventory_path)
    if team:
        teams = sorted({a.owner_team for a in assets})
        assets = [a for a in assets if a.owner_team.lower() == team.strip().lower()]
        if not assets:
            raise InventoryError(f"no assets for team '{team}'; teams in the inventory: {', '.join(teams)}")
    aliases = Aliases.from_file(aliases_path)
    cache = DiskCache(cache_dir, refresh=refresh)
    warnings: list[str] = []

    # 1. KEV, then name matching
    kev_raw = _read_json(snapshot_dir / "kev.json") if offline else fetch_kev_raw(cache)
    kev_entries = parse_kev(kev_raw)
    pairs = match_assets(assets, kev_entries, aliases)
    unmatched = assets_without_match(assets, kev_entries, pairs, aliases)
    cve_ids = sorted({kev.cve_id for _, kev in pairs})

    # 2. EPSS and NVD, only for the CVEs that matched
    if offline:
        epss_raw = _read_json(snapshot_dir / "epss.json")
        epss = parse_epss(epss_raw)
        nvd_raw = _read_json(snapshot_dir / "nvd.json")
        nvd = {}
        failed = []
        for cve in cve_ids:
            record = parse_nvd(nvd_raw[cve]) if cve in nvd_raw else None
            if record is None:
                failed.append(cve)
            else:
                nvd[cve] = record
    else:
        try:
            epss, epss_raw = fetch_epss(cve_ids, cache)
        except FeedError as error:
            warnings.append(f"EPSS unavailable, scores without EPSS: {error}")
            epss, epss_raw = {}, {"data": []}
        nvd, nvd_raw, failed = fetch_nvd(cve_ids, cache, sleep=sleep)
    if failed:
        warnings.append(f"NVD data missing for {len(failed)} CVEs: {', '.join(failed[:10])}")

    # 3. Build, score and rank findings
    findings = [build_finding(asset, kev, epss, nvd, aliases) for asset, kev in pairs]
    findings = sorted((apply_score(f, today) for f in findings), key=_sort_key)

    # 4. Write outputs (and the offline snapshot after the first good live run)
    meta = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "offline" if offline else "live",
        "inventory": str(inventory_path),
        "kev_catalog_version": kev_raw.get("catalogVersion"),
        "team": team,
        "warnings": warnings,
        "assets_without_kev_match": unmatched,
    }
    write_json(findings, out_dir / "findings.json", meta)
    write_markdown(findings, out_dir / "findings.md", meta)
    if not offline and (force_snapshot or not (snapshot_dir / "kev.json").exists()):
        save_snapshot(snapshot_dir, kev_raw, set(cve_ids), epss_raw, nvd_raw)

    summary = summary_lines(findings, assets, meta, out_dir)
    return RunResult(findings=findings, summary=summary, warnings=warnings, unmatched=unmatched)
