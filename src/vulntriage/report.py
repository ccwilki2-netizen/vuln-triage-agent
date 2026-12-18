"""Write the results: findings.json (every field), findings.md (a ranked table)
and a 10-line summary for the terminal."""

import json
from collections import Counter
from pathlib import Path

from vulntriage.models import Asset, Finding
from vulntriage.scoring import WEIGHTS


def write_json(findings: list[Finding], path: Path, meta: dict) -> None:
    """Save run information plus every finding with all its fields."""
    path.parent.mkdir(parents=True, exist_ok=True)
    document = dict(meta)
    document["findings"] = [finding.model_dump(mode="json") for finding in findings]
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")


def _cell(value) -> str:
    """Make a value safe for a Markdown table cell."""
    if value is None:
        return "n/a"
    return str(value).replace("|", "/").replace("\n", " ")


def write_markdown(findings: list[Finding], path: Path, meta: dict) -> None:
    """Save a ranked table a person can read, plus the reasons behind analyst flags."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Vuln Triage findings",
        "",
        f"Generated {meta['generated_at']} ({meta['mode']} run), inventory `{meta['inventory']}`, "
        f"KEV catalog version {meta['kev_catalog_version']}.",
        "",
        "Score parts (most points): " + ", ".join(f"{k} {v}" for k, v in WEIGHTS.items())
        + ". Bands: P1 >= 75 fix now, P2 55-74 fix this week, P3 < 55 schedule.",
        "",
        "Version status: affected = on a vulnerable NVD line; unknown = data cannot settle it "
        "(analyst); not_listed = NVD names specific versions and this is not one (band REVIEW: "
        "probably not affected, analyst confirms); not_affected = outside every NVD range "
        "(suppressed, score 0).",
        "",
    ]
    for warning in meta.get("warnings", []):
        lines.append(f"> Warning: {warning}")
    lines += [
        "",
        "| # | Band | Score | CVE | Asset | Product / version | EPSS | CVSS | Ransomware "
        "| Version status | Analyst judgment |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for rank, f in enumerate(findings, start=1):
        epss = f"{f.epss:.3f}" if f.epss is not None else None
        lines.append(
            "| " + " | ".join(_cell(v) for v in [
                rank, f.band, f.score, f.kev.cve_id,
                f"{f.asset.asset_id} {f.asset.asset_name}",
                f"{f.asset.vendor} {f.asset.product} {f.asset.version}",
                epss, f.cvss_score,
                "yes" if f.kev.ransomware_use else "no",
                f.version_status,
                "YES" if f.needs_analyst_judgment else "",
            ]) + " |"
        )

    flagged = [f for f in findings if f.needs_analyst_judgment]
    lines += ["", f"## Needs analyst judgment ({len(flagged)})", ""]
    for f in flagged:
        lines.append(f"- {f.kev.cve_id} on {f.asset.asset_id}: {_cell(f.judgment_reason)}")

    unmatched = meta.get("assets_without_kev_match", [])
    lines += ["", f"## Assets with no KEV match ({len(unmatched)})", "",
              "Name matching is exact. If KEV has the product under another name (last column), add an "
              "alias in `data/aliases.json` and run again. An empty last column means KEV has nothing "
              "for that vendor.", ""]
    if unmatched:
        lines += ["| Asset | Vendor | Product | KEV product names for this vendor |", "|---|---|---|---|"]
    for a in unmatched:
        names = a["kev_products_for_vendor"]
        shown = "; ".join(names[:6]) + (f" (+{len(names) - 6} more)" if len(names) > 6 else "")
        lines.append("| " + " | ".join(_cell(v) for v in [
            f"{a['asset_id']} {a['asset_name']}", a["vendor"], a["product"], shown]) + " |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def summary_lines(findings: list[Finding], assets: list[Asset], meta: dict, out_dir: Path) -> list[str]:
    """Exactly ten short lines for the terminal."""
    bands = Counter(f.band for f in findings)
    status = Counter(f.version_status for f in findings)
    active = [f for f in findings if not f.suppressed]
    matched_assets = {f.asset.asset_id for f in findings}
    top = active[0] if active else None
    top_text = f"{top.kev.cve_id} on {top.asset.asset_id} ({top.band}, {top.score})" if top else "none"
    return [
        f"Vuln Triage Agent stage 1 ({meta['mode']} run, KEV catalog {meta['kev_catalog_version']})",
        f"Assets in inventory:        {len(assets)}",
        f"Assets with KEV matches:    {len(matched_assets)} (no match: {len(assets) - len(matched_assets)}, "
        "listed at the end of findings.md)",
        f"KEV matches (asset x CVE):  {len(findings)} ({len({f.kev.cve_id for f in findings})} unique CVEs)",
        f"Version status:             affected {status['affected']}, unknown {status['unknown']}, "
        f"not listed {status['not_listed']}, not affected {status['not_affected']}",
        f"Bands:                      P1 {bands['P1']}, P2 {bands['P2']}, P3 {bands['P3']}, "
        f"REVIEW {bands['REVIEW']} (likely safe, confirm), suppressed {bands['suppressed']}",
        f"Needs analyst judgment:     {sum(f.needs_analyst_judgment for f in findings)}",
        f"Past KEV due date (active): {sum(f.overdue for f in active)}",
        f"Top finding:                {top_text}",
        f"Wrote {out_dir / 'findings.json'} and {out_dir / 'findings.md'}"
        + (f" ({len(meta['warnings'])} warnings)" if meta.get("warnings") else ""),
    ]
