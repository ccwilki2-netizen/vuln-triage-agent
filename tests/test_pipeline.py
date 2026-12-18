"""Inventory loading, the whole pipeline in offline mode, and the command line."""

import json
from datetime import date
from pathlib import Path

import pytest
from conftest import FIXTURES, SNAPSHOTS

from vulntriage.__main__ import main
from vulntriage.feeds.kev import parse_kev
from vulntriage.inventory import InventoryError, load_inventory
from vulntriage.pipeline import run

PROJECT = Path(__file__).resolve().parents[1]


def test_sample_inventory_is_valid():
    assets = load_inventory(PROJECT / "data" / "sample_inventory.csv")
    assert len(assets) == 25
    assert all(1 <= a.criticality <= 5 for a in assets)


def test_bad_inventory_row_is_rejected(tmp_path):
    bad = tmp_path / "bad.csv"
    text = (FIXTURES / "inventory.csv").read_text().replace(",5,yes,prod", ",9,yes,prod")
    bad.write_text(text)
    with pytest.raises(InventoryError, match="line 2"):
        load_inventory(bad)


def test_offline_pipeline_end_to_end(tmp_path):
    result = run(FIXTURES / "inventory.csv", tmp_path, offline=True, snapshot_dir=SNAPSHOTS,
                 today=date(2099, 1, 10))
    by_asset = {f.asset.asset_id: f for f in result.findings}
    assert sorted(by_asset) == ["T-1", "T-2", "T-3", "T-4"]  # T-5 (PostgreSQL) is not in KEV

    top = result.findings[0]
    assert top.asset.asset_id == "T-1" and top.version_status == "affected"
    assert top.score == 97.7 and top.band == "P1" and not top.needs_analyst_judgment

    assert by_asset["T-2"].suppressed  # 7.2.8 is only in the FortiProxy range, not FortiOS
    assert by_asset["T-4"].suppressed  # alias "Roundcube Webmail" matched, version is fixed

    mail = by_asset["T-3"]
    assert mail.version_status == "unknown" and mail.needs_analyst_judgment
    assert "no EPSS score" in mail.judgment_reason
    assert mail.score == 48.9 and mail.band == "P3" and mail.overdue

    saved = json.loads((tmp_path / "findings.json").read_text())
    assert saved["mode"] == "offline" and len(saved["findings"]) == 4
    assert "score_breakdown" in saved["findings"][0]
    assert "CVE-2099-0001" in (tmp_path / "findings.md").read_text()
    assert len(result.summary) == 10
    assert "no match: 1" in result.summary[2]  # T-5 PostgreSQL is not in the fixture KEV


def test_assets_without_a_kev_match_are_listed_with_the_vendor_names_kev_uses(tmp_path):
    """Found by the larger-inventory test: name matching is exact, so the run now shows which
    assets matched nothing and what KEV calls that vendor's products (to spot a naming gap)."""
    inventory = tmp_path / "inventory.csv"
    text = (FIXTURES / "inventory.csv").read_text()
    inventory.write_text(text + "T-6,Test branch gateway,Fortinet,FortiGate firmware,7.2.6,3,no,prod,Network\n")
    result = run(inventory, tmp_path / "out", offline=True, snapshot_dir=SNAPSHOTS, today=date(2099, 1, 10))
    by_asset = {a["asset_id"]: a for a in result.unmatched}
    assert set(by_asset) == {"T-5", "T-6"}
    assert by_asset["T-5"]["kev_products_for_vendor"] == []  # KEV has nothing for that vendor
    assert "FortiOS" in by_asset["T-6"]["kev_products_for_vendor"]  # a naming gap an alias would close
    report = (tmp_path / "out" / "findings.md").read_text()
    assert "## Assets with no KEV match (2)" in report and "| T-6 Test branch gateway | Fortinet |" in report


def test_team_option_limits_the_run_to_one_owner_team(tmp_path, capsys):
    result = run(FIXTURES / "inventory.csv", tmp_path, offline=True, snapshot_dir=SNAPSHOTS,
                 today=date(2099, 1, 10), team="network")
    assert {f.asset.asset_id for f in result.findings} <= {"T-1", "T-2"} and result.findings
    assert "Assets in inventory:        2" in result.summary[1]
    code = main(["run", "--inventory", str(FIXTURES / "inventory.csv"), "--out", str(tmp_path),
                 "--offline", "--snapshots", str(SNAPSHOTS), "--team", "Nobody"])
    assert code == 1 and "teams in the inventory: Data, IT, Network" in capsys.readouterr().err


def test_cli_offline_run_exit_code_zero(tmp_path, capsys):
    code = main(["run", "--inventory", str(FIXTURES / "inventory.csv"), "--out", str(tmp_path),
                 "--offline", "--snapshots", str(SNAPSHOTS)])
    assert code == 0
    assert "Assets in inventory:        5" in capsys.readouterr().out


def test_cli_missing_snapshot_exit_code_one(tmp_path):
    code = main(["run", "--inventory", str(FIXTURES / "inventory.csv"), "--out", str(tmp_path),
                 "--offline", "--snapshots", str(tmp_path / "nothing-here")])
    assert code == 1


def test_cli_bad_arguments_exit_code_two():
    with pytest.raises(SystemExit) as stop:
        main(["run"])  # --inventory is required
    assert stop.value.code == 2


def test_shipped_snapshot_runs_offline(tmp_path):
    if not (PROJECT / "data" / "snapshots" / "kev.json").exists():
        pytest.skip("no snapshot saved yet (made by the first live run)")
    result = run(PROJECT / "data" / "sample_inventory.csv", tmp_path, offline=True)
    assert len(result.findings) > 0


def test_not_listed_finding_is_flagged_for_the_analyst():
    from vulntriage.matching import Aliases
    from vulntriage.models import NvdRecord, VersionRange
    from vulntriage.pipeline import build_finding

    asset = load_inventory(FIXTURES / "inventory.csv")[0]  # FortiOS 7.2.6
    kev = parse_kev(json.loads((SNAPSHOTS / "kev.json").read_text()))[0]
    nvd = {kev.cve_id: NvdRecord(cve_id=kev.cve_id, cvss_score=9.8, ranges=[
        VersionRange(cpe_vendor="fortinet", cpe_product="fortios", exact_version="6.0", update="beta")])}
    finding = build_finding(asset, kev, {kev.cve_id: (0.5, 0.9)}, nvd, Aliases())
    assert finding.version_status == "not_listed" and finding.needs_analyst_judgment
    assert finding.judgment_reason.startswith("7.2.6 is not among the versions NVD lists (6.0)")
