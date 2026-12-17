"""Shared test helpers. Tests never touch the network: they use tests/fixtures/."""

import json
from datetime import date
from pathlib import Path

import pytest

from vulntriage.feeds import http
from vulntriage.models import Asset, Finding, KevEntry

FIXTURES = Path(__file__).parent / "fixtures"
SNAPSHOTS = FIXTURES / "snapshots"


def load_fixture(name: str) -> dict:
    return json.loads((SNAPSHOTS / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Make any accidental real HTTP call fail loudly."""
    def blocked(*args, **kwargs):
        raise AssertionError("tests must not use the network")
    monkeypatch.setattr(http.requests, "get", blocked)


@pytest.fixture(autouse=True)
def no_real_model(monkeypatch, tmp_path):
    """No test may build a real Anthropic client or find a real API key."""
    import anthropic

    def blocked(*args, **kwargs):
        raise AssertionError("tests must not create a real Anthropic client")
    monkeypatch.setattr(anthropic, "Anthropic", blocked)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("VULNTRIAGE_MODEL", raising=False)
    monkeypatch.setenv("VULNTRIAGE_KEY_FILE", str(tmp_path / "no-such-file"))


def make_finding(**changes) -> Finding:
    """A complete finding with simple numbers; override any field with keyword arguments."""
    asset = Asset(asset_id="A-1", asset_name="Test", vendor="Fortinet", product="FortiOS",
                  version="7.2.6", criticality=changes.pop("criticality", 5),
                  internet_facing=changes.pop("internet_facing", True),
                  environment="prod", owner_team="Network")
    kev = KevEntry(cve_id="CVE-2099-0001", vendor="Fortinet", product="FortiOS", name="Test",
                   date_added=date(2099, 1, 1), short_description="", required_action="",
                   due_date=changes.pop("due_date", date(2099, 1, 22)),
                   ransomware_use=changes.pop("ransomware_use", True))
    values = {"asset": asset, "kev": kev, "epss": 0.5, "cvss_score": 10.0,
              "version_status": "affected"}
    values.update(changes)
    return Finding(**values)
