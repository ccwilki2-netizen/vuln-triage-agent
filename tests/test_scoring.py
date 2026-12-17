"""The transparent risk score: each part, the cap, the bands and suppression."""

from datetime import date

import pytest
from conftest import make_finding

from vulntriage import scoring


def test_each_score_part():
    finding = make_finding(epss=0.5, cvss_score=8.0, criticality=3, internet_facing=True)
    assert scoring.score_breakdown(finding) == {
        "kev": 30, "ransomware": 10, "epss": 10.0, "severity": 12.0, "criticality": 7.5, "exposure": 10,
    }


def test_missing_data_and_low_values_add_nothing():
    finding = make_finding(epss=None, cvss_score=None, criticality=1, internet_facing=False,
                           ransomware_use=False)
    breakdown = scoring.score_breakdown(finding)
    assert breakdown == {"kev": 30, "ransomware": 0, "epss": 0, "severity": 0, "criticality": 0, "exposure": 0}


def test_maximum_is_100_and_score_is_capped(monkeypatch):
    finding = scoring.apply_score(make_finding(epss=1.0, cvss_score=10.0))
    assert finding.score == 100
    monkeypatch.setitem(scoring.WEIGHTS, "kev", 90)  # weights changed so the parts add up to 160
    assert scoring.apply_score(make_finding(epss=1.0, cvss_score=10.0)).score == 100


@pytest.mark.parametrize("score, band", [(100, "P1"), (75, "P1"), (74.9, "P2"), (55, "P2"),
                                         (54.9, "P3"), (30, "P3")])
def test_bands(score, band):
    assert scoring.band_for(score) == band


def test_not_affected_is_suppressed_with_score_zero():
    finding = scoring.apply_score(make_finding(version_status="not_affected"))
    assert finding.suppressed and finding.score == 0 and finding.band == "suppressed"
    assert finding.score_breakdown["kev"] == 30  # the parts stay visible


def test_unknown_version_keeps_its_score():
    finding = scoring.apply_score(make_finding(version_status="unknown", epss=0.5, cvss_score=8.0,
                                               criticality=3))
    assert not finding.suppressed and finding.score == 79.5 and finding.band == "P1"


def test_overdue_is_information_only():
    on_time = scoring.apply_score(make_finding(due_date=date(2099, 1, 22)), today=date(2099, 1, 1))
    late = scoring.apply_score(make_finding(due_date=date(2098, 1, 22)), today=date(2099, 1, 1))
    assert not on_time.overdue and late.overdue
    assert on_time.score == late.score


def test_not_listed_gets_review_band_and_keeps_its_score():
    finding = scoring.apply_score(make_finding(version_status="not_listed", epss=1.0, cvss_score=10.0))
    assert finding.band == "REVIEW" and finding.score == 100 and not finding.suppressed


def test_report_order_is_p1_p2_p3_review_suppressed():
    from vulntriage.pipeline import _sort_key

    findings = [
        scoring.apply_score(make_finding(version_status="not_affected")),  # suppressed
        scoring.apply_score(make_finding(version_status="not_listed")),  # REVIEW, high score
        scoring.apply_score(make_finding(epss=0, cvss_score=0, criticality=1, internet_facing=False)),  # P3
        scoring.apply_score(make_finding(epss=0, cvss_score=0)),  # P2 (65)
        scoring.apply_score(make_finding()),  # P1
    ]
    assert [f.band for f in sorted(findings, key=_sort_key)] == ["P1", "P2", "P3", "REVIEW", "suppressed"]
