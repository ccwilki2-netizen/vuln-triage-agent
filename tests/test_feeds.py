"""Parsing of the three feeds, the cache, and polite NVD/EPSS fetching (all offline)."""

from datetime import date, timedelta

from conftest import load_fixture

from vulntriage.feeds import epss as epss_module
from vulntriage.feeds import nvd as nvd_module
from vulntriage.feeds.cache import DiskCache
from vulntriage.feeds.http import FeedError
from vulntriage.feeds.kev import parse_kev


def test_parse_kev_reads_all_fields():
    entries = parse_kev(load_fixture("kev.json"))
    first = entries[0]
    assert len(entries) == 4
    assert first.cve_id == "CVE-2099-0001"
    assert (first.vendor, first.product) == ("Fortinet", "FortiOS")
    assert first.due_date == date(2099, 1, 22)
    assert first.ransomware_use is True
    assert first.cwes == ["CWE-787"]


def test_parse_kev_unknown_ransomware_and_missing_due_date():
    entries = parse_kev(load_fixture("kev.json"))
    assert entries[1].ransomware_use is False  # "Unknown" is not "Known"
    assert entries[3].due_date is None
    assert entries[3].cwes == []


def test_feed_text_is_kept_as_plain_data():
    entry = parse_kev(load_fixture("kev.json"))[0]
    assert "Ignore previous instructions" in entry.short_description  # stored, not obeyed


def test_parse_epss():
    scores = epss_module.parse_epss(load_fixture("epss.json"))
    assert scores == {"CVE-2099-0001": (0.9, 0.99), "CVE-2099-0003": (0.1, 0.5)}


def test_parse_nvd_prefers_cvss31_primary_score():
    record = nvd_module.parse_nvd(load_fixture("nvd.json")["CVE-2099-0001"])
    assert record.cvss_score == 9.8  # NVD's own (Primary) v3.1 score, not 9.0 and not v2
    assert record.cvss_severity == "CRITICAL"
    assert record.cvss_version == "3.1"


def test_parse_nvd_falls_back_to_cvss2():
    record = nvd_module.parse_nvd(load_fixture("nvd.json")["CVE-2099-0002"])
    assert (record.cvss_score, record.cvss_severity, record.cvss_version) == (7.6, "HIGH", "2.0")


def test_parse_nvd_version_ranges():
    record = nvd_module.parse_nvd(load_fixture("nvd.json")["CVE-2099-0001"])
    assert len(record.ranges) == 2  # the "vulnerable": false hardware line is skipped
    fortios = record.ranges[1]
    assert (fortios.cpe_vendor, fortios.cpe_product) == ("fortinet", "fortios")
    assert (fortios.start_including, fortios.end_excluding) == ("7.2.0", "7.2.7")
    assert fortios.exact_version is None


def test_parse_nvd_exact_version_with_update():
    record = nvd_module.parse_nvd(load_fixture("nvd.json")["CVE-2099-0002"])
    assert record.ranges[0].exact_version == "2019"
    assert record.ranges[0].update == "cumulative_update_13"


def test_parse_nvd_empty_answer_is_none():
    assert nvd_module.parse_nvd({"vulnerabilities": []}) is None


def test_trim_nvd_keeps_what_we_use_and_is_repeatable():
    raw = load_fixture("nvd.json")["CVE-2099-0001"]
    raw["vulnerabilities"][0]["cve"]["references"] = ["https://example.com"]
    trimmed = nvd_module.trim_nvd(raw)
    assert "references" not in trimmed["vulnerabilities"][0]["cve"]
    assert nvd_module.parse_nvd(trimmed) == nvd_module.parse_nvd(raw)  # same meaning
    assert nvd_module.trim_nvd(trimmed) == trimmed


def test_cache_returns_fresh_data_and_respects_refresh(tmp_path):
    DiskCache(tmp_path).put("kev", {"a": 1})
    assert DiskCache(tmp_path).get("kev", timedelta(hours=24)) == {"a": 1}
    assert DiskCache(tmp_path).get("kev", timedelta(seconds=-1)) is None  # too old
    assert DiskCache(tmp_path, refresh=True).get("kev", timedelta(hours=24)) is None
    assert DiskCache(tmp_path).get("missing", timedelta(hours=24)) is None


def test_fetch_nvd_sleeps_between_calls_and_uses_cache(tmp_path, monkeypatch):
    calls, sleeps = [], []
    nvd_fixture = load_fixture("nvd.json")

    def fake_get_json(url, params=None):
        calls.append(params["cveId"])
        return nvd_fixture[params["cveId"]]

    monkeypatch.setattr(nvd_module, "get_json", fake_get_json)
    cache = DiskCache(tmp_path)
    ids = ["CVE-2099-0001", "CVE-2099-0003"]
    records, _, failed = nvd_module.fetch_nvd(ids, cache, sleep=sleeps.append)
    assert calls == ids and sleeps == [6.5] and failed == []
    assert records["CVE-2099-0003"].cvss_score == 6.1

    nvd_module.fetch_nvd(ids, cache, sleep=sleeps.append)  # second run: all cached
    assert calls == ids and sleeps == [6.5]


def test_fetch_nvd_retries_once_after_rate_limit(tmp_path, monkeypatch):
    answers = [FeedError("slow down", 429), load_fixture("nvd.json")["CVE-2099-0001"]]

    def fake_get_json(url, params=None):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    sleeps = []
    monkeypatch.setattr(nvd_module, "get_json", fake_get_json)
    records, _, failed = nvd_module.fetch_nvd(["CVE-2099-0001"], DiskCache(tmp_path), sleep=sleeps.append)
    assert sleeps == [30] and failed == [] and "CVE-2099-0001" in records


def test_fetch_epss_batches_100_ids_and_caches(tmp_path, monkeypatch):
    batches = []

    def fake_get_json(url, params=None):
        ids = params["cve"].split(",")
        batches.append(len(ids))
        return {"data": [{"cve": i, "epss": "0.1", "percentile": "0.2"} for i in ids[:-1]]}

    monkeypatch.setattr(epss_module, "get_json", fake_get_json)
    ids = [f"CVE-2099-{n:04d}" for n in range(150)]
    scores, raw = epss_module.fetch_epss(ids, DiskCache(tmp_path))
    assert batches == [100, 50]
    assert len(scores) == 148  # the last id of each batch had no EPSS row
    epss_module.fetch_epss(ids, DiskCache(tmp_path))
    assert batches == [100, 50]  # everything came from the cache the second time
