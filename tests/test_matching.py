"""Name matching with aliases, and the version-range decision."""

from datetime import date

import pytest

from vulntriage.matching import (Aliases, check_version, compare_versions, match_assets,
                                 matches_exact, normalize, version_tokens)
from vulntriage.models import Asset, KevEntry, NvdRecord, VersionRange

ALIASES = Aliases(vendors={"broadcom": "vmware"},
                  products={"microsoft exchange server": "exchange server",
                            "vmware vcenter": "vcenter server"})


def asset(vendor="Fortinet", product="FortiOS", version="7.2.6") -> Asset:
    return Asset(asset_id="A-1", asset_name="Test", vendor=vendor, product=product,
                 version=version, criticality=3, internet_facing=False,
                 environment="prod", owner_team="IT")


def kev(vendor: str, product: str) -> KevEntry:
    return KevEntry(cve_id="CVE-2099-0001", vendor=vendor, product=product, name="", date_added=date(2099, 1, 1),
                    short_description="", required_action="", due_date=None, ransomware_use=False)


def record(*ranges: VersionRange) -> NvdRecord:
    return NvdRecord(cve_id="CVE-2099-0001", ranges=list(ranges))


def fortios(**bounds) -> VersionRange:
    return VersionRange(cpe_vendor="fortinet", cpe_product="fortios", **bounds)


def test_normalize():
    assert normalize("  Microsoft Exchange-Server ") == "microsoft exchange server"
    assert normalize("Backup & Replication") == "backup replication"


def test_alias_matching():
    pairs = match_assets([asset("Microsoft", "Microsoft Exchange Server")],
                         [kev("Microsoft", "Exchange Server")], ALIASES)
    assert len(pairs) == 1


def test_vendor_alias_matching():
    pairs = match_assets([asset("VMware", "vCenter Server")], [kev("Broadcom", "VMware vCenter")], ALIASES)
    assert len(pairs) == 1


def test_same_vendor_other_product_does_not_match():
    assert match_assets([asset("Fortinet", "FortiOS")], [kev("Fortinet", "FortiWeb")], ALIASES) == []


@pytest.mark.parametrize("version, bounds, expected", [
    ("7.2.6", {"start_including": "7.2.0", "end_excluding": "7.2.7"}, "affected"),  # inside
    ("7.4.4", {"start_including": "7.2.0", "end_excluding": "7.2.7"}, "not_affected"),  # above
    ("7.0.9", {"start_including": "7.2.0", "end_excluding": "7.2.7"}, "not_affected"),  # below
    ("7.2.7", {"end_excluding": "7.2.7"}, "not_affected"),  # boundary: excluded end
    ("7.2.7", {"end_including": "7.2.7"}, "affected"),  # boundary: included end
    ("7.2.0", {"start_including": "7.2.0", "end_excluding": "7.2.7"}, "affected"),  # included start
    ("7.2.0", {"start_excluding": "7.2.0", "end_excluding": "7.2.7"}, "not_affected"),  # excluded start
    ("7.2.10", {"end_excluding": "7.2.9"}, "not_affected"),  # compared as numbers, not text
    ("1.0", {}, "affected"),  # no bounds at all: NVD marks every version vulnerable
])
def test_version_ranges(version, bounds, expected):
    status, _ = check_version(asset(version=version), record(fortios(**bounds)), ALIASES)
    assert status == expected


def exact(version: str, update: str | None = None, product: str = "fortios") -> VersionRange:
    return VersionRange(cpe_vendor="x", cpe_product=product, exact_version=version, update=update)


# --- tolerant version reading ---

def test_version_tokens():
    assert version_tokens("22.7R2.3") == [22, 7, "r", 2, 3]
    assert version_tokens("14.1-47.46") == [14, 1, 47, 46]


@pytest.mark.parametrize("a, b, expected", [
    ("7.2.10", "7.2.9", 1),  # standard versions: compared by Python's rules
    ("8.0", "8.0.0", 0),  # standard rules treat these as equal
    ("14.1-47.46", "14.1-12.35", 1),  # numbers only: compared token by token
    ("14.1-47.46", "14.1", 1),
    ("22.7R2.3", "22.7r2.3", 0),  # identical tokens are equal
    ("22.7R2.3", "22.7", None),  # one is the other plus more parts with letters: undecided
    ("22.7R2.3", "22.7R2.4", -1),  # same letters: the first numbers that differ decide
    ("22.7R1.2", "22.7R2", -1),
    ("7.2.6 build 1575", "7.2.7", -1),  # the difference comes before any letter
    ("9.0.98", "9.0.0.M1", 1),
    ("10.2.1.7-50sv", "10.2.1.6-37sv", 1),
    ("9.0.0", "9.0.0.M1", None),  # is a milestone before or after the release? we do not guess
    ("1.0.2k", "1.0.2u", None),  # letters are never put in an order
    ("12.2(33)SXI4", "12.2(55)SE", None),  # different Cisco trains: no order
])
def test_compare_versions(a, b, expected):
    assert compare_versions(a, b) == expected


@pytest.mark.parametrize("version, base", [
    ("1.0.2a", "1.0.2"), ("1.0.2b", "1.0.2"), ("1.0.2c", "1.0.2"), ("8.0b", "8.0"), ("5.4.0rc1", "5.4.0"),
])
def test_a_letter_suffix_is_never_read_as_a_pre_release(version, base):
    """Python's standard rules would call 1.0.2a an alpha, BEFORE 1.0.2. Vendors such as
    OpenSSL use letters for patch releases AFTER it, so the answer must be 'cannot tell'."""
    assert compare_versions(version, base) is None


def test_letter_patch_release_is_never_silently_not_affected():
    """Found by the evaluation set (cases V52 and V53): 1.0.2a with a range that starts at
    1.0.2 was called not_affected. It must be unknown, so an analyst looks."""
    status, _ = check_version(asset(version="1.0.2a"),
                              record(fortios(start_including="1.0.2", end_excluding="1.0.2u")), ALIASES)
    assert status == "unknown"


# --- exact NVD versions, with and without an update field ---

def test_exact_with_update_identical_tokens_is_inside():
    assert matches_exact("22.7R2.3", exact("22.7", "r2.3")) is True


def test_exact_with_update_same_base_is_undecided():
    assert matches_exact("7.0.3", exact("7.0", "update1")) is None
    assert matches_exact("7.0", exact("7.0", "update1")) is None


def test_exact_with_update_other_version_is_outside():
    assert matches_exact("8.0.2", exact("6.5", "a")) is False


def test_exact_without_update():
    assert matches_exact("8.0", exact("8.0")) is True
    assert matches_exact("8.1", exact("8.0")) is False


# --- the four statuses ---

def test_status_affected_via_range_with_dashed_version():
    r = VersionRange(cpe_vendor="fortinet", cpe_product="fortios", start_including="14.1", end_excluding="14.1-8.50")
    status, _ = check_version(asset(version="14.1-4.42"), record(r), ALIASES)
    assert status == "affected"


def test_status_unknown_when_letters_block_the_comparison():
    status, detail = check_version(asset(version="22.7R2.3"), record(fortios(end_excluding="22.7")), ALIASES)
    assert status == "unknown" and "could not be compared" in detail


def test_status_unknown_for_unparseable_range_bound():
    status, _ = check_version(asset(version="7.2.6"), record(fortios(end_excluding="7.2.6-hotfix")), ALIASES)
    assert status == "unknown"


def test_status_not_affected_when_ranges_and_exact_versions_are_mixed():
    """NVD gave a range plus single versions: outside all of them is a firm 'not affected'."""
    status, detail = check_version(asset(version="7.4.4"),
                                   record(fortios(start_including="7.2.0", end_excluding="7.2.7"), exact("7.4.0")),
                                   ALIASES)
    assert status == "not_affected" and "outside all 2" in detail


def test_status_not_listed_when_only_other_exact_versions():
    status, detail = check_version(asset(version="8.0.2"),
                                   record(exact("6.5", "a"), exact("6.7", "b"), exact("7.0")), ALIASES)
    assert status == "not_listed"
    assert detail.startswith("8.0.2 is not among the versions NVD lists (6.5, 6.7, 7.0)")


def test_status_not_affected_needs_ranges_only():
    status, _ = check_version(asset(version="7.4.4"), record(fortios(end_excluding="7.2.7")), ALIASES)
    assert status == "not_affected"


def test_ranges_for_other_products_are_ignored():
    other = VersionRange(cpe_vendor="fortinet", cpe_product="fortiproxy", end_excluding="9.0")
    status, detail = check_version(asset(version="7.2.6"), record(other), ALIASES)
    assert status == "unknown" and "no versions" in detail


def test_missing_nvd_record_is_unknown():
    assert check_version(asset(), None, ALIASES)[0] == "unknown"


# --- numbering-style guard ---

def test_exchange_like_build_numbers_stay_unknown():
    lines = [exact(year, "cumulative_update_13", "exchange_server") for year in ("2013", "2016", "2019")]
    status, detail = check_version(asset("Microsoft", "Exchange Server", "15.2.1258.12"), record(*lines), ALIASES)
    assert status == "unknown"
    assert "different version numbering" in detail and "2013, 2016, 2019" in detail


def test_newer_version_in_same_style_is_still_not_affected():
    lines = [fortios(end_excluding="115.0"), fortios(start_including="120.0", end_excluding="128.0")]
    assert check_version(asset(version="133.0"), record(*lines), ALIASES)[0] == "not_affected"
