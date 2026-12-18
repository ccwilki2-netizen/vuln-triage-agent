"""Decide which KEV vulnerabilities apply to which assets.

Step 1, name matching: an asset matches a KEV entry when the vendor names and
the product names are the same after normalizing them (lower case, punctuation
removed) and applying the alias table in data/aliases.json.

Step 2, version check: NVD lists the vulnerable versions of each product. We
compare the asset's version against them and give one of four answers:
"affected", "not_affected" (outside every listed range), "not_listed" (NVD
names specific versions and this is not one of them) or "unknown". We never
guess: if the data cannot settle it, the answer is "unknown" and a human
analyst has to look.
"""

import json
import re
import unicodedata
from pathlib import Path

from packaging.version import Version

from vulntriage.models import Asset, KevEntry, NvdRecord, VersionRange

DEFAULT_ALIASES = Path(__file__).resolve().parents[2] / "data" / "aliases.json"
PLAIN_VERSION = re.compile(r"v?\d+(\.\d+)*")  # 7.2.6, 2023.0.1, v8.0: numbers and dots only


# ---------- Step 1: name matching ----------

def normalize(name: str) -> str:
    """'Microsoft Exchange-Server ' -> 'microsoft exchange server'.

    Accents are dropped first ('Dassault Systèmes' -> 'dassault systemes'), so a name
    typed without them still matches.
    """
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    plain = re.sub(r"[^a-z0-9]+", " ", plain.lower())
    return " ".join(plain.split())


class Aliases:
    """Looks up the one standard name for vendors and products."""

    def __init__(self, vendors: dict[str, str] | None = None, products: dict[str, str] | None = None):
        self.vendors = vendors or {}
        self.products = products or {}

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_ALIASES) -> "Aliases":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data.get("vendors", {}), data.get("products", {}))

    def vendor(self, name: str) -> str:
        key = normalize(name)
        return self.vendors.get(key, key)

    def product(self, name: str) -> str:
        key = normalize(name)
        return self.products.get(key, key)


def match_assets(
    assets: list[Asset], kev_entries: list[KevEntry], aliases: Aliases
) -> list[tuple[Asset, KevEntry]]:
    """Return every (asset, KEV entry) pair whose vendor and product names match."""
    # Index KEV by (vendor, product) once, so each asset is a quick lookup.
    kev_index: dict[tuple[str, str], list[KevEntry]] = {}
    for entry in kev_entries:
        key = (aliases.vendor(entry.vendor), aliases.product(entry.product))
        kev_index.setdefault(key, []).append(entry)

    pairs = []
    for asset in assets:
        key = (aliases.vendor(asset.vendor), aliases.product(asset.product))
        for entry in kev_index.get(key, []):
            pairs.append((asset, entry))
    return pairs


def assets_without_match(assets: list[Asset], kev_entries: list[KevEntry],
                         pairs: list[tuple[Asset, KevEntry]], aliases: Aliases) -> list[dict]:
    """The assets that matched no KEV entry, with the product names KEV has for the same vendor.

    Name matching is exact: an inventory that says "IOS XE" does not match KEV's
    "IOS and IOS XE Software". Showing KEV's own names for the vendor lets an analyst
    spot such a difference and add an alias. An empty list means KEV has nothing for
    that vendor, so "no match" is probably the right answer.
    """
    matched = {asset.asset_id for asset, _ in pairs}
    kev_products: dict[str, set[str]] = {}
    for entry in kev_entries:
        kev_products.setdefault(aliases.vendor(entry.vendor), set()).add(entry.product)
    return [{"asset_id": a.asset_id, "asset_name": a.asset_name, "vendor": a.vendor,
             "product": a.product, "owner_team": a.owner_team,
             "kev_products_for_vendor": sorted(kev_products.get(aliases.vendor(a.vendor), []))}
            for a in assets if a.asset_id not in matched]


# ---------- Step 2: version check ----------

def version_tokens(text: str) -> list[int | str]:
    """Split a version into numbers and letter groups, dropping separators.

    '22.7R2.3' -> [22, 7, 'r', 2, 3]    '14.1-47.46' -> [14, 1, 47, 46]
    """
    parts = re.findall(r"[0-9]+|[a-z]+", text.lower())
    return [int(part) if part.isdigit() else part for part in parts]


def _parse(text: str) -> Version | None:
    """Turn '7.2.6' into a standard Version. Only plain dotted numbers qualify.

    A version with letters ('1.0.2a', '8.0b', '5.4.0rc1') returns None and is left to
    the token rules in compare_versions. The standard rules would read a trailing
    'a' as "alpha, so BEFORE 1.0.2", while vendors such as OpenSSL and VMware use
    letters for patch releases that come AFTER the base version. Guessing wrong
    there would hide a vulnerable asset, so we do not guess.
    """
    text = text.strip()
    return Version(text) if PLAIN_VERSION.fullmatch(text) else None


def _three_way(a, b) -> int:
    """-1 if a < b, 0 if equal, 1 if a > b."""
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def compare_versions(a: str, b: str) -> int | None:
    """Return -1 if a < b, 0 if equal, 1 if a > b, or None when we cannot tell.

    Plain dotted numbers (7.2.6 vs 7.2.10): Python's standard version rules.
    Anything else is split into tokens (numbers and letter groups), then:
    - identical token lists are equal;
    - numbers-only lists are compared number by number (14.1-47.46 vs 14.1-47.48);
    - letters are never put in an order. If both versions have letters and the
      letters differ (1.0.2k vs 1.0.2u, Cisco trains SXI vs SE), we cannot tell;
    - otherwise we walk both lists from the left: at the first place they differ,
      two numbers decide (22.7R2.3 vs 22.7R2.4, '7.2.6 build 1575' vs 7.2.7).
      A letter at that place, or one version just being the other plus more parts
      (9.0.0 vs 9.0.0.M1, 1.0.2 vs 1.0.2a), means we cannot tell.
    """
    version_a, version_b = _parse(a), _parse(b)
    if version_a is not None and version_b is not None:
        return _three_way(version_a, version_b)

    tokens_a, tokens_b = version_tokens(a), version_tokens(b)
    if tokens_a == tokens_b:
        return 0
    if all(isinstance(t, int) for t in tokens_a + tokens_b):
        return _three_way(tokens_a, tokens_b)

    letters_a = [t for t in tokens_a if isinstance(t, str)]
    letters_b = [t for t in tokens_b if isinstance(t, str)]
    if letters_a and letters_b and letters_a != letters_b:
        return None
    for token_a, token_b in zip(tokens_a, tokens_b):
        if token_a == token_b:
            continue
        if isinstance(token_a, int) and isinstance(token_b, int):
            return _three_way(token_a, token_b)
        return None
    return None


def describe_range(r: VersionRange) -> str:
    """Write an NVD line in plain words, e.g. '7.2.0 <= v < 7.2.7'."""
    if r.exact_version is not None:
        return f"exactly {r.exact_version}" + (f" ({r.update})" if r.update else "")
    lower = (f"{r.start_including} <= " if r.start_including else
             f"{r.start_excluding} < " if r.start_excluding else "")
    upper = (f" <= {r.end_including}" if r.end_including else
             f" < {r.end_excluding}" if r.end_excluding else "")
    if not lower and not upper:
        return "all versions"
    return f"{lower}v{upper}"


def matches_exact(version: str, r: VersionRange) -> bool | None:
    """Is `version` the exact version this NVD line names? None = cannot tell."""
    if r.update is None:
        return compare_versions(version, r.exact_version) == 0

    asset_tokens = version_tokens(version)
    if version_tokens(r.exact_version + r.update) == asset_tokens:
        return True  # e.g. NVD "22.7" + "r2.3" and asset "22.7R2.3"
    base = version_tokens(r.exact_version)
    if asset_tokens[: len(base)] == base:
        return None  # e.g. NVD "7.0" + "update1" vs asset "7.0.3": update names are not build numbers
    return False


def version_in_range(version: str, r: VersionRange) -> bool | None:
    """True if `version` is on this NVD line, False if not, None if we cannot tell."""
    if r.exact_version is not None:
        return matches_exact(version, r)

    # (bound, which results of compare_versions(version, bound) put us OUTSIDE the range)
    checks = [(r.start_including, (-1,)), (r.start_excluding, (-1, 0)),
              (r.end_including, (1,)), (r.end_excluding, (1, 0))]
    undecided = False
    for bound, outside in checks:
        if bound is None:
            continue
        result = compare_versions(version, bound)
        if result is None:
            undecided = True
        elif result in outside:
            return False  # outside one bound is enough to be outside the range
    return None if undecided else True


def _first_number(text: str | None) -> int | None:
    numbers = [t for t in version_tokens(text or "") if isinstance(t, int)]
    return numbers[0] if numbers else None


def numbering_differs(version: str, ranges: list[VersionRange]) -> list[int] | None:
    """Guard against comparing different numbering styles (e.g. build 15.x vs year 2019).

    Returns the NVD first numbers when the asset's first number is more than 10
    times bigger than the largest of them, or less than a tenth of the smallest.
    """
    asset_number = _first_number(version)
    nvd_numbers = set()
    for r in ranges:
        for text in (r.exact_version, r.start_including, r.start_excluding,
                     r.end_including, r.end_excluding):
            number = _first_number(text)
            if number is not None:
                nvd_numbers.add(number)
    if asset_number is None or not nvd_numbers:
        return None
    if asset_number > 10 * max(nvd_numbers) or asset_number < min(nvd_numbers) / 10:
        return sorted(nvd_numbers)
    return None


def check_version(asset: Asset, record: NvdRecord | None, aliases: Aliases) -> tuple[str, str]:
    """Return (version_status, plain-English detail) for one asset and one CVE."""
    if record is None:
        return "unknown", "NVD data for this CVE is not available"

    product = aliases.product(asset.product)
    ranges = [r for r in record.ranges if aliases.product(r.cpe_product) == product]
    if not ranges:
        return "unknown", f"NVD lists no versions for product '{asset.product}'"
    if not version_tokens(asset.version):
        return "unknown", f"version '{asset.version}' has no numbers to compare"

    undecided = []
    for r in ranges:
        result = version_in_range(asset.version, r)
        if result is True:
            return "affected", f"{asset.version} is on NVD line: {describe_range(r)}"
        if result is None:
            undecided.append(describe_range(r))
    if undecided:
        return "unknown", f"{asset.version} could not be compared with: {'; '.join(undecided[:3])}"

    other_numbers = numbering_differs(asset.version, ranges)
    if other_numbers:
        shown = ", ".join(str(n) for n in other_numbers[:5])
        return "unknown", (f"the inventory and NVD use different version numbering for this product "
                           f"({asset.version} vs {shown}); an analyst must map them")

    # When NVD describes the vulnerable versions with at least one range, being outside
    # every line is a firm "not affected". When NVD only names specific versions one by
    # one, that list may be incomplete, so we say "not listed" and ask an analyst.
    exact = [r.exact_version for r in ranges if r.exact_version is not None]
    has_range_line = len(exact) < len(ranges)
    if has_range_line:
        return "not_affected", f"{asset.version} is outside all {len(ranges)} NVD ranges and listed versions"
    listed = ", ".join(list(dict.fromkeys(exact))[:5])  # distinct, in NVD order
    return "not_listed", (f"{asset.version} is not among the versions NVD lists ({listed}); "
                          f"likely not affected, confirm with the vendor advisory")
