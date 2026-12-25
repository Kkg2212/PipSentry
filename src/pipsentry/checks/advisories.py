"""Known vulnerabilities and malware, from PyPI's advisory list and OSV.

One problem often has several records (GHSA, PYSEC, CVE). They are merged by alias. A
withdrawn record is ignored. A fix is only named if PyPI has that version, it can be
installed here, and none of the merged records says it is affected.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pipsentry.models import Finding

_ORDER = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SHOWN = {1: "low", 2: "moderate", 3: "high", 4: "critical"}


def _ids(values: Iterable) -> set[str]:
    return {
        s
        for s in values
        if isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9][-a-zA-Z0-9_.+!]{0,99}", s)
    }


def cvss3(vector: str) -> float | None:
    """The CVSS 3.x base score, by the formula of the specification, section 7.1."""
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    if not parts.get("CVSS", "").startswith("3."):
        return None
    changed = parts.get("S") == "C"
    try:
        impact = {"H": 0.56, "L": 0.22, "N": 0}
        c, i, a = (impact[parts[k]] for k in "CIA")
        reach = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        effort = {"L": 0.77, "H": 0.44}[parts["AC"]]
        rights = {
            "N": 0.85,
            "L": 0.68 if changed else 0.62,
            "H": 0.5 if changed else 0.27,
        }[parts["PR"]]
        user = {"N": 0.85, "R": 0.62}[parts["UI"]]
    except KeyError:
        return None
    base = 1 - (1 - c) * (1 - i) * (1 - a)
    if changed:
        effect = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15
    else:
        effect = 6.42 * base
    if effect <= 0:
        return 0.0
    total = effect + 8.22 * reach * effort * rights * user
    total = min(total * (1.08 if changed else 1), 10)
    # The specification rounds up to one decimal, avoiding float artefacts.
    return math.ceil(round(total * 100_000) / 10_000) / 10


def _rating(record: dict) -> tuple[int, bool]:
    """(rank, whether a reviewer assigned it). Rank 0 is unknown."""
    label = (record.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.upper() in _ORDER:
        return _ORDER[label.upper()], True
    scores = [
        score
        for item in record.get("severity") or []
        if isinstance(item, dict) and isinstance(item.get("score"), str)
        if (score := cvss3(item["score"])) is not None
    ]
    if not scores:
        return 0, False
    top = max(scores)
    return 4 if top >= 9 else 3 if top >= 7 else 2 if top >= 4 else 1, False


def _version(text: object) -> Version | None:
    try:
        return Version(text) if isinstance(text, str) else None
    except InvalidVersion:
        return None


def affects(record: dict, name: str, version: Version) -> bool:
    """Whether an OSV record covers this version (OSV schema, "Evaluation")."""
    for item in record.get("affected") or []:
        package = item.get("package") or {}
        if package.get("ecosystem") != "PyPI":
            continue
        if canonicalize_name(str(package.get("name", ""))) != canonicalize_name(name):
            continue
        if any(_version(v) == version for v in item.get("versions") or []):
            return True
        for span in item.get("ranges") or []:
            if span.get("type") != "ECOSYSTEM":
                continue
            inside = False
            steps = []
            for event in span.get("events") or []:
                for kind, text in event.items():
                    at = Version("0.dev0") if text == "0" else _version(text)
                    if at is not None:
                        # At one version, a fix comes before a new introduction.
                        steps.append((at, kind == "introduced", kind))
            for at, _, kind in sorted(steps):
                if kind == "introduced" and version >= at:
                    inside = True
                elif (
                    kind == "fixed"
                    and version >= at
                    or kind == "last_affected"
                    and version > at
                ):
                    inside = False
            if inside:
                return True
    return False


def _fixes(record: dict) -> set[str]:
    return _ids(
        event.get("fixed")
        for item in record.get("affected") or []
        for span in item.get("ranges") or []
        if span.get("type") == "ECOSYSTEM"
        for event in span.get("events") or []
    )


@dataclass
class Advisory:
    """Every record about one problem."""

    ids: set[str] = field(default_factory=set)
    reported_fixes: set[str] = field(default_factory=set)
    records: list[dict] = field(default_factory=list)

    @property
    def malware(self) -> bool:
        return any(i.startswith("MAL-") for i in self.ids)

    def rating(self) -> int:
        """A reviewer's rating wins over one calculated from a CVSS vector."""
        ratings = [_rating(r) for r in self.records]
        reviewed = [rank for rank, assigned in ratings if assigned]
        return max(reviewed or [rank for rank, _ in ratings], default=0)

    def affects(self, name: str, version: Version) -> bool:
        return any(affects(r, name, version) for r in self.records)

    def fix(self, name: str, current: Version, available: Iterable[Version]) -> str:
        """The first installable release after ``current`` that no record covers."""
        known = [v for v in map(_version, self.reported_fixes) if v is not None]
        for version in sorted(available):
            if (
                version > current
                and any(version >= v for v in known)
                and not self.affects(name, version)
            ):
                return str(version)
        return ""

    def names(self) -> str:
        """GHSA first, because its page has the most detail, then CVE and PYSEC."""
        order = ("MAL-", "GHSA-", "CVE-", "PYSEC-")
        rank = {p: n for n, p in enumerate(order)}
        ids = sorted(self.ids, key=lambda i: (rank.get(i.split("-")[0] + "-", 9), i))
        return ", ".join(ids[:6])


def merge(pypi: Iterable[dict], osv: Iterable[dict]) -> tuple[list[Advisory], bool]:
    """Group records that share an identifier. The flag reports malformed ones."""
    groups: list[Advisory] = []
    seen: dict[str, Advisory] = {}
    malformed = False
    for entry, detailed in [*((e, False) for e in pypi), *((e, True) for e in osv)]:
        withdrawn = entry.get("withdrawn")
        if withdrawn:
            malformed |= not isinstance(withdrawn, str)
            continue
        aliases = entry.get("aliases") or []
        fixes = entry.get("fixed_in") or []
        if not isinstance(aliases, list) or not isinstance(fixes, list):
            malformed = True
            aliases, fixes = [], []
        ids = _ids([entry.get("id"), *aliases])
        if not ids:
            malformed = True
            continue
        group = Advisory(ids, _ids(fixes) | (_fixes(entry) if detailed else set()))
        if detailed:
            group.records.append(entry)
        for other in {id(g): g for i in ids if (g := seen.get(i))}.values():
            group.ids |= other.ids
            group.reported_fixes |= other.reported_fixes
            group.records = other.records + group.records
            groups.remove(other)
        groups.append(group)
        seen.update(dict.fromkeys(group.ids, group))
    return groups, malformed


def advisories(
    release: dict,
    osv: list[dict] | None = None,
    available: Iterable[Version] = (),
) -> list[Finding]:
    """Findings for the selected release. Contains no free text from either source."""
    version = release["info"].get("version")
    entries = release.get("vulnerabilities")
    if entries is None or not version:
        return [
            Finding(
                "incomplete",
                "No PyPI advisory coverage was returned for the selected release.",
            )
        ]
    groups, malformed = merge(entries, osv or [])
    name = str(release["info"].get("name") or "")
    available = list(available)
    findings = []
    for group in groups:
        if group.malware:
            findings.append(
                Finding(
                    "known_malware",
                    f"Reported as malware for {version} — {group.names()}",
                )
            )
            continue
        rank = group.rating()
        reason = f"Advisory for {version} — {group.names()}. "
        reason += f"Severity: {_SHOWN.get(rank, 'not rated')}."
        if fix := group.fix(name, Version(version), available):
            reason += f" Fixed in {fix}, which can be installed here."
        elif group.reported_fixes:
            reason += (
                f" Reported fixes in {', '.join(sorted(group.reported_fixes)[:6])}."
            )
        else:
            reason += " No fix is known."
        # Without a rating, assume the worst.
        severity = "medium" if rank in (1, 2) else "high"
        findings.append(Finding("known_vulnerability", reason, severity=severity))
    if malformed:
        findings.append(Finding("incomplete", "Advisory details were incomplete."))
    return findings


def fixed_by(
    osv: list[dict], name: str, version: Version, previous: Version
) -> list[str]:
    """Problems of ``previous`` that ``version`` no longer has."""
    return [
        group.names()
        for group in merge([], osv)[0]
        if group.affects(name, previous) and not group.affects(name, version)
    ]
