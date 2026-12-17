"""Select exactly the requested PyPI release and check its security metadata."""

import re

from packaging.specifiers import SpecifierSet
from packaging.version import Version

from pipsentry.models import Finding, Target
from pipsentry.pypi_client import PyPIClient, PyPIError


def _pinned(spec: SpecifierSet) -> bool:
    return any(
        s.operator in {"==", "==="} and not s.version.endswith(".*") for s in spec
    )


def _select(project: dict, spec: SpecifierSet) -> str | None:
    """Select by version order. Allow a yanked release only for a pin."""
    pinned = _pinned(spec)
    available = {}
    for raw, files in project.get("releases", {}).items():
        if not files or (not pinned and all(f.get("yanked") for f in files)):
            continue
        try:
            parsed = Version(raw)
        except ValueError:
            continue
        available[parsed] = raw
    chosen = max(spec.filter(available), default=None)
    return available.get(chosen)


def select_release(project: dict, target: Target, client: PyPIClient) -> dict | None:
    """Never silently fall back to the latest version after a failed lookup."""
    if not target.specifier:
        return project
    spec = SpecifierSet(target.specifier)
    latest = project["info"].get("version")
    if latest and spec.contains(latest) and _pinned(spec):
        return project
    if "releases" not in project:
        raise PyPIError("PyPI supplied no version history for this requirement")
    selected = _select(project, spec)
    if selected is None:
        return None
    if latest and Version(selected) == Version(latest):
        return project
    return client.get(target.name, selected)


def _ids(values: list) -> set[str]:
    return {
        s
        for s in values
        if isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9][-a-zA-Z0-9_.+!]{0,99}", s)
    }


def advisories(release: dict) -> list[Finding]:
    """Collapse multiple advisory IDs for the same issue, with no free text from PyPI."""
    version = release["info"].get("version")
    entries = release.get("vulnerabilities")
    if entries is None or not version:
        return [
            Finding(
                "incomplete",
                "No PyPI advisory coverage was returned for the selected release.",
            )
        ]
    groups: list[tuple[set[str], set[str]]] = []
    seen = {}
    malformed = False
    for entry in entries:
        if entry.get("withdrawn"):
            if not isinstance(entry["withdrawn"], str):
                malformed = True
            continue
        aliases = entry.get("aliases") or []
        fixes = entry.get("fixed_in") or []
        if not isinstance(aliases, list) or not isinstance(fixes, list):
            malformed = True
            aliases, fixes = [], []
        identifiers = _ids([entry.get("id"), *aliases])
        if not identifiers:
            malformed = True
            continue
        existing = {seen[key] for key in identifiers if key in seen}
        if existing:
            idx = min(existing)
            for other in existing - {idx}:
                ids, versions = groups[other]
                groups[idx][0].update(ids)
                groups[idx][1].update(versions)
                for key in ids:
                    seen[key] = idx
                ids.clear()
                versions.clear()
        else:
            idx = len(groups)
            groups.append((set(), set()))
        groups[idx][0].update(identifiers)
        groups[idx][1].update(_ids(fixes))
        for key in identifiers:
            seen[key] = idx
    findings = []
    for ids, fixes in groups:
        if not ids:
            continue
        reason = f"PyPI advisory for {version} — {', '.join(sorted(ids)[:6])}"
        if fixes:
            reason += f". Reported fixes in {', '.join(sorted(fixes)[:6])}."
        findings.append(Finding("known_vulnerability", reason))
    if malformed:
        findings.append(
            Finding("incomplete", "PyPI returned incomplete advisory details.")
        )
    return findings


def check_release(target: Target, release: dict) -> tuple[list[Finding], list[dict]]:
    """Limit archive selection to trusted hashes when the manifest supplies them."""
    findings = advisories(release)
    files = release.get("urls", [])
    if release["info"].get("yanked") or (files and all(f.get("yanked") for f in files)):
        findings.append(
            Finding(
                "yanked",
                "The publisher withdrew this release from normal installation.",
            )
        )
    if target.hashes:
        matched = set()
        allowed = []
        for file in files:
            digests = file.get("digests")
            sha = digests.get("sha256") if isinstance(digests, dict) else None
            if isinstance(sha, str) and sha.lower() in target.hashes:
                allowed.append(file)
                matched.add(sha.lower())
        if matched != target.hashes:
            findings.append(
                Finding(
                    "hash_mismatch",
                    f"{len(target.hashes - matched)} declared SHA-256 hash(es) do not match the selected PyPI release.",
                )
            )
        files = allowed
    return findings, files
