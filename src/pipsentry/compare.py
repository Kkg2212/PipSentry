"""``pipsentry compare``: what a new release can do that the old one could not."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.checks.releases import select_release
from pipsentry.checks.trust import publishers
from pipsentry.environment import Environment
from pipsentry.models import Finding, Target
from pipsentry.pypi_client import PyPIError
from pipsentry.scoring import INCOMPLETE_SIGNALS, PARTIAL_SIGNALS, is_incomplete, rate
from pipsentry.selection import installable_wheels, parse_files, usable_files
from pipsentry.static_analysis.analyzer import StaticAnalysisCheck
from pipsentry.static_analysis.behaviour import AUTOMATIC
from pipsentry.static_analysis.facts import Facts

MAX_NAMED = 20


@dataclass
class Release:
    """What was seen in one release, in a form that can be compared."""

    version: str
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Facts] = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    publishers: set[str] = field(default_factory=set)
    files: list[dict] = field(default_factory=list)

    def capabilities(self) -> dict[tuple[str, str], Finding]:
        """(check, when it runs) -> the most serious example."""
        found: dict[tuple[str, str], Finding] = {}
        order = {"low": 0, "medium": 1, "high": 2}
        for item in self.findings:
            if item.check in INCOMPLETE_SIGNALS | PARTIAL_SIGNALS or not item.file:
                continue
            key = item.check, item.context
            level = order[_severity(item)]
            if key not in found or level > order[_severity(found[key])]:
                found[key] = item
        return found

    def collect(self, name: str) -> set[str]:
        """A list of names from every inspected file of the release."""
        found: set[str] = set()
        for facts in self.facts.values():
            if name == "dependencies":
                needs = facts.metadata.get("requires_dist") or ()
                found.update(map(_requirement, needs))
            elif name == "startup":
                found.update((*facts.startup, *map(_unversioned, facts.startup_files)))
            elif name == "native":
                found.update(map(_unversioned, facts.native))
            elif name == "commands":
                points = {
                    **facts.entry_points.get("gui_scripts", {}),
                    **facts.entry_points.get("console_scripts", {}),
                }
                found.update(f"{k} = {v}" for k, v in points.items())
                found.update(c for c in facts.commands if c not in points)
            elif name == "entry_points":
                for group, points in facts.entry_points.items():
                    if group not in ("console_scripts", "gui_scripts"):
                        found.update(f"[{group}] {k} = {v}" for k, v in points.items())
            elif name == "build_requires":
                found.update(map(_requirement, facts.build_requires))
        return found


def _severity(item: Finding) -> str:
    return rate({"check": item.check, "severity": item.severity}).severity


def _requirement(text: str) -> str:
    """One spelling. An sdist and a wheel can write the same requirement differently."""
    try:
        parsed = Requirement(text)
    except InvalidRequirement:
        return text
    parsed.name = canonicalize_name(parsed.name)
    return str(parsed)


def _unversioned(path: str) -> str:
    """Without the interpreter and platform that compiled file names contain."""
    folder, base = posixpath.split(path)
    base = re.sub(r"\.(?:cpython|cp|abi|pypy)[\w-]*(?=\.(?:so|pyd)$)", "", base)
    # auditwheel and delocate add a hash: libfoo-1a2b3c4d.so.1.2
    base = re.sub(r"-[0-9a-f]{8}(?=\.)", "", base)
    return posixpath.join(folder, re.sub(r"(?<=\.so)[.\d]+$", "", base))


def read_release(client, name: str, version: str, env: Environment) -> Release:
    """Read one release without installing it. Raises PyPIError if it cannot."""
    project, index = client.get(name), client.index(name)
    if project is None or index is None:
        raise PyPIError(f"PyPI has no project named {name}")
    chosen = select_release(project, index, Target(name, f"=={version}"), client, env)
    if chosen is None:
        raise PyPIError(f"{name} {version} cannot be installed on {env.name}")
    static = StaticAnalysisCheck(client, env=env)
    findings, coverage = static.examine(chosen[1])
    release = Release(version, findings, coverage.facts, coverage.report())
    here = [
        f
        for f in usable_files(parse_files(name, index["files"]), Target(name), env)
        if f.version == Version(version)
    ]
    used = installable_wheels(here, env)[:1] + [f for f in here if not f.wheel][:1]
    release.files = [{"filename": f["filename"], "sha256": f["sha256"]} for f in used]
    for file in used:
        if file["provenance"]:
            data = client.provenance(name, version, file["filename"])
            try:
                release.publishers |= {
                    f"{p['kind']}: {p['identity']}" for p in publishers(data)
                }
            except (ValueError, TypeError, AttributeError, KeyError):
                raise PyPIError(f"Unreadable provenance for {name}") from None
    return release


def _listed(names: list[str]) -> str:
    more = len(names) - MAX_NAMED
    return ", ".join(names[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def changes(old: Release, new: Release) -> tuple[list[Finding], dict]:
    """Findings about what is new, and every difference for the report."""
    findings: list[Finding] = []
    before, after = old.capabilities(), new.capabilities()
    report: dict = {"capabilities": {"added": [], "removed": []}}
    for key in sorted(after.keys() - before.keys()):
        item = after[key]
        check, context = key
        report["capabilities"]["added"].append({"check": check, "context": context})
        automatic = context in AUTOMATIC or check in ("install_hook", "in_tree_backend")
        serious = _severity(item) != "low"
        findings.append(
            Finding(
                "new_capability",
                f"New since {old.version}: {check}. {item.reason}",
                item.file,
                item.line,
                item.snippet,
                severity="medium" if automatic or serious else "low",
                context=context,
                trace=item.trace,
            )
        )
    for check, context in sorted(before.keys() - after.keys()):
        report["capabilities"]["removed"].append({"check": check, "context": context})
    checks = {
        "startup": ("new_startup_file", "Runs whenever Python starts"),
        "commands": ("new_command", "Installs commands"),
        "entry_points": ("new_command", "Registers entry points for other programs"),
        "dependencies": ("new_dependency", "Needs"),
        "build_requires": ("new_dependency", "Needs to build"),
        "native": ("new_native_code", "Compiled files, which are not analysed"),
    }
    for name, (check, text) in checks.items():
        left, right = old.collect(name), new.collect(name)
        added = sorted(right - left)
        report[name] = {"added": added, "removed": sorted(left - right)}
        if added:
            # More of what was already there says little about compiled files.
            quiet = check == "new_native_code" and left
            findings.append(
                Finding(
                    check,
                    f"New since {old.version}. {text}: {_listed(added)}",
                    severity="low" if quiet else "",
                )
            )
    report["publisher"] = {
        "before": sorted(old.publishers),
        "after": sorted(new.publishers),
    }
    if old.publishers and not new.publishers:
        reason = f"{old.version} had provenance and {new.version} has none."
        findings.append(Finding("lost_provenance", reason))
    elif old.publishers and old.publishers.isdisjoint(new.publishers):
        findings.append(
            Finding(
                "publisher_changed",
                f"Published from {_listed(sorted(new.publishers))}, before from "
                f"{_listed(sorted(old.publishers))}.",
            )
        )
    return findings, report


def compare_releases(
    client, name: str, old: str, new: str, env: Environment
) -> tuple[list[Finding], dict]:
    """Findings and details for ``old`` -> ``new``. Gaps on either side count."""
    before, after = (read_release(client, name, v, env) for v in (old, new))
    findings, report = changes(before, after)
    for release in (before, after):
        items = [{"check": f.check} for f in release.findings]
        if is_incomplete(items):
            reasons = [
                f"{f.file or release.version}: {f.reason}"
                for f in release.findings
                if f.check in INCOMPLETE_SIGNALS
            ]
            findings.append(
                Finding(
                    "incomplete",
                    f"{release.version} was not read in full, so changes may be "
                    f"missing. {reasons[0]}",
                )
            )
    return findings, {
        "from": old,
        "to": new,
        "target": env.name,
        "files": after.files,
        "coverage": {"before": before.coverage, "after": after.coverage},
        "changes": report,
    }
