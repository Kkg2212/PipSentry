"""Compare local declarations without resolving dependencies or querying PyPI."""

import sys
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from pipsentry.checks.typos import TyposquatCheck
from pipsentry.extract import extract_manifest, is_link, is_manifest
from pipsentry.report import _print, display_path, json_output
from pipsentry.schema import document


def _inventory(path: Path, side: str, warnings: list[str]) -> dict:
    if (
        str(path).startswith(("//", "\\\\"))
        or not (is_manifest(path) or path.suffix in {".txt", ".in"})
        or is_link(path.lstat())
        or not path.is_file()
    ):
        raise ValueError
    path = path.resolve(strict=True)
    result = extract_manifest(path, path.parent)
    warnings.extend(f"{side}: {w}" for w in result.warnings)
    groups = {}
    for target in result.declarations:
        groups.setdefault(canonicalize_name(target.name), []).append(
            {
                "specifier": target.specifier,
                "public": target.public,
                "sha256": sorted(target.hashes),
                "extras": sorted(target.extras),
                "marker": target.marker,
                "group": target.group,
                "prereleases": target.prereleases,
                "constraints": list(target.constraints),
                "declared_at": [f"{display_path(p)}:{n}" for p, n in target.sources],
            }
        )
    for group in groups.values():
        group.sort(key=_declared)
    return groups


def _declared(target: dict) -> str:
    """Everything except the location, so a line that only moved is not a change."""
    return repr([value for key, value in target.items() if key != "declared_at"])


def _values(group: list[dict], key: str) -> set:
    return {item for target in group for item in target[key]}


def _pinned(target: dict) -> bool:
    return any(
        spec.operator in ("==", "===") and "*" not in spec.version
        for spec in SpecifierSet(target["specifier"])
    )


def _review(
    left: list[dict], right: list[dict], name: str, typos: TyposquatCheck
) -> list[str]:
    if not right:
        return []
    if not left:
        return [hit.reason for hit in typos.run(name)]
    notes = []
    if all(map(_pinned, left)) and not all(map(_pinned, right)):
        notes.append("An exact version pin was relaxed.")
    if all(t["sha256"] for t in left) and not all(t["sha256"] for t in right):
        notes.append("A declaration lost SHA-256 coverage.")
    elif sorted(t["sha256"] for t in left if t["sha256"]) != sorted(
        t["sha256"] for t in right if t["sha256"]
    ):
        notes.append("SHA-256 pins changed.")
    for label, change in (
        ("added", _values(right, "extras") - _values(left, "extras")),
        ("removed", _values(left, "extras") - _values(right, "extras")),
    ):
        if change:
            notes.append(f"Extras {label}: {', '.join(sorted(change))}.")
    markers = [sorted({t["marker"] for t in side}) for side in (left, right)]
    if markers[0] != markers[1]:
        # No marker means every environment installs the package.
        if "" in markers[1] and "" not in markers[0]:
            notes.append("An environment marker was removed.")
        elif "" in markers[0] and "" not in markers[1]:
            notes.append("An environment marker was added.")
        else:
            notes.append("Environment markers changed.")
    if {t["group"] for t in left} != {t["group"] for t in right}:
        notes.append("Dependency groups changed.")
    if any(t["prereleases"] for t in right) and not any(t["prereleases"] for t in left):
        notes.append("Pre-releases are now allowed.")
    if _values(left, "constraints") != _values(right, "constraints"):
        notes.append("Constraints changed.")
    if any(t["public"] for t in left) != any(t["public"] for t in right):
        notes.append("The package source changed.")
    return notes


def _describe(group: list[dict]) -> str:
    descriptions = []
    for target in group:
        text = target["specifier"] or "any version"
        if target["extras"]:
            text = f"[{','.join(target['extras'])}] {text}"
        if target["marker"]:
            text += f"; {target['marker']}"
        if target["constraints"]:
            text += f" (constrained to {', '.join(target['constraints'])})"
        if target["group"]:
            text += f" ({target['group']})"
        if target["prereleases"]:
            text += " (pre-releases)"
        if not target["public"]:
            text += " (non-default source)"
        if hashes := target["sha256"]:
            text += f" ({len(hashes)} SHA-256 pins)"
        descriptions.append(text)
    return ", ".join(descriptions)


def compare(before: Path, after: Path, as_json: bool, fail_on_change: bool) -> int:
    warnings = []
    try:
        old = _inventory(before, "before", warnings)
        new = _inventory(after, "after", warnings)
    except (OSError, ValueError, RuntimeError):
        print(
            "Choose two local .txt, .in, pyproject.toml or supported lockfiles.",
            file=sys.stderr,
        )
        return 2

    changes = []
    typos = TyposquatCheck()
    for name in sorted(old.keys() | new.keys()):
        left, right = old.get(name, []), new.get(name, [])
        if list(map(_declared, left)) == list(map(_declared, right)):
            continue
        kind = "added" if not left else "removed" if not right else "changed"
        changes.append(
            {
                "name": name,
                "kind": kind,
                "before": left,
                "after": right,
                "review": _review(left, right, name, typos),
            }
        )
    if as_json:
        json_output(document("offline-diff", changes=changes, warnings=warnings))
    else:
        print(
            f"Offline dependency comparison: {len(changes)} package(s) differ"
            + (" (incomplete)" if warnings else "")
        )
        for item in changes:
            left, right = item["before"], item["after"]
            text = " -> ".join(_describe(group) for group in (left, right) if group)
            _print(f"[{item['kind']}] {item['name']}  {text}")
            for note in item["review"]:
                _print(f"  Review: {note}", 33)
        for warning in warnings:
            _print(f"Warning: {warning}", error=True)
    return int(bool(warnings or (changes and fail_on_change)))
