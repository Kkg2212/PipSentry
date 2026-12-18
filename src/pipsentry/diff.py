"""Compare local declarations without resolving dependencies or querying PyPI."""

import sys
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from pipsentry.checks.typos import TyposquatCheck
from pipsentry.extract import extract_manifest, is_link, is_manifest
from pipsentry.report import _print, json_output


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
            }
        )
    for group in groups.values():
        group.sort(key=lambda d: (d["specifier"], d["public"], d["sha256"]))
    return groups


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
    return notes


def _describe(group: list[dict]) -> str:
    descriptions = []
    for target in group:
        text = target["specifier"] or "any version"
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
        if left == right:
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
        json_output({"mode": "offline-diff", "changes": changes, "warnings": warnings})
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
