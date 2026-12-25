"""Translate Poetry dependency declarations into PEP 440 specifiers.

Poetry writes ``requests = "^2.31"`` in ``[tool.poetry.dependencies]``. Each
``||`` branch becomes its own specifier set, so every range that could be
installed is checked, like the per-platform pins of a lockfile.
"""

import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.reqformat import normalized_marker

# Keys that point Poetry somewhere other than a package index.
LOCAL_KEYS = frozenset({"git", "path", "url", "file"})
_OPERATORS = ("^", "~=", "~", "==", "!=", ">=", "<=", ">", "<", "=")


class UnsupportedDependency(ValueError):
    """A git, path or URL dependency, or a constraint that can't be translated."""


def _upper(release: tuple[int, ...], index: int) -> str:
    parts = list(release[: index + 1])
    parts += [0] * (index + 1 - len(parts))
    parts[index] += 1
    return ".".join(map(str, parts))


def _clause(text: str) -> list[str]:
    """One comparison, such as ``^1.2``, ``~1.2.3``, ``1.2.*`` or ``>=1,<2``."""
    if text in ("", "*"):
        return []
    operator = next((op for op in _OPERATORS if text.startswith(op)), "")
    raw = text[len(operator) :].strip()
    if operator in ("", "="):
        operator = "=="
    if raw.endswith(".*") and operator in ("==", "!="):
        return [operator + raw]
    if operator == "~=":
        return [operator + raw]
    release = Version(raw).release
    if operator == "^":
        # Bump the first non-zero part: ^1.2.3 is <2, ^0.2.3 is <0.3, ^0.0 is <0.1.
        index = next((i for i, part in enumerate(release) if part), len(release) - 1)
        return [f">={raw}", f"<{_upper(release, index)}"]
    if operator == "~":
        # ~1.2.3 and ~1.2 allow patch releases, ~1 allows minor releases.
        return [f">={raw}", f"<{_upper(release, 0 if len(release) == 1 else 1)}"]
    return [operator + raw]


def constraint_specifiers(text: str) -> list[str]:
    """PEP 440 specifier sets for one Poetry constraint string, one per ``||`` branch."""
    if not isinstance(text, str) or len(text) > 1024:
        raise UnsupportedDependency
    branches = []
    for branch in re.split(r"\|\|?", text):
        # ">= 1.2, < 2" and ">=1.2 <2" both mean ">=1.2,<2".
        branch = re.sub(r"(~=|[<>!=]=?|[\^~])\s+", r"\1", branch.strip())
        clauses = []
        for part in filter(None, re.split(r"[,\s]+", branch)):
            clauses += _clause(part)
        try:
            branches.append(str(SpecifierSet(",".join(clauses))))
        except InvalidSpecifier:
            raise UnsupportedDependency from None
    return branches


def _python_marker(text: str) -> str:
    """``python = "^3.11 || 3.9.*"`` limits a dependency like a PEP 508 marker."""
    branches = []
    for specifier in constraint_specifiers(text):
        clauses = [
            f'python_full_version {clause.operator} "{clause.version}"'
            for clause in sorted(SpecifierSet(specifier), key=str)
        ]
        if not clauses:
            return ""
        branches.append(" and ".join(clauses))
    return " or ".join(f"({b})" for b in branches) if len(branches) > 1 else branches[0]


def _marker(entry: dict) -> str:
    parts = []
    if entry.get("markers"):
        parts.append(normalized_marker(entry["markers"]))
    if "python" in entry and (python := _python_marker(entry["python"])):
        parts.append(python)
    if platform := entry.get("platform"):
        if not isinstance(platform, str) or not platform.isalnum():
            raise UnsupportedDependency
        parts.append(f'sys_platform == "{platform}"')
    joined = " and ".join(f"({p})" for p in parts) if len(parts) > 1 else "".join(parts)
    return normalized_marker(joined)


def poetry_dependencies(value: object) -> list[dict]:
    """Target fields for one dependency, one item per version range.

    A dependency can be a constraint string, a table with ``version`` and
    options, or a list of tables for different Python versions or platforms.
    """
    entries = value if isinstance(value, list) else [value]
    if not entries:
        raise UnsupportedDependency
    found: list[dict] = []
    for entry in entries:
        entry = {"version": entry} if isinstance(entry, str) else entry
        if not isinstance(entry, dict) or LOCAL_KEYS.intersection(entry):
            raise UnsupportedDependency
        # A named source is a repository configured for this project, except
        # Poetry's built-in name for PyPI.
        source = entry.get("source", "pypi")
        extras = entry.get("extras", [])
        if not isinstance(extras, list) or not all(isinstance(e, str) for e in extras):
            raise UnsupportedDependency
        for specifier in constraint_specifiers(entry.get("version", "*")):
            item = {
                "specifier": specifier,
                "public": isinstance(source, str) and source.lower() == "pypi",
                "extras": frozenset(map(canonicalize_name, extras)),
                "marker": _marker(entry),
                "prereleases": entry.get("allow-prereleases") is True,
            }
            if item not in found:
                found.append(item)
    return found
