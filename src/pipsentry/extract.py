"""Work out which packages a project depends on. Nothing gets executed."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
import warnings
from dataclasses import dataclass, field, replace
from functools import cache
from importlib.resources import files
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry.locks import (
    MAX_LOCK,
    PUBLIC_INDEX,
    is_lock,
    is_public_index,
    locked_edges,
    locked_target,
)
from pipsentry.models import Constraint, Target
from pipsentry.poetry import poetry_dependencies
from pipsentry.reqformat import (
    OptionError,
    decode,
    logical_lines,
    normalized_marker,
    split_line,
)

MAX_FILE = 2 * 1024 * 1024
MAX_SOURCES = 16  # Declaring lines remembered per target.
SKIPPED_DIRECTORIES = {
    ".venv",
    "venv",
    "env",
    "node_modules",
    "build",
    "dist",
    "site-packages",
    "__pycache__",
}


@dataclass
class ExtractionResult:
    """Package names, where each was declared, and anything we couldn't read."""

    packages: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)
    # name -> (file, line) of the first declaration, used for SARIF locations.
    origins: dict[str, tuple[str, int]] = field(default_factory=dict)
    declarations: dict[Target, tuple[str, int]] = field(default_factory=dict)
    # Limits from -c files, including those for packages nothing here requires.
    constraints: list[Constraint] = field(default_factory=list)
    # canonical name -> names it needs, from lockfiles. "" is the project itself.
    edges: dict[str, set[str]] = field(default_factory=dict)
    _stored: dict[Target, Target] = field(default_factory=dict, repr=False)
    # canonical name -> spelling first seen, so Django and django count once.
    _spellings: dict[str, str] = field(default_factory=dict, repr=False)
    # The PR check compares hidden values in memory. Never include these in reports.
    warning_digests: dict[int, bytes] | None = field(
        default=None, kw_only=True, repr=False
    )

    def warn_private(self, message: str, value: str) -> None:
        """Keep the diagnostic separate from the line that may contain credentials."""
        if self.warning_digests is not None:
            data = value.encode(errors="surrogatepass")
            self.warning_digests[len(self.warnings)] = hashlib.sha256(data).digest()
        self.warnings.append(message)

    def add(self, name: str, path: str, line: int, *args, **fields) -> None:
        """Record a name and where it was declared. Further arguments are Target fields.

        ``Django`` and ``django`` are the same project on PyPI, so the second
        spelling is ignored instead of being scanned twice.
        """
        self.add_target(Target(name, *args, **fields), (path, line))

    def add_target(self, target: Target, where: tuple[str, int]) -> None:
        name = self._spellings.setdefault(canonicalize_name(target.name), target.name)
        self.packages.add(name)
        self.origins.setdefault(name, where)
        sources = target.sources or (where,)
        target = replace(target, name=name, sources=sources[:MAX_SOURCES])
        # Equality ignores sources, so look up the stored key to extend its list.
        if known := self._stored.get(target):
            if len(known.sources) >= MAX_SOURCES:
                return
            where = self.declarations.pop(known)
            merged = tuple(dict.fromkeys((*known.sources, *sources)))
            target = replace(target, sources=merged[:MAX_SOURCES])
        self._stored[target] = target
        self.declarations[target] = where

    def transform(self, change) -> None:
        """Replace every target with ``change(target)``. None removes it."""
        previous, self.declarations, self._stored = self.declarations, {}, {}
        for target, where in previous.items():
            if (updated := change(target)) is not None:
                self.add_target(updated, where)


MANIFEST_NAMES = ("pyproject.toml", "setup.cfg")


def is_manifest(path: Path) -> bool:
    """Files that declare dependencies. Keep in sync with .pre-commit-hooks.yaml."""
    if path.name in MANIFEST_NAMES or is_lock(path):
        return True
    return path.suffix in (".txt", ".in") and (
        path.name.startswith("requirements") or path.parent.name == "requirements"
    )


def is_link(info: os.stat_result) -> bool:
    """Windows reparse points may redirect reads or download cloud content."""
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _read_bounded(path: Path, limit: int = MAX_FILE) -> bytes:
    """Read a file, refusing anything over MAX_FILE instead of cutting it short."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("not a regular file")
    with path.open("rb") as handle:
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError("file exceeds size limit")
    return content


def _parse_requirement(text: str) -> Requirement:
    if len(text) > 16384:
        raise InvalidRequirement("Requirement too long")
    requirement = Requirement(text)
    for clause in requirement.specifier:
        if clause.operator == "===":
            Version(clause.version)
    return requirement


def _add_requirement(
    text: str,
    result: ExtractionResult,
    path: str,
    line: int,
    hashes: frozenset[str] = frozenset(),
    *,
    group: str = "",
    own_name: str | None = None,
) -> None:
    """Parse one PEP 508 requirement and record it.

    ``own_name`` is the project being read. ``demo[test]`` inside demo's own extras
    refers to dependencies that are already listed, not to a package on PyPI.
    """
    try:
        requirement = _parse_requirement(text)
        marker = normalized_marker(str(requirement.marker or ""))
    except (ValueError, RecursionError):
        result.warn_private(f"{path}:{line}: could not parse requirement", text)
        return
    if own_name and canonicalize_name(requirement.name) == own_name:
        return
    result.add(
        requirement.name,
        path,
        line,
        str(requirement.specifier),
        hashes,
        public=not requirement.url,
        extras=frozenset(map(canonicalize_name, requirement.extras)),
        marker=marker,
        group=group,
    )
    if requirement.url:
        result.warn_private(
            f"{path}:{line}: direct URL is not inspected; public registry lookup skipped",
            text,
        )


# Compiled modules and stubs that a project builds or ships itself.
LOCAL_SUFFIXES = (".py", ".pyi", ".pyx", ".pxd", ".so", ".pyd")
# Options that change how pip installs, but not which projects or versions.
_NEUTRAL_OPTIONS = {
    "--require-hashes",
    "--no-require-hashes",
    "--prefer-binary",
    "--only-binary",
    "--no-binary",
    "--only-final",
}
_INDEX_OPTIONS = {
    "--index-url",
    "--pypi-url",
    "--extra-index-url",
    "--no-index",
    "--find-links",
}


def _safe_option_name(line: str) -> str:
    """Return an allowlisted option name without copying its value."""
    if line.startswith(("-i", "-f")):
        return line[:2]
    option = line.split(maxsplit=1)[0].partition("=")[0] if line.strip() else ""
    return (
        option
        if option
        in {
            "--index-url",
            "--extra-index-url",
            "--find-links",
            "--trusted-host",
            "--editable",
            "--no-index",
        }
        else ""
    )


_LOCAL_PATH = re.compile(r"(?P<path>[^\[\]]+?)(?:\[(?P<extras>[^\[\]]*)\])?")


def _is_path(argument: str) -> bool:
    """pip treats an argument with a separator or a leading dot as a local path."""
    return argument.startswith((".", "/", "~", "\\")) or (
        "/" in argument.split("@")[0].split(";")[0]
    )


def _file_hashes(values: list[str]) -> frozenset[str]:
    hashes = set()
    for value in values:
        if not re.fullmatch(r"sha256:[a-fA-F0-9]{64}", value):
            raise ValueError
        hashes.add(value[7:].lower())
    return frozenset(hashes)


def extract_requirements(
    path: Path,
    boundary: Path | None = None,
    *,
    compare_warnings: bool = False,
    group: str = "",
) -> ExtractionResult:
    """Read a requirements file plus anything it pulls in with -r, -c or -e.

    Includes and local projects must stay inside ``boundary`` (by default the
    file's folder). Report a bad include at the referring line so its value stays
    private. Files read through -c only limit versions, as in pip.
    """
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    visited: set[tuple[Path, bool]] = set()
    projects: set[tuple[Path, str]] = set()
    restricted = False
    prereleases: set[str] = set()
    try:
        base = Path(os.path.abspath(boundary or path.parent))
        allowed = base.resolve()
    except (OSError, RuntimeError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return result

    def locate(parent: Path, target: str, location: str) -> Path | None:
        """A path inside the project that is reached without following links."""
        try:
            # Never resolve a UNC share or walk through an untrusted link.
            if target.replace("\\", "/").startswith("//"):
                raise ValueError
            current = Path(os.path.abspath(parent / target))
            if current.is_relative_to(base):
                current = allowed / current.relative_to(base)
        except (OSError, RuntimeError, ValueError):
            result.warn_private(f"{location}: invalid requirements path", target)
            return None
        if not current.is_relative_to(allowed):
            result.warn_private(
                f"{location}: include escapes project directory", target
            )
            return None
        component = allowed
        for part in current.relative_to(allowed).parts:
            component /= part
            try:
                info = component.lstat()
            except FileNotFoundError:
                result.warn_private(f"{location}: not a regular file", target)
                return None
            except (OSError, ValueError) as exc:
                result.warn_private(
                    f"{location}: could not read file ({type(exc).__name__})", target
                )
                return None
            if is_link(info):
                result.warn_private(
                    f"{location}: linked requirements file is not inspected", target
                )
                return None
        return current

    def local_project(parent: Path, argument: str, location: str) -> None:
        """``-e .`` installs a folder under review together with its dependencies."""
        match = _LOCAL_PATH.fullmatch(argument.split(";")[0].strip())
        if not match or "://" in argument or re.match(r"(git|hg|svn|bzr)\+", argument):
            result.warn_private(
                f"{location}: editable or local source is not inspected", argument
            )
            return
        folder = locate(parent, match["path"], location)
        if folder is None:
            return
        if not folder.is_dir():
            result.warn_private(
                f"{location}: local archive is not inspected here; scan it directly",
                argument,
            )
            return
        extras = match["extras"] or ""
        if (folder, extras) in projects:
            return
        projects.add((folder, extras))
        from pipsentry.manifests import extract_project_metadata

        wanted = {canonicalize_name(e) for e in extras.split(",") if e.strip()}
        _merge(
            result,
            extract_project_metadata(
                folder, wanted, location, compare_warnings=compare_warnings
            ),
            group,
        )

    def constrain(line: str, hashes: frozenset[str], source: str) -> None:
        try:
            requirement = _parse_requirement(line)
            if requirement.url or requirement.extras:
                raise ValueError
            marker = normalized_marker(str(requirement.marker or ""))
        except (ValueError, RecursionError):
            result.warn_private(f"{source}: could not parse constraint", line)
            return
        result.constraints.append(
            Constraint(
                canonicalize_name(requirement.name),
                str(requirement.specifier),
                marker,
                hashes,
            )
        )

    def read_file(
        parent: Path, target: str, location: str, depth: int, constraint: bool
    ) -> None:
        current = locate(parent, target, location)
        if current is None:
            return
        if depth > 64 or len(visited) >= 1000:
            result.warnings.append(f"{location}: requirements include limit exceeded")
            return
        if (current, constraint) in visited:
            return
        visited.add((current, constraint))
        try:
            text = decode(_read_bounded(current))
        except OSError as exc:
            result.warn_private(
                f"{location}: could not read file ({type(exc).__name__})", target
            )
            return
        except ValueError as exc:
            result.warn_private(f"{location}: {exc}", target)
            return
        for number, line in logical_lines(text):
            read_line(current, number, line, depth, constraint)

    def read_line(
        current: Path, number: int, line: str, depth: int, constraint: bool
    ) -> None:
        nonlocal restricted
        source = f"{current}:{number}"
        try:
            argument, options = split_line(line)
        except OptionError:
            result.warn_private(f"{source}: unsupported pip option", line)
            return
        hashes: list[str] = []
        for option, value in options:
            if option == "--hash":
                hashes.append(value)
            elif option in ("--requirement", "--constraint"):
                if not value:
                    result.warnings.append(f"{source}: missing included file")
                elif "://" in value or value.startswith("//"):
                    # A URL turned into a Path would appear in filesystem errors.
                    result.warn_private(
                        f"{source}: remote include is not inspected", line
                    )
                else:
                    nested = constraint or option == "--constraint"
                    read_file(current.parent, value, source, depth + 1, nested)
            elif option == "--editable" and not constraint:
                local_project(current.parent, value, source)
            elif option == "--pre":
                prereleases.add(":all:")
            elif option == "--all-releases":
                prereleases.update(v.strip() for v in value.split(","))
            elif (
                option in _NEUTRAL_OPTIONS
                or option in _INDEX_OPTIONS
                and is_public_index(value)
            ):
                continue
            else:
                restricted |= option in _INDEX_OPTIONS
                result.warn_private(f"{source}: unsupported pip option: {option}", line)
        if not argument:
            return
        try:
            digests = _file_hashes(hashes)
        except ValueError:
            result.warn_private(
                f"{source}: invalid or unsupported hash (expected SHA-256)", line
            )
            digests = frozenset()
        if constraint:
            constrain(argument, digests, source)
        elif _is_path(argument) and "://" not in argument:
            local_project(current.parent, argument, source)
        else:
            _add_requirement(
                argument, result, str(current), number, digests, group=group
            )

    read_file(path.parent, path.name, str(path), 0, False)
    if ":none:" in prereleases:
        prereleases.clear()
    allowed_names = {canonicalize_name(name) for name in prereleases - {":all:"}}

    def finish(target: Target) -> Target:
        name = canonicalize_name(target.name)
        # Options apply across includes, even when declared after the packages.
        return replace(
            _constrained(target, result),
            public=target.public and not restricted,
            prereleases=target.prereleases
            or ":all:" in prereleases
            or name in allowed_names,
        )

    result.transform(finish)
    return result


def _constrained(target: Target, result: ExtractionResult) -> Target:
    """Attach matching constraints. pip intersects hashes from both places."""
    name = canonicalize_name(target.name)
    texts, hashes = set(target.constraints), target.hashes
    for limit in result.constraints:
        if limit.name != name:
            continue
        if limit.specifier:
            texts.add(str(limit))
        if limit.hashes and not limit.marker:
            both = hashes & limit.hashes if hashes else limit.hashes
            if not both:
                result.warnings.append(
                    f"{target.sources[0][0]}:{target.sources[0][1]}: "
                    "requirement and constraint hashes do not overlap"
                )
            hashes = both or hashes
    return replace(target, constraints=tuple(sorted(texts)), hashes=hashes)


def _toml(path: Path, result: ExtractionResult, limit: int) -> tuple[str, dict] | None:
    try:
        text = _read_bounded(path, limit).decode("utf-8-sig")
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        # Some parser errors repeat keys from the document.
        line = getattr(exc, "lineno", None)
        location = f"{path}:{line}" if line else str(path)
        result.warn_private(f"{location}: invalid TOML", getattr(exc, "msg", str(exc)))
        return None
    except (OSError, ValueError, RecursionError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return None
    return text, document


def extract_lock(path: Path, *, compare_warnings: bool = False) -> ExtractionResult:
    if path.name == "Pipfile.lock":
        from pipsentry.manifests import extract_pipfile_lock

        return extract_pipfile_lock(path, compare_warnings=compare_warnings)
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    loaded = _toml(path, result, MAX_LOCK)
    if loaded is None:
        return result
    text, document = loaded
    key = "packages" if path.suffix == ".toml" else "package"
    entries = document.get(key)
    if not isinstance(entries, list) or not entries:
        result.warnings.append(f"{path}: missing or invalid lockfile package list")
        return result
    header = re.compile(rf"^\s*\[\[\s*{key}\s*\]\]")
    lines = (i for i, line in enumerate(text.splitlines(), 1) if header.match(line))
    for entry in entries:
        number = next(lines, 1)
        try:
            target = locked_target(entry, path.name)
        except (ValueError, TypeError, OverflowError):
            result.warn_private(
                f"{path}:{number}: unsupported source or malformed lock entry; verify manually",
                repr(entry),
            )
            continue
        if target:
            result.add_target(replace(target, locked=True), (str(path), number))
        for name, needs in locked_edges(entry, project=target is None):
            result.edges.setdefault(name, set()).update(needs)
    return result


def extract_manifest(
    path: Path, boundary: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    if path.name == "pyproject.toml":
        return extract_pyproject(path, compare_warnings=compare_warnings)
    if is_lock(path):
        return extract_lock(path, compare_warnings=compare_warnings)
    if path.name == "setup.cfg":
        from pipsentry.manifests import extract_setup_cfg

        return extract_setup_cfg(path, compare_warnings=compare_warnings)
    return extract_requirements(path, boundary, compare_warnings=compare_warnings)


def _string_lines(text: str) -> dict[str, int]:
    """The first line of each quoted string. tomllib doesn't report line numbers.

    Index quoted strings once rather than rescanning the whole document for
    each dependency. Skip inline comments.
    """
    locations = {}
    strings = re.compile(r""""(?:[^"\\]|\\.)*"|'[^']*'|#.*""")
    for number, line in enumerate(text.splitlines(), 1):
        for match in strings.finditer(line):
            token = match[0]
            if token.startswith("#"):
                break
            value = token[1:-1]
            if token.startswith('"') and "\\" in value:
                try:
                    value = tomllib.loads("s=" + token)["s"]
                except tomllib.TOMLDecodeError:
                    continue
            locations.setdefault(value, number)
    return locations


def _key_lines(text: str) -> dict[str, int]:
    """The first line of each TOML key, by canonical name, for Poetry tables."""
    lines = {}
    key = re.compile(r"""\s*(?:"([^"\\]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*=""")
    for number, line in enumerate(text.splitlines(), 1):
        if match := key.match(line):
            lines.setdefault(
                canonicalize_name(next(filter(None, match.groups()))), number
            )
    return lines


def _table(value: object, *keys: str) -> dict:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _merge(result: ExtractionResult, other: ExtractionResult, group: str = "") -> None:
    """Add another file's declarations and warnings, keeping private digests."""
    for target, where in other.declarations.items():
        result.add_target(replace(target, group=target.group or group), where)
    result.constraints += other.constraints
    for name, needs in other.edges.items():
        result.edges.setdefault(name, set()).update(needs)
    for index, warning in enumerate(other.warnings):
        digest = (other.warning_digests or {}).get(index)
        if result.warning_digests is not None and digest is not None:
            result.warning_digests[len(result.warnings)] = digest
        result.warnings.append(warning)


def _label(name: str) -> str:
    """An arbitrary TOML key could itself be a URL or a pasted assignment."""
    return name if re.fullmatch(r"[A-Za-z0-9_.-]+", name) else "unnamed"


def _tool_groups(tools: dict) -> list[tuple[str, object]]:
    """PEP 508 lists that uv, PDM and Flit keep outside the [project] table."""
    uv = _table(tools, "uv")
    groups = [
        (f"tool.uv.{key}", uv[key])
        for key in ("dev-dependencies", "override-dependencies")
        if key in uv
    ]
    pdm = _table(tools, "pdm")
    if "dev-dependencies" in pdm:
        dev = pdm["dev-dependencies"]
        if isinstance(dev, dict):
            groups += [(f"tool.pdm.dev-dependencies.{k}", v) for k, v in dev.items()]
        else:
            groups.append(("tool.pdm.dev-dependencies", dev))
    flit = _table(tools, "flit", "metadata")
    groups += [
        (f"tool.flit.metadata.{k}", flit[k])
        for k in ("requires", "dev-requires")
        if k in flit
    ]
    extras = flit.get("requires-extra")
    if isinstance(extras, dict):
        groups += [
            (f"tool.flit.metadata.requires-extra.{k}", v) for k, v in extras.items()
        ]
    return groups


def _add_poetry(tools: dict, result: ExtractionResult, path: Path, text: str) -> None:
    """Translate [tool.poetry] dependency tables, including groups."""
    poetry = _table(tools, "poetry")
    tables = [
        ("tool.poetry.dependencies", "", poetry.get("dependencies")),
        ("tool.poetry.dev-dependencies", "group:dev", poetry.get("dev-dependencies")),
    ]
    for name, content in _table(poetry, "group").items():
        tables.append(
            (
                f"tool.poetry.group.{name}.dependencies",
                f"group:{_label(name)}",
                _table(content).get("dependencies"),
            )
        )
    lines = None
    for label, group, table in tables:
        if table is None:
            continue
        label = label if re.fullmatch(r"[A-Za-z0-9_.-]+", label) else "Poetry group"
        if not isinstance(table, dict):
            result.warnings.append(f"{path}: {label} must be a table")
            continue
        lines = lines or _key_lines(text)
        for name, value in table.items():
            if label == "tool.poetry.dependencies" and name == "python":
                continue
            try:
                line = lines.get(canonicalize_name(name, validate=True), 1)
                for item in poetry_dependencies(value):
                    result.add(name, str(path), line, group=group, **item)
            except (ValueError, RecursionError):
                result.warn_private(
                    f"{path}: {label} has a git, path, URL or unsupported "
                    "dependency; verify manually",
                    repr((name, value)),
                )


def _requirement_files(tools: dict, field: str) -> list[tuple[str, str]] | None:
    """(group, file) for dynamic dependencies (setuptools or hatch-requirements-txt)."""
    setuptools = _table(tools, "setuptools", "dynamic").get(field)
    hatch = _table(tools, "hatch", "metadata", "hooks", "requirements_txt")
    if field == "dependencies":
        candidates = [("", _table(setuptools).get("file")), ("", hatch.get("files"))]
    else:
        candidates = [
            (f"extra:{_label(k)}", _table(v).get("file"))
            for k, v in _table(setuptools).items()
        ]
        candidates += [
            (f"extra:{_label(k)}", v)
            for k, v in _table(hatch, "optional-dependencies").items()
        ]
    files = []
    for group, value in candidates:
        if not value:
            continue
        values = [value] if isinstance(value, str) else value
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return None
        files += [(group, v) for v in values]
    return files or None


def _uv_local(entry: object) -> bool:
    """A workspace member or a folder inside the project: code under review."""
    if not isinstance(entry, dict):
        return False
    sources = {"workspace", "path", "git", "url", "index"}.intersection(entry)
    if sources == {"workspace"}:
        return entry["workspace"] is True
    folder = entry.get("path")
    return (
        sources == {"path"}
        and isinstance(folder, str)
        and not folder.lower().endswith((".whl", ".tar.gz", ".zip", ".tgz"))
        and re.fullmatch(r"[A-Za-z0-9_.\-/]+", folder) is not None
        and not folder.startswith("/")
        and ".." not in folder.split("/")
    )


def _restrict_sources(tools: dict, result: ExtractionResult, path: Path) -> None:
    """Keep names that a project routes to other sources away from public PyPI."""
    uv = _table(tools, "uv")
    restricted = [
        tool
        for tool, table in (("poetry", "source"), ("pdm", "source"))
        if table in _table(tools, tool)
        and not (
            tool == "poetry"
            and isinstance(tools["poetry"]["source"], list)
            and all(
                _table(s).get("priority") == "explicit"
                for s in tools["poetry"]["source"]
            )
        )
    ]
    pip = _table(uv, "pip")
    indexes = uv.get("index", [])
    settings = {**uv, **pip}
    extra = settings.get("extra-index-url", [])
    if (
        settings.get("find-links")
        or settings.get("no-index")
        or not is_public_index(settings.get("index-url", PUBLIC_INDEX))
        or not all(map(is_public_index, extra if isinstance(extra, list) else [None]))
        or not isinstance(indexes, list)
        or not all(
            _table(i).get("explicit") is True or is_public_index(_table(i).get("url"))
            for i in indexes
        )
    ):
        restricted.append("uv")
    local, private = set(), set()
    sources = uv.get("sources", {})
    if not isinstance(sources, dict):
        restricted.append("uv")
        sources = {}
    for name, value in sources.items():
        entries = value if isinstance(value, list) else [value]
        key = canonicalize_name(name)
        (local if entries and all(map(_uv_local, entries)) else private).add(key)
    if local:
        result.transform(lambda t: None if canonicalize_name(t.name) in local else t)
    if restricted:
        tool = restricted[0]
        result.warn_private(
            f"{path}: custom {tool} package sources require manual review. "
            "Public lookups skipped",
            repr(tools.get(tool)),
        )
    elif private:
        result.warn_private(
            f"{path}: custom uv sources require manual review. Public lookups "
            "skipped for those dependencies",
            repr(sources),
        )
    if restricted or private:
        result.transform(
            lambda t: (
                replace(t, public=False)
                if restricted or canonicalize_name(t.name) in private
                else t
            )
        )


def extract_pyproject(
    path: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    """Every list pip installs from: runtime, optional, build-system and PEP 735
    groups, plus Poetry, PDM, uv and Flit tables and dynamic requirement files.
    """
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    loaded = _toml(path, result, MAX_FILE)
    if loaded is None:
        return result
    text, document = loaded
    return read_pyproject(document, text, path, result)


def _own_name(project: dict, tools: dict) -> str | None:
    for name in (project.get("name"), _table(tools, "poetry").get("name")):
        if isinstance(name, str):
            return canonicalize_name(name)
    return None


def read_pyproject(
    document: dict,
    text: str,
    path: Path,
    result: ExtractionResult,
    first_line: int = 1,
) -> ExtractionResult:
    """Read a parsed pyproject.toml. ``first_line`` is where ``text`` starts in ``path``."""
    compare_warnings = result.warning_digests is not None
    locations = _string_lines(text)
    project = document.get("project", {})
    if not isinstance(project, dict):
        result.warnings.append(f"{path}: project must be a table")
        return result
    tools = document.get("tool", {})
    if not isinstance(tools, dict):
        result.warnings.append(f"{path}: tool must be a table")
        tools = {}
    own_name = _own_name(project, tools)
    # (label for messages, Target.group, requirement list)
    groups = [("dependencies", "", project.get("dependencies", []))]
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        groups += [(k, f"extra:{_label(k)}", v) for k, v in optional.items()]
    else:
        result.warnings.append(f"{path}: optional-dependencies must be a table")
    # Build requirements are downloaded and run by pip when building the project.
    build = document.get("build-system", {})
    if isinstance(build, dict):
        requires = build.get("requires", [])
        groups.append(("build-system.requires", "build-system", requires))
    else:
        result.warnings.append(f"{path}: build-system must be a table")
    # PEP 735 groups may include other groups with {include-group = "name"}.
    dependency_groups = document.get("dependency-groups", {})
    if isinstance(dependency_groups, dict):
        for name, group in dependency_groups.items():
            if isinstance(group, list):
                for item in group:
                    if isinstance(item, dict):
                        included = item.get("include-group")
                        if (
                            not isinstance(included, str)
                            or included not in dependency_groups
                        ):
                            result.warn_private(
                                f"{path}: invalid dependency group reference",
                                repr(item),
                            )
                group = [item for item in group if not isinstance(item, dict)]
            groups.append((name, f"group:{_label(name)}", group))
    else:
        result.warnings.append(f"{path}: dependency-groups must be a table")
    groups += [(k, f"group:{_label(k)}", v) for k, v in _tool_groups(tools)]
    for name, group, requirements in groups:
        label = name if _label(name) == name else "dependency group"
        if not isinstance(requirements, list):
            result.warn_private(f"{path}: {label} must be an array", name)
            continue
        for requirement in requirements:
            if isinstance(requirement, str):
                _add_requirement(
                    requirement,
                    result,
                    str(path),
                    locations.get(requirement, 1) + first_line - 1,
                    group=group,
                    own_name=own_name,
                )
            else:
                result.warn_private(f"{path}: {label} entries must be strings", name)
    _uv_constraints(tools, result, path)
    _add_poetry(tools, result, path, text)
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or not all(
        isinstance(item, str) for item in dynamic
    ):
        result.warnings.append(f"{path}: dynamic must be an array of strings")
    else:
        for kind in ("dependencies", "optional-dependencies"):
            if kind not in dynamic:
                continue
            files = _requirement_files(tools, kind)
            if files is None:
                result.warnings.append(
                    f"{path}: dynamic dependencies cannot be determined statically ({kind})"
                )
                continue
            for group, name in files:
                if not re.fullmatch(r"[A-Za-z0-9_.\-/]+", name) or name.startswith("/"):
                    result.warn_private(
                        f"{path}: invalid dynamic requirements file", name
                    )
                    continue
                # Read like an include: the file must stay inside the project.
                _merge(
                    result,
                    extract_requirements(
                        path.parent / name,
                        path.parent,
                        compare_warnings=compare_warnings,
                        group=group,
                    ),
                )
    _restrict_sources(tools, result, path)
    if (
        _table(tools, "uv").get("prerelease") == "allow"
        or _table(tools, "pdm", "resolution").get("allow-prereleases") is True
    ):
        result.transform(lambda t: replace(t, prereleases=True))
    return result


def _uv_constraints(tools: dict, result: ExtractionResult, path: Path) -> None:
    """uv's constraint-dependencies limit versions without installing anything."""
    entries = _table(tools, "uv").get("constraint-dependencies", [])
    for entry in entries if isinstance(entries, list) else [None]:
        try:
            requirement = _parse_requirement(entry)
            marker = normalized_marker(str(requirement.marker or ""))
        except (TypeError, ValueError, RecursionError):
            result.warn_private(f"{path}: invalid uv constraint", repr(entry))
            continue
        name = canonicalize_name(requirement.name)
        result.constraints.append(Constraint(name, str(requirement.specifier), marker))
    result.transform(lambda t: _constrained(t, result))


def _python_files(path: Path, result: ExtractionResult) -> list[Path]:
    """All .py files under ``path``, skipping virtualenvs, hidden folders and symlinks."""
    if not path.is_dir():
        return [path]
    found = []

    def on_error(exc: OSError) -> None:
        result.warnings.append(str(exc))

    for root, directories, names in os.walk(path, onerror=on_error, followlinks=False):
        directories[:] = sorted(
            d
            for d in directories
            if d not in SKIPPED_DIRECTORIES
            and not d.startswith(".")
            and not (Path(root) / d).is_symlink()
        )
        found.extend(
            Path(root) / name for name in sorted(names) if name.endswith(".py")
        )
    return found


def _collect_imports(
    source: Path, result: ExtractionResult, siblings: set[str] | None = None
) -> None:
    """Record the absolute imports in one file."""
    try:
        if source.is_symlink():
            result.warnings.append(f"{source}: symbolic link was not scanned")
            return
        content = _read_bounded(source)
        with warnings.catch_warnings():
            # Bad escapes in other people's code raise SyntaxWarning. Keep it quiet.
            warnings.simplefilter("ignore")
            tree = ast.parse(content, filename=str(source))
    except (
        OSError,
        SyntaxError,
        ValueError,
        RecursionError,
        LookupError,
        OverflowError,
        SystemError,
    ) as exc:
        line = getattr(exc, "lineno", None)
        where = f"{source}:{line}" if line else str(source)
        result.warnings.append(
            f"{where}: could not read Python source ({type(exc).__name__})"
        )
        return

    def record(module: str, line: int) -> None:
        if siblings and module.partition(".")[0] in siblings:
            return
        result.add(_import_name(module), str(source), line)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                record(alias.name, node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if _import_map().get(node.module.partition(".")[0], "") is None:
                for alias in node.names:
                    record(f"{node.module}.{alias.name}", node.lineno)
            else:
                record(node.module, node.lineno)


def _import_name(module: str) -> str:
    """Return the top-level name, or a longer one the import map knows.

    ``google`` is shared by many distributions, so ``google.protobuf`` is kept
    whole and maps to protobuf, while ``yaml.loader`` is just ``yaml``.
    """
    top = module.partition(".")[0]
    if _import_map().get(top, "") is not None:
        return top
    parts = module.split(".", _max_import_depth())
    for size in range(min(len(parts), _max_import_depth()), 1, -1):
        candidate = ".".join(parts[:size])
        if candidate in _import_map():
            return candidate
    return top


@cache
def _max_import_depth() -> int:
    return max(name.count(".") for name in _import_map()) + 1


def extract_imports(path: Path) -> ExtractionResult:
    """Imports from every .py file under ``path``."""
    result = ExtractionResult()
    for source in _python_files(path, result):
        _collect_imports(source, result)
    return result


@cache
def _import_map() -> dict[str, str | None]:
    """Import name to PyPI name, e.g. yaml -> PyYAML."""
    return json.loads(
        files("pipsentry").joinpath("data/import-map.json").read_text(encoding="utf-8")
    )


def map_imports_to_packages(imports: set[str], local_modules: set[str]) -> set[str]:
    """Turn import names into PyPI names, dropping stdlib and local modules.

    A null in the map (``google``, ``azure``) means lots of projects share that
    name, so we don't guess. Guessing would scan the wrong package.
    """
    mapping = _import_map()
    found = set()
    for name in imports:
        top = name.split(".")[0]
        if top in sys.stdlib_module_names or top in local_modules:
            continue
        package = mapping.get(name, name)
        if package is not None:
            found.add(package)
    return found


def extract_source(path: Path) -> ExtractionResult:
    """Dependencies of a source tree, worked out from its imports."""
    found = ExtractionResult()
    sources = _python_files(path, found)
    siblings: dict[Path, set[str]] = {}
    for source in sources:
        if not source.is_symlink():
            siblings.setdefault(source.parent, set()).add(source.stem)
    for source in sources:
        _collect_imports(source, found, siblings.get(source.parent))
    local_modules = set()
    root = path if path.is_dir() else path.parent
    try:
        # Sibling modules and namespace packages (folders without __init__.py).
        for import_root in (root, root / "src"):
            if import_root.is_dir():
                local_modules.update(
                    p.name.partition(".")[0]
                    for p in import_root.iterdir()
                    if p.name.endswith(LOCAL_SUFFIXES) and not p.is_symlink()
                )
                local_modules.update(
                    p.name
                    for p in import_root.iterdir()
                    if p.is_dir() and p.name.isidentifier() and not p.is_symlink()
                )
    except OSError as exc:
        found.warnings.append(f"{root}: {exc}")
    result = ExtractionResult(warnings=found.warnings)
    for name in sorted(found.packages):
        packages = map_imports_to_packages({name}, local_modules)
        if not packages and _import_map().get(name, "") is None:
            path, line = found.origins[name]
            result.warnings.append(
                f"{path}:{line}: cannot tell which PyPI project provides "
                f"'{name}' imports; check this dependency manually"
            )
        for package in packages:
            if _project_name(package):
                result.add(package, *found.origins[name])
    return result


def _project_name(name: str) -> bool:
    """True for a valid PyPI project name.

    Private imports such as _typeshed (type checkers only) or a project's own
    compiled _speedups can't be PyPI projects, unless the import map knows them.
    """
    try:
        canonicalize_name(name, validate=True)
    except InvalidName:
        return False
    return True


def extract_project(path: Path) -> ExtractionResult:
    """What a folder declares, then imports that nothing declares as weak guesses."""
    from pipsentry.manifests import extract_script, read_manifests

    if path.is_dir():
        result = read_manifests(path)
    else:
        result = extract_script(path)
    declared = {canonicalize_name(t.name) for t in result.declarations}
    imports = extract_source(path)
    for target, where in imports.declarations.items():
        if canonicalize_name(target.name) not in declared:
            result.add_target(replace(target, guessed=True), where)
    for warning in imports.warnings:
        # A shared namespace such as google is explained by a declared google-* project.
        match = _AMBIGUOUS.search(warning)
        if match and any(name.startswith(match[1] + "-") for name in declared):
            continue
        result.warnings.append(warning)
    return result


_AMBIGUOUS = re.compile(
    r"cannot tell which PyPI project provides '([^'.]+)[^']*' imports"
)
