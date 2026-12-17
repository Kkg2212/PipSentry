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
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import cache
from importlib.resources import files
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import Version

from pipsentry.locks import MAX_LOCK, is_lock, locked_target
from pipsentry.models import Target
from pipsentry.poetry import dependency_specifiers

MAX_FILE = 2 * 1024 * 1024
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

    def add(
        self,
        name: str,
        path: str,
        line: int,
        specifier: str = "",
        hashes: frozenset[str] = frozenset(),
        public: bool = True,
    ) -> None:
        """Record a name and where it was first declared.

        ``Django`` and ``django`` are the same project on PyPI, so the second
        spelling is ignored instead of being scanned twice.
        """
        name = self._spellings.setdefault(canonicalize_name(name), name)
        self.packages.add(name)
        self.origins.setdefault(name, (path, line))
        self.declarations.setdefault(
            Target(name, specifier, hashes, public), (path, line)
        )


def is_manifest(path: Path) -> bool:
    """Requirements files and pyproject.toml. Keep in sync with .pre-commit-hooks.yaml."""
    if path.name == "pyproject.toml" or is_lock(path):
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


def _add_requirement(
    text: str,
    result: ExtractionResult,
    path: str,
    line: int,
    hashes: frozenset[str] = frozenset(),
) -> None:
    """Parse one PEP 508 requirement and record its name."""
    try:
        if len(text) > 16384:
            raise InvalidRequirement("Requirement too long")
        requirement = Requirement(text)
        for clause in requirement.specifier:
            if clause.operator == "===":
                Version(clause.version)
    except (ValueError, RecursionError):
        result.warn_private(f"{path}:{line}: could not parse requirement", text)
        return
    result.add(
        requirement.name,
        path,
        line,
        str(requirement.specifier),
        hashes,
        public=not requirement.url,
    )
    if requirement.url:
        result.warn_private(
            f"{path}:{line}: direct URL is not inspected; public registry lookup skipped",
            text,
        )


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Join lines that end in a backslash, like pip does, keeping line numbers.

    Joining first and numbering afterwards shifts every later line, and then
    SARIF results point at the wrong place.
    """
    pending: str | None = None  # text of a line still being continued
    start = 1
    for number, raw in enumerate(text.splitlines(), 1):
        if pending is None:
            pending, start = "", number
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        yield start, pending + raw
        pending = None
    if pending is not None:
        yield start, pending


# Options that change how pip installs, but not which projects or versions.
HARMLESS_OPTIONS = {
    "--require-hashes",
    "--prefer-binary",
    "--only-binary",
    "--no-binary",
}
# Compiled modules and stubs that a project builds or ships itself.
LOCAL_SUFFIXES = (".py", ".pyi", ".pyx", ".pxd", ".so", ".pyd")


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


def extract_requirements(
    path: Path, boundary: Path | None = None, *, compare_warnings: bool = False
) -> ExtractionResult:
    """Read a requirements file plus anything it pulls in with -r or -c.

    Includes must stay inside ``boundary`` (by default the file's folder).
    Report a bad include at the referring line so its value stays private.
    """
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    visited: set[Path] = set()
    restricted = False
    try:
        base = Path(os.path.abspath(boundary or path.parent))
        allowed = base.resolve()
    except (OSError, RuntimeError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return result

    def read_file(parent: Path, target: str, location: str, depth: int = 0) -> None:
        nonlocal restricted
        try:
            # Never resolve a UNC share or walk through an untrusted link.
            if target.replace("\\", "/").startswith("//"):
                raise ValueError
            current = Path(os.path.abspath(parent / target))
            if current.is_relative_to(base):
                current = allowed / current.relative_to(base)
        except (OSError, RuntimeError, ValueError):
            result.warn_private(f"{location}: invalid requirements path", target)
            return
        if not current.is_relative_to(allowed):
            result.warn_private(
                f"{location}: include escapes project directory", target
            )
            return
        if depth > 64 or len(visited) >= 1000:
            result.warnings.append(f"{location}: requirements include limit exceeded")
            return
        if current in visited:
            return
        visited.add(current)
        try:
            component = allowed
            for part in current.relative_to(allowed).parts:
                component /= part
                try:
                    info = component.lstat()
                except FileNotFoundError:
                    raise ValueError("not a regular file") from None
                if is_link(info):
                    result.warn_private(
                        f"{location}: linked requirements file is not inspected", target
                    )
                    return
            text = _read_bounded(current).decode("utf-8-sig")
        except OSError as exc:
            result.warn_private(
                f"{location}: could not read file ({type(exc).__name__})", target
            )
            return
        except ValueError as exc:
            result.warn_private(f"{location}: {exc}", target)
            return
        for number, raw in _logical_lines(text):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "#" in line:
                line = re.split(r"\s+#", line, maxsplit=1)[0].rstrip()
            source = f"{current}:{number}"
            parts = line.split(maxsplit=1)
            if parts[0] in ("-r", "--requirement", "-c", "--constraint"):
                target = parts[1] if len(parts) == 2 else ""
            elif line.startswith(("-r", "-c")):
                target = line[2:].strip()
            elif line.startswith(("--requirement=", "--constraint=")):
                target = line.split("=", 1)[1].strip()
            elif line.split(maxsplit=1)[0].partition("=")[0] in HARMLESS_OPTIONS:
                continue
            elif line.startswith("-"):
                option = _safe_option_name(line)
                if option in {
                    "--index-url",
                    "-i",
                    "--extra-index-url",
                    "--no-index",
                    "--find-links",
                    "-f",
                }:
                    restricted = True
                message = f"{source}: unsupported pip option"
                result.warn_private(f"{message}: {option}" if option else message, line)
                continue
            else:
                # Hashes are pip options, not part of PEP 508 requirement syntax.
                hashes = set()
                if "--hash" in line:
                    line, *values = re.split(r"\s+--hash(?:=|\s+)", line)
                    for value in values:
                        if not re.fullmatch(r"sha256:[a-fA-F0-9]{64}", value.strip()):
                            result.warn_private(
                                f"{source}: invalid or unsupported hash (expected SHA-256)",
                                raw,
                            )
                            break
                        hashes.add(value.strip()[7:].lower())
                _add_requirement(line, result, str(current), number, frozenset(hashes))
                continue

            if not target:
                result.warnings.append(f"{source}: missing included file")
            elif "://" in target or target.startswith("//"):
                # A URL turned into a Path would appear in filesystem errors.
                result.warn_private(f"{source}: remote include is not inspected", line)
            else:
                read_file(current.parent, target, source, depth + 1)

    read_file(path.parent, path.name, str(path))
    if restricted:
        # Options apply across includes, even when declared after the packages.
        result.declarations = {
            replace(t, public=False): loc for t, loc in result.declarations.items()
        }
    return result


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
            result.add(target.name, str(path), number, target.specifier, target.hashes)
    return result


def extract_manifest(
    path: Path, boundary: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    if path.name == "pyproject.toml":
        return extract_pyproject(path, compare_warnings=compare_warnings)
    if is_lock(path):
        return extract_lock(path, compare_warnings=compare_warnings)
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


def _merge(result: ExtractionResult, other: ExtractionResult) -> None:
    """Add another file's declarations and warnings, keeping private digests."""
    for target, (where, line) in other.declarations.items():
        result.add(
            target.name, where, line, target.specifier, target.hashes, target.public
        )
    for index, warning in enumerate(other.warnings):
        digest = (other.warning_digests or {}).get(index)
        if result.warning_digests is not None and digest is not None:
            result.warning_digests[len(result.warnings)] = digest
        result.warnings.append(warning)


def _tool_groups(tools: dict) -> list[tuple[str, object]]:
    """PEP 508 lists that uv, PDM and Flit keep outside the [project] table."""
    uv = _table(tools, "uv")
    groups = [
        (f"tool.uv.{key}", uv[key])
        for key in (
            "dev-dependencies",
            "constraint-dependencies",
            "override-dependencies",
        )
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
        ("tool.poetry.dependencies", poetry.get("dependencies")),
        ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies")),
    ]
    for name, group in _table(poetry, "group").items():
        tables.append(
            (
                f"tool.poetry.group.{name}.dependencies",
                _table(group).get("dependencies"),
            )
        )
    lines = None
    for label, table in tables:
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
                specifiers, public = dependency_specifiers(value)
                for specifier in specifiers:
                    requirement = Requirement(name + specifier)
                    result.add(
                        requirement.name,
                        str(path),
                        line,
                        str(requirement.specifier),
                        public=public,
                    )
            except (ValueError, RecursionError):
                result.warn_private(
                    f"{path}: {label} has a git, path, URL or unsupported "
                    "dependency; verify manually",
                    repr((name, value)),
                )


def _requirement_files(tools: dict, field: str) -> list[str] | None:
    """Files named for dynamic dependencies (setuptools or hatch-requirements-txt)."""
    setuptools = _table(tools, "setuptools", "dynamic").get(field)
    hatch = _table(tools, "hatch", "metadata", "hooks", "requirements_txt")
    if field == "dependencies":
        candidates = [_table(setuptools).get("file"), hatch.get("files")]
    else:
        candidates = [_table(v).get("file") for v in _table(setuptools).values()]
        candidates += list(_table(hatch, "optional-dependencies").values())
    files = []
    for value in filter(None, candidates):
        values = [value] if isinstance(value, str) else value
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return None
        files += values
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
    if (
        {"index-url", "extra-index-url", "find-links", "no-index"}.intersection(
            {*uv, *pip}
        )
        or not isinstance(indexes, list)
        or not all(_table(i).get("explicit") is True for i in indexes)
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
        result.declarations = {
            t: loc
            for t, loc in result.declarations.items()
            if canonicalize_name(t.name) not in local
        }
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
        result.declarations = {
            replace(t, public=False)
            if restricted or canonicalize_name(t.name) in private
            else t: loc
            for t, loc in result.declarations.items()
        }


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
    locations = _string_lines(text)
    project = document.get("project", {})
    if not isinstance(project, dict):
        result.warnings.append(f"{path}: project must be a table")
        return result
    tools = document.get("tool", {})
    if not isinstance(tools, dict):
        result.warnings.append(f"{path}: tool must be a table")
        tools = {}
    groups = [("dependencies", project.get("dependencies", []))]
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        groups.extend(optional.items())
    else:
        result.warnings.append(f"{path}: optional-dependencies must be a table")
    # Build requirements are downloaded and run by pip when building the project.
    build = document.get("build-system", {})
    if isinstance(build, dict):
        groups.append(("build-system.requires", build.get("requires", [])))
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
            groups.append((name, group))
    else:
        result.warnings.append(f"{path}: dependency-groups must be a table")
    groups += _tool_groups(tools)
    for name, group in groups:
        # An arbitrary TOML key could itself be a URL or a pasted assignment.
        label = name if re.fullmatch(r"[A-Za-z0-9_.-]+", name) else "dependency group"
        if not isinstance(group, list):
            result.warn_private(f"{path}: {label} must be an array", name)
            continue
        for requirement in group:
            if isinstance(requirement, str):
                _add_requirement(
                    requirement, result, str(path), locations.get(requirement, 1)
                )
            else:
                result.warn_private(f"{path}: {label} entries must be strings", name)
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
            for name in files:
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
                    ),
                )
    _restrict_sources(tools, result, path)
    return result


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
