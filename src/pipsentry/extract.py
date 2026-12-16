"""Work out which packages a project depends on. Nothing gets executed."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
import tomllib
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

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

    def add(self, name: str, path: str, line: int) -> None:
        """Record a name and where it was first declared.

        ``Django`` and ``django`` are the same project on PyPI, so the second
        spelling is ignored instead of being scanned twice.
        """
        name = self._spellings.setdefault(canonicalize_name(name), name)
        self.packages.add(name)
        self.origins.setdefault(name, (path, line))


def is_manifest(path: Path) -> bool:
    """Requirements files and pyproject.toml. Keep in sync with .pre-commit-hooks.yaml."""
    if path.name == "pyproject.toml":
        return True
    return path.suffix in (".txt", ".in") and (
        path.name.startswith("requirements") or path.parent.name == "requirements"
    )


def _read_bounded(path: Path) -> bytes:
    """Read a file, refusing anything over MAX_FILE instead of cutting it short."""
    with path.open("rb") as handle:
        content = handle.read(MAX_FILE + 1)
    if len(content) > MAX_FILE:
        raise ValueError("file exceeds size limit")
    return content


def _add_requirement(text: str, result: ExtractionResult, path: str, line: int) -> None:
    """Parse one PEP 508 requirement and record its name."""
    try:
        requirement = Requirement(text)
    except InvalidRequirement:
        result.warn_private(f"{path}:{line}: could not parse requirement", text)
        return
    result.add(requirement.name, path, line)
    if requirement.url:
        result.warn_private(
            f"{path}:{line}: direct URL is not inspected; only the PyPI name is checked",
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


def _safe_option_name(line: str) -> str:
    """TODO(me): Return only a known pip flag, never its value.

    Recognize -i, -f, --index-url, --extra-index-url and --find-links.
    Handle whitespace, --flag=value and attached short values (-iURL).
    Return "" for anything else. See test_safe_option_names for examples.
    """
    return ""


def extract_requirements(
    path: Path, boundary: Path | None = None, *, compare_warnings: bool = False
) -> ExtractionResult:
    """Read a requirements file plus anything it pulls in with -r or -c.

    Includes must stay inside ``boundary`` (by default the file's folder).
    Report a bad include at the referring line so its value stays private.
    """
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    visited: set[Path] = set()
    try:
        allowed = (boundary or path.parent).resolve()
    except (OSError, RuntimeError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return result

    def read_file(parent: Path, target: str, location: str, depth: int = 0) -> None:
        try:
            current = (parent / target).resolve()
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
            if not current.is_file():
                raise ValueError("not a regular file")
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
            elif line.startswith("-"):
                option = _safe_option_name(line)
                message = f"{source}: unsupported pip option"
                result.warn_private(f"{message}: {option}" if option else message, line)
                continue
            else:
                # Hashes are pip options, not part of PEP 508 requirement syntax.
                if "--hash" in line:
                    line = re.split(r"\s+--hash(?:=|\s)", line, maxsplit=1)[0].rstrip()
                _add_requirement(line, result, str(current), number)
                continue

            if not target:
                result.warnings.append(f"{source}: missing included file")
            elif "://" in target or target.startswith("//"):
                # A URL turned into a Path would appear in filesystem errors.
                result.warn_private(f"{source}: remote include is not inspected", line)
            else:
                read_file(current.parent, target, source, depth + 1)

    read_file(path.parent, path.name, str(path))
    return result


def extract_pyproject(
    path: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    """Every list pip installs from: runtime, optional, build-system and PEP 735 groups."""
    result = ExtractionResult(warning_digests={} if compare_warnings else None)
    try:
        text = _read_bounded(path).decode("utf-8-sig")
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        # Some parser errors repeat keys from the document.
        line = getattr(exc, "lineno", None)
        location = f"{path}:{line}" if line else str(path)
        result.warn_private(f"{location}: invalid TOML", getattr(exc, "msg", str(exc)))
        return result
    except (OSError, UnicodeError, ValueError) as exc:
        result.warnings.append(f"{path}: {exc}")
        return result
    lines = text.splitlines()

    def line_of(requirement: str) -> int:
        """tomllib doesn't report line numbers, so search for the string."""
        for needle in (f'"{requirement}"', f"'{requirement}'", requirement):
            for number, line in enumerate(lines, 1):
                if needle in line:
                    return number
        return 1

    project = document.get("project", {})
    if "project" not in document and "tool" in document:
        result.warnings.append(
            f"{path}: tool-specific dependency declarations are not supported"
        )
    if not isinstance(project, dict):
        result.warnings.append(f"{path}: project must be a table")
        return result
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
    # PEP 735 groups may include other groups with {include-group = "name"}.
    dependency_groups = document.get("dependency-groups", {})
    if isinstance(dependency_groups, dict):
        for name, group in dependency_groups.items():
            if isinstance(group, list):
                group = [item for item in group if not isinstance(item, dict)]
            groups.append((name, group))
    for name, group in groups:
        # An arbitrary TOML key could itself be a URL or a pasted assignment.
        label = name if re.fullmatch(r"[A-Za-z0-9_.-]+", name) else "dependency group"
        if not isinstance(group, list):
            result.warn_private(f"{path}: {label} must be an array", name)
            continue
        for requirement in group:
            if isinstance(requirement, str):
                _add_requirement(requirement, result, str(path), line_of(requirement))
            else:
                result.warn_private(f"{path}: {label} entries must be strings", name)
    dynamic = project.get("dynamic", [])
    if not isinstance(dynamic, list) or not all(
        isinstance(item, str) for item in dynamic
    ):
        result.warnings.append(f"{path}: dynamic must be an array of strings")
    elif "dependencies" in dynamic:
        result.warnings.append(
            f"{path}: dynamic dependencies cannot be determined statically"
        )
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


def _collect_imports(source: Path, result: ExtractionResult) -> None:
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
    except (OSError, SyntaxError, ValueError, RecursionError) as exc:
        result.warnings.append(f"{source}: {exc}")
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                result.add(_import_name(alias.name), str(source), node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            result.add(_import_name(node.module), str(source), node.lineno)


def _import_name(module: str) -> str:
    """Return the top-level name, or a longer one the import map knows.

    ``google`` is shared by many distributions, so ``google.protobuf`` is kept
    whole and maps to protobuf, while ``yaml.loader`` is just ``yaml``.
    """
    parts = module.split(".")
    for size in range(len(parts), 1, -1):
        if ".".join(parts[:size]) in _import_map():
            return ".".join(parts[:size])
    return parts[0]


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
    for source in sources:
        _collect_imports(source, found)
    # Anything defined inside the scanned tree is the project's own code.
    local_modules = {p.stem for p in sources}
    local_modules.update(p.parent.name for p in sources if p.name == "__init__.py")
    root = path if path.is_dir() else path.parent
    try:
        # Sibling modules and namespace packages (folders without __init__.py).
        for import_root in (root, root / "src"):
            if import_root.is_dir():
                local_modules.update(p.stem for p in import_root.glob("*.py"))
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
            result.add(package, *found.origins[name])
    return result
