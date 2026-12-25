"""Dependency declarations outside requirements files, pyproject.toml and TOML locks.

setup.cfg, literal lists in setup.py, PEP 723 script blocks and Pipfile.lock. All of
them are parsed as data. A setup.py that computes its dependencies is reported.
"""

from __future__ import annotations

import ast
import configparser
import json
import os
import re
import warnings
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.extract import (
    MAX_FILE,
    SKIPPED_DIRECTORIES,
    ExtractionResult,
    _add_requirement,
    _label,
    _merge,
    _read_bounded,
    extract_manifest,
    extract_pyproject,
    extract_requirements,
    is_manifest,
    read_pyproject,
)
from pipsentry.locks import MAX_LOCK, is_lock, is_public_index
from pipsentry.reqformat import normalized_marker

_SCRIPT_BLOCK = re.compile(
    r"(?m)^# /// (?P<type>[a-zA-Z0-9-]+)$\s(?P<content>(^#(| .*)$\s)+)^# ///$"
)
MAX_MANIFESTS = 2000


def _new(compare_warnings: bool) -> ExtractionResult:
    return ExtractionResult(warning_digests={} if compare_warnings else None)


def _items(value: str) -> Iterator[str]:
    """setuptools' list-semi type: one item per line, or separated by semicolons."""
    for item in value.splitlines() if "\n" in value else value.split(";"):
        if (item := item.strip()) and not item.startswith("#"):
            yield item


def extract_setup_cfg(
    path: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    """setuptools' [options] and [options.extras_require]. Other sections are ignored."""
    result = _new(compare_warnings)
    parser = configparser.RawConfigParser(strict=False)
    try:
        text = _read_bounded(path).decode("utf-8-sig")
        parser.read_string(text)
    except (OSError, ValueError, configparser.Error, RecursionError) as exc:
        # Parser errors repeat the offending line.
        result.warnings.append(
            f"{path}: could not read setup.cfg ({type(exc).__name__})"
        )
        return result
    lines: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), 1):
        for part in (line, line.partition("=")[2]):
            for item in (part.strip(), *map(str.strip, part.split(";"))):
                lines.setdefault(item, number)
    own_name = parser.get("metadata", "name", fallback=None)
    own_name = canonicalize_name(own_name) if own_name else None
    fields = [
        ("options", "install_requires", ""),
        ("options", "setup_requires", "build-system"),
        ("options", "tests_require", "group:tests_require"),
    ]
    if parser.has_section("options.extras_require"):
        fields += [
            ("options.extras_require", key, f"extra:{_label(key)}")
            for key in parser.options("options.extras_require")
        ]
    for section, key, group in fields:
        value = parser.get(section, key, fallback=None)
        if not value:
            continue
        if value.strip().startswith("file:"):
            for name in value.strip().removeprefix("file:").split(","):
                name = name.strip()
                if not re.fullmatch(r"[A-Za-z0-9_.\-/]+", name) or name.startswith("/"):
                    result.warn_private(f"{path}: invalid requirements file", name)
                    continue
                _merge(
                    result,
                    extract_requirements(
                        path.parent / name,
                        path.parent,
                        compare_warnings=compare_warnings,
                        group=group,
                    ),
                )
            continue
        for item in _items(value):
            _add_requirement(
                item,
                result,
                str(path),
                lines.get(item, 1),
                group=group,
                own_name=own_name,
            )
    return result


def _literal_strings(node: ast.expr | None, names: dict[str, ast.expr]) -> list | None:
    """[(text, line)] for a list of string literals, following one level of names."""
    if isinstance(node, ast.Name):
        node = names.get(node.id)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [(item, node.lineno) for item in _items(node.value + "\n")]
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    found = []
    for item in node.elts:
        if not isinstance(item, ast.Constant) or not isinstance(item.value, str):
            return None
        found.append((item.value, item.lineno))
    return found


def extract_setup_py(path: Path, *, compare_warnings: bool = False) -> ExtractionResult:
    """Read literal dependency lists passed to setup(). The file is never run."""
    result = _new(compare_warnings)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(_read_bounded(path))
    except (OSError, ValueError, SyntaxError, RecursionError, MemoryError) as exc:
        result.warnings.append(
            f"{path}: could not read setup.py ({type(exc).__name__})"
        )
        return result
    names = {}
    calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                # A name assigned twice has no single static value.
                names[name] = ast.Pass() if name in names else node.value
        elif isinstance(node, ast.Call):
            called = getattr(node.func, "id", getattr(node.func, "attr", ""))
            if called == "setup":
                calls.append(node)
    for call in calls:
        fields = {
            "install_requires": "",
            "setup_requires": "build-system",
            "tests_require": "group:tests_require",
        }
        dynamic = any(keyword.arg is None for keyword in call.keywords)
        lists = []
        for keyword in call.keywords:
            if keyword.arg in fields:
                found = _literal_strings(keyword.value, names)
                lists.append((fields[keyword.arg], found))
            elif keyword.arg == "extras_require":
                value = keyword.value
                if isinstance(value, ast.Name):
                    value = names.get(value.id)
                if not isinstance(value, ast.Dict):
                    dynamic = True
                    continue
                for key, item in zip(value.keys, value.values, strict=True):
                    label = key.value if isinstance(key, ast.Constant) else None
                    if not isinstance(label, str):
                        dynamic = True
                        continue
                    group = f"extra:{_label(label.partition(':')[0])}"
                    lists.append((group, _literal_strings(item, names)))
        for group, found in lists:
            if found is None:
                dynamic = True
                continue
            for text, line in found:
                _add_requirement(text, result, str(path), line, group=group)
        if dynamic:
            result.warnings.append(
                f"{path}:{call.lineno}: setup() computes dependencies, which cannot be "
                "determined without running it"
            )
    return result


def extract_project_metadata(
    folder: Path, extras: set[str], location: str, *, compare_warnings: bool = False
) -> ExtractionResult:
    """What installing a local project pulls in: runtime, build and chosen extras."""
    result = _new(compare_warnings)
    found = False
    for name, reader in (
        ("pyproject.toml", extract_pyproject),
        ("setup.cfg", extract_setup_cfg),
        ("setup.py", extract_setup_py),
    ):
        path = folder / name
        if path.is_file() and not path.is_symlink():
            found = True
            _merge(result, reader(path, compare_warnings=compare_warnings))
    if not found:
        result.warnings.append(f"{location}: local project has no build configuration")
    wanted = {"", "build-system", *(f"extra:{extra}" for extra in extras)}

    def keep(target):
        kind, _, name = target.group.partition(":")
        group = f"{kind}:{canonicalize_name(name)}" if name else target.group
        if group not in wanted:
            return None
        return replace(target, group="" if kind == "extra" else target.group)

    result.transform(keep)
    return result


def script_metadata(text: str) -> tuple[str, int] | None:
    """The PEP 723 ``script`` block and the line its content starts on."""
    blocks = [m for m in _SCRIPT_BLOCK.finditer(text) if m["type"] == "script"]
    if not blocks:
        return None
    if len(blocks) > 1:
        raise ValueError("multiple script metadata blocks")
    content = "".join(
        line[2:] if line.startswith("# ") else line[1:]
        for line in blocks[0]["content"].splitlines(keepends=True)
    )
    return content, text.count("\n", 0, blocks[0].start("content")) + 1


def extract_script(path: Path) -> ExtractionResult:
    """Dependencies in a PEP 723 block. A script without one declares nothing."""
    import tomllib

    result = ExtractionResult()
    try:
        # Same newline handling as Python source.
        text = _read_bounded(path).decode("utf-8-sig", "replace")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        found = script_metadata(text)
        if found is None:
            return result
        content, line = found
        document = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        result.warnings.append(f"{path}: invalid TOML in script metadata")
        return result
    except (OSError, ValueError, RecursionError) as exc:
        if isinstance(exc, OSError) or "regular" in str(exc) or "limit" in str(exc):
            return result  # Reported when the imports are read.
        result.warnings.append(f"{path}: {exc}")
        return result
    tools = document.get("tool")
    project = {"dependencies": document.get("dependencies", [])}
    return read_pyproject(
        {"project": project, "tool": tools if isinstance(tools, dict) else {}},
        content,
        path,
        result,
        first_line=line,
    )


def _json_lines(text: str) -> dict[tuple[str, str], int]:
    """Line of each package in a Pipfile.lock, which pipenv writes indented."""
    lines = {}
    section = ""
    pattern = re.compile(r'^(\s*)"([^"\\]+)"\s*:\s*\{')
    depth = 0
    for number, line in enumerate(text.splitlines(), 1):
        if match := pattern.match(line):
            indent = len(match[1])
            if not section or indent <= depth:
                section, depth = match[2], indent
            else:
                lines.setdefault((section, match[2]), number)
    return lines


def extract_pipfile_lock(
    path: Path, *, compare_warnings: bool = False
) -> ExtractionResult:
    """Pinned packages in a Pipfile.lock, including named category sections."""
    result = _new(compare_warnings)
    try:
        text = _read_bounded(path, MAX_LOCK).decode("utf-8-sig")
        document = json.loads(text)
        if not isinstance(document, dict):
            raise TypeError
        sources = document.get("_meta", {}).get("sources", [])
        urls = {source["name"]: source["url"] for source in sources}
        sections = {k: v for k, v in document.items() if k != "_meta"}
        if not all(isinstance(v, dict) for v in sections.values()):
            raise TypeError
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        result.warnings.append(f"{path}: missing or invalid lockfile package list")
        return result
    default = next(iter(urls), "pypi")
    urls.setdefault("pypi", "https://pypi.org/simple")
    private = not is_public_index(urls[default])
    if private:
        result.warn_private(
            f"{path}: custom pipenv package sources require manual review. "
            "Public lookups skipped",
            repr(sources),
        )
    lines = _json_lines(text)
    for section, packages in sections.items():
        group = "" if section == "default" else f"group:{_label(section)}"
        for name, entry in packages.items():
            line = lines.get((section, name), 1)
            try:
                if not isinstance(entry, dict) or not isinstance(
                    entry.get("version"), str
                ):
                    raise TypeError
                canonicalize_name(name, validate=True)
                [clause] = SpecifierSet(entry["version"])
                if clause.operator != "==":
                    raise ValueError
                pin = str(Version(clause.version))
                if not private and not is_public_index(
                    urls.get(entry.get("index", default))
                ):
                    raise ValueError
                hashes = set()
                for value in entry.get("hashes", []):
                    if not re.fullmatch(r"sha256:[a-fA-F0-9]{64}", value):
                        raise ValueError
                    hashes.add(value[7:].lower())
                result.add(
                    name,
                    str(path),
                    line,
                    "==" + pin,
                    frozenset(hashes),
                    public=not private,
                    extras=frozenset(map(canonicalize_name, entry.get("extras", []))),
                    marker=normalized_marker(entry.get("markers", "")),
                    locked=True,
                    group=group,
                )
            except (ValueError, TypeError, AttributeError):
                result.warn_private(
                    f"{path}:{line}: unsupported source or malformed lock entry; "
                    "verify manually",
                    repr((name, entry)),
                )
    return result


def _manifest_paths(root: Path, result: ExtractionResult) -> list[Path]:
    found = []

    def on_error(exc: OSError) -> None:
        result.warnings.append(str(exc))

    for folder, directories, names in os.walk(
        root, onerror=on_error, followlinks=False
    ):
        directories[:] = sorted(
            d
            for d in directories
            if d not in SKIPPED_DIRECTORIES
            and not d.startswith(".")
            and not (Path(folder) / d).is_symlink()
        )
        for name in sorted(names):
            path = Path(folder) / name
            if is_manifest(path) or name in ("setup.py", "Pipfile"):
                if len(found) >= MAX_MANIFESTS:
                    result.warnings.append(
                        f"{root}: more than {MAX_MANIFESTS} manifests"
                    )
                    return found
                found.append(path)
    return found


def read_manifests(root: Path) -> ExtractionResult:
    """Merge every manifest below ``root``. Lockfile pins replace the ranges beside them."""
    result = ExtractionResult()
    paths = _manifest_paths(root, result)
    parsed = []
    for path in paths:
        if path.name == "Pipfile":
            if not (path.parent / "Pipfile.lock").exists():
                result.warnings.append(
                    f"{path}: Pipfile without a Pipfile.lock is not read"
                )
            continue
        if path.name == "setup.py":
            parsed.append((path, extract_setup_py(path)))
        else:
            parsed.append((path, extract_manifest(path, boundary=root)))
    locked: dict[Path, set[str]] = {}
    for path, found in parsed:
        if is_lock(path):
            names = locked.setdefault(path.parent, set())
            names.update(canonicalize_name(t.name) for t in found.declarations)
    # A file that others use through -c lists limits, not requirements.
    limits = {
        path
        for path, _ in parsed
        if path.suffix in (".txt", ".in") and "constraint" in path.stem.lower()
    }
    for path, found in parsed:
        if path in limits:
            continue
        pinned = set() if is_lock(path) else locked.get(path.parent, set())
        found.transform(
            lambda t, pinned=pinned: (
                None
                if canonicalize_name(t.name) in pinned and t.group != "build-system"
                else t
            )
        )
        _merge(result, found)
    result.warnings = list(dict.fromkeys(result.warnings))
    return result


__all__ = ["MAX_FILE", "extract_script", "extract_setup_cfg", "read_manifests"]
