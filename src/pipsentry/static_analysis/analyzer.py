"""Look for malicious patterns in package archives without unpacking or running them."""

from __future__ import annotations

import hashlib
import io
import keyword
import logging
import lzma
import posixpath
import re
import tarfile
import tempfile
import tomllib
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from pipsentry.models import Finding
from pipsentry.static_analysis.patterns import (
    BACKEND_ROLE,
    DATA_ROLE,
    IMPORT_EXEC,
    INSTALL_HOOK,
    INSTALL_ROLE,
    INSTALL_SCRIPTS,
    MODULE_ROLE,
    PTH_ROLE,
    STARTUP_MODULES,
    STARTUP_ROLE,
    _pth_findings,
    _source_findings,
    analyze_pth,
    analyze_source,
    archive_relative,
    normalized_path,
)
from pipsentry.static_analysis.worker import inspect_archive

if TYPE_CHECKING:
    import requests

    from pipsentry.pypi_client import PyPIClient

__all__ = [
    "StaticAnalysisCheck",
    "analyze_local",
    "analyze_pth",
    "analyze_source",
    "analyze_tar",
    "analyze_wheel",
    "pick_archives",
]
logger = logging.getLogger(__name__)
Reader = Callable[[], bytes]

# Limits are sized from real sdists: numpy is ~20 MiB compressed, botocore expands
# to ~140 MiB and django has ~10,000 archive entries. Expanded data is streamed and
# never written to disk, so these limits bound CPU time rather than disk usage.
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_SOURCE = 2 * 1024 * 1024
# Bigger modules are only read far enough to prove they hold data and no code.
MAX_LARGE = 32 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_MEMBERS = 50000
# A signal scores once however often it appears, so a few examples are enough
# evidence; an archive of millions of hits must not exhaust memory.
MAX_EXAMPLES = 100
# Wheel folders that install into site-packages, like the top of the wheel.
_SITE_SCHEMES = ("purelib", "platlib")


class _BoundedGzip(io.RawIOBase):
    """Decompress gzip on demand and give up after ``MAX_TOTAL`` bytes (zip bombs).

    Like the gzip module pip extracts with, read every member of a multi-member
    file and skip zero padding between members. Otherwise files appended in a
    second member would install without being inspected.
    """

    def __init__(self, handle):
        self.handle = handle
        self.inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.pending = b""
        self.buffer = b""
        self.total = 0

    def readable(self) -> bool:
        return True

    def _next_member(self) -> bool:
        """Start the next member after the current one. False at the end of the file."""
        data = self.inflater.unused_data
        while not (data := data.lstrip(b"\0")):
            data = self.handle.read(65536)
            if not data:
                return False
        self.inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.pending = data
        return True

    def readinto(self, target) -> int:
        while not self.buffer:
            if self.inflater.eof and not self._next_member():
                return 0
            # Feed at most 64 KiB of output at a time, so one small compressed
            # chunk cannot expand into gigabytes of memory.
            data = (
                self.pending or self.inflater.unconsumed_tail or self.handle.read(65536)
            )
            self.pending = b""
            if not data:
                raise EOFError("Compressed archive ended unexpectedly")
            self.buffer = self.inflater.decompress(data, 65536)
            self.total += len(self.buffer)
            if self.total > MAX_TOTAL:
                raise _TooLarge()
        size = min(len(target), len(self.buffer))
        target[:size] = self.buffer[:size]
        self.buffer = self.buffer[size:]
        return size


class _LimitExceeded(Exception):
    """An archive is too big to inspect fully. The message says which limit."""


class _TooLarge(_LimitExceeded):
    def __init__(self) -> None:
        super().__init__("Archive expanded size limit exceeded.")


@dataclass(frozen=True, slots=True)
class BuildScripts:
    """Files a backend runs while building, relative to the project and lower-case."""

    hooks: frozenset[str] = frozenset()
    backends: frozenset[str] = frozenset()


NO_SCRIPTS = BuildScripts()


@dataclass(frozen=True, slots=True)
class _Link:
    """A tar link at a source path. Its content is another member's, or unknown."""

    target: str
    hard: bool


SOURCE_SUFFIXES = (".py", ".pyw", ".pth")


def _build_config(name: str) -> bool:
    """The pyproject.toml pip reads, which case-insensitive file systems also match."""
    path = normalized_path(name)
    return path.count("/") <= 1 and archive_relative(path).lower() == "pyproject.toml"


def _selected(name: str, source_archive: bool = True) -> bool:
    """Python source, .pth files and, in source archives, the build configuration."""
    lowered = normalized_path(name).lower()
    return lowered.endswith(SOURCE_SUFFIXES) or (source_archive and _build_config(name))


def _build_findings(content: bytes, name: str) -> Iterator[Finding]:
    """Surface PEP 517 build code supplied by the project itself."""
    try:
        build = tomllib.loads(content.decode("utf-8-sig")).get("build-system", {})
        if not isinstance(build, dict):
            raise TypeError
        paths = build.get("backend-path", [])
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ValueError
        if paths:
            for entry in paths:
                path = entry.replace("\\", "/")
                if (
                    path.startswith("/")
                    or ".." in path.split("/")
                    or re.match("[A-Za-z]:", path)
                ):
                    yield Finding(
                        "unsafe_build_path",
                        "Build backend path is absolute or uses a parent directory",
                        name,
                    )
                    return
            yield Finding(
                "in_tree_backend",
                "Build runs a backend from this source tree. Review its build hooks.",
                name,
            )
    except (ValueError, TypeError, RecursionError, OverflowError):
        yield Finding("incomplete", "Could not read build configuration", name)


def _table(value: object, *keys: str) -> dict:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _clean_paths(paths: list) -> frozenset[str]:
    clean = set()
    for path in paths:
        if isinstance(path, str) and path and len(path) <= 1024:
            path = normalized_path(path)
            if ".." not in path.split("/") and not re.match("[A-Za-z]:", path):
                clean.add(path.lower())
    return frozenset(clean)


def build_scripts(content: bytes) -> BuildScripts:
    """Scripts besides setup.py that a backend runs while building this project.

    Paths are relative to the project folder and lower-cased, so they compare
    the way case-insensitive file systems open them. Unsafe paths are reported
    by ``_build_findings`` instead.
    """
    try:
        document = tomllib.loads(content.decode("utf-8-sig"))
    except (ValueError, RecursionError, OverflowError):
        return NO_SCRIPTS
    found = []
    hatch = _table(document, "tool", "hatch")
    hook_tables = [_table(hatch, "build", "hooks"), _table(hatch, "metadata", "hooks")]
    for target in _table(hatch, "build", "targets").values():
        hook_tables.append(_table(target, "hooks"))
    for hooks in hook_tables:
        if "custom" in hooks:
            found.append(_table(hooks, "custom").get("path", "hatch_build.py"))
    found.append(_table(document, "tool", "pdm", "build").get("custom-hook"))
    poetry = _table(document, "tool", "poetry").get("build")
    found.append(poetry.get("script") if isinstance(poetry, dict) else poetry)
    # An in-tree backend (PEP 517 backend-path) is imported to run the build.
    backends = []
    build = _table(document, "build-system")
    backend, paths = build.get("build-backend"), build.get("backend-path")
    if isinstance(backend, str) and isinstance(paths, list):
        module = backend.partition(":")[0].strip().replace(".", "/")
        for folder in paths:
            if isinstance(folder, str) and module:
                backends += [f"{folder}/{module}.py", f"{folder}/{module}/__init__.py"]
    return BuildScripts(_clean_paths(found), _clean_paths(backends))


def _wheel_install_path(relative: str) -> str | None:
    """Where a wheel entry lands relative to site-packages, or None if elsewhere."""
    first, _, rest = relative.partition("/")
    if not first.endswith(".data"):
        return relative
    scheme, _, inner = rest.partition("/")
    if scheme in _SITE_SCHEMES:
        return inner
    if scheme == "data":
        # data files install under sys.prefix, which contains site-packages.
        for folder in ("site-packages/", "dist-packages/"):
            if folder in inner:
                return inner.rsplit(folder, 1)[1]
    return None


def _loads_at_startup(path: str, wheel: bool) -> bool:
    """site.py reads .pth files at the top of site-packages, and nowhere below it.

    A file name starting with a dot is skipped. Models saved by PyTorch also use
    the suffix, inside packages, and are only data there.
    """
    relative = archive_relative(path)
    if wheel:
        relative = _wheel_install_path(relative)
    else:
        relative = relative.removeprefix("src/")
        for folder in ("site-packages/", "dist-packages/"):
            if folder in relative:
                relative = relative.rsplit(folder, 1)[1]
    return bool(relative) and "/" not in relative and not relative.startswith(".")


def _role(path: str, wheel: bool, scripts: BuildScripts) -> str:
    """What a normalized member path does once the archive is built or installed."""
    if path.lower().endswith(".pth"):
        return PTH_ROLE if _loads_at_startup(path, wheel) else DATA_ROLE
    relative = archive_relative(path).lower()
    if wheel:
        installed = _wheel_install_path(relative)
        return STARTUP_ROLE if installed in STARTUP_MODULES else MODULE_ROLE
    if relative in INSTALL_SCRIPTS | scripts.hooks:
        return INSTALL_ROLE
    if relative in scripts.backends:
        return BACKEND_ROLE
    return STARTUP_ROLE if relative in STARTUP_MODULES else MODULE_ROLE


def _importable(path: str, wheel: bool, packages: set[str]) -> bool:
    """True if a module path can be imported once installed.

    Source archives also carry vendored tools and helper scripts. Only top-level
    modules and files inside a package (a folder with __init__.py) count, and
    every part of the module name must be an identifier.
    """
    relative = archive_relative(path)
    relative = _wheel_install_path(relative) if wheel else relative.removeprefix("src/")
    if relative is None:
        return False
    parts = relative.split("/")
    names = [*parts[:-1], parts[-1].removesuffix(".py")]
    if not all(name.isidentifier() for name in names):
        return False
    return wheel or len(parts) == 1 or posixpath.dirname(path) in packages


# One file in a big project that Python can't parse is normal (Django ships a
# test file with a deliberate syntax error). Beyond this share of files, or for
# setup.py, we're probably missing real code and the scan counts as incomplete.
MAX_UNREADABLE_SHARE = 0.10


def _tar_scripts(path: Path) -> BuildScripts:
    """Read only the top-level pyproject.toml, so build scripts are known up front.

    A tar stream can't be rewound, and a build script may come before the
    configuration that names it. Errors are left for the full pass to report.
    """
    try:
        with path.open("rb") as handle:
            stream = io.BufferedReader(_BoundedGzip(handle))
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                for index, member in enumerate(archive):
                    if index >= MAX_MEMBERS:
                        break
                    if member.isfile() and _build_config(member.name):
                        reader = archive.extractfile(member)
                        if reader is None or member.size > MAX_SOURCE:
                            break
                        return build_scripts(reader.read(MAX_SOURCE))
    except (
        _LimitExceeded,
        tarfile.TarError,
        OSError,
        EOFError,
        ValueError,
        OverflowError,
        RecursionError,
        zlib.error,
    ):
        pass
    return NO_SCRIPTS


def _call(name: str, analyse: Callable[[], Iterable[Finding]]) -> list[Finding]:
    """How files are analysed outside the worker process: directly."""
    return list(analyse())


def analyze_tar(path: Path, *, guard=_call) -> list[Finding]:
    """Inspect the .py and .pth files of a .tar.gz without extracting it."""
    try:
        scripts = _tar_scripts(path)
        with path.open("rb") as handle:
            stream = io.BufferedReader(_BoundedGzip(handle))
            # "r|" is streaming mode: members are read in order and the
            # decompressed archive is never held in memory as a whole.
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                return _inspect_files(_tar_files(archive), scripts=scripts, guard=guard)
    except _LimitExceeded as exc:
        return [Finding("incomplete", str(exc))]
    except (
        tarfile.TarError,
        OSError,
        EOFError,
        ValueError,
        OverflowError,
        RecursionError,
        zlib.error,
    ) as exc:
        return [
            Finding(
                "incomplete", f"Could not read source archive ({type(exc).__name__})"
            )
        ]


def analyze_wheel(path: Path, label: str = "", *, guard=_call) -> list[Finding]:
    """Inspect the .py and .pth files of a wheel (a zip file) without extracting it.

    Wheel paths don't include the version, so ``label`` (the wheel's file name)
    is put in front of each path to show where a finding came from. Without a
    label the zip is a source distribution.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            scripts = NO_SCRIPTS if label else _zip_scripts(archive)
            return _inspect_files(
                _zip_files(archive, label),
                wheel=bool(label),
                scripts=scripts,
                guard=guard,
            )
    except _LimitExceeded as exc:
        return [Finding("incomplete", str(exc))]
    except (
        zipfile.BadZipFile,
        lzma.LZMAError,
        OverflowError,
        OSError,
        EOFError,
        ValueError,
        zlib.error,
        RecursionError,
        NotImplementedError,  # unsupported compression method
        RuntimeError,  # encrypted entry
    ) as exc:
        return [Finding("incomplete", f"Could not read wheel ({type(exc).__name__})")]


def _zip_scripts(archive: zipfile.ZipFile) -> BuildScripts:
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        return NO_SCRIPTS  # Reported by the full pass.
    for entry in entries:
        if not entry.is_dir() and _build_config(entry.filename):
            if entry.file_size > MAX_SOURCE:
                break
            with archive.open(entry) as stream:
                return build_scripts(stream.read(MAX_SOURCE))
    return NO_SCRIPTS


def _tar_files(archive: tarfile.TarFile) -> Iterator[tuple[str, int, Reader | _Link]]:
    """Yield (name, size, read) for regular source files, and links at source paths."""
    for index, member in enumerate(archive):
        if index >= MAX_MEMBERS:
            raise _LimitExceeded("Archive contains too many entries.")
        if not _selected(member.name):
            continue
        if member.issym() or member.islnk():
            # pip extracts links, so a link named setup.py runs another file.
            yield member.name, 0, _Link(member.linkname, member.islnk())
        elif member.isfile():

            def read(limit: int = MAX_SOURCE + 1, member=member) -> bytes:
                stream = archive.extractfile(member)
                if stream is None:
                    return b""
                with stream:
                    return stream.read(limit)

            yield member.name, member.size, read


def _zip_files(
    archive: zipfile.ZipFile, label: str
) -> Iterator[tuple[str, int, Reader]]:
    """Yield (name, size, read) for source files in a zip archive.

    Installers write zip entries as plain files, so zip links need no handling.
    """
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        raise _LimitExceeded("Archive contains too many entries.")
    prefix = f"{label}/" if label else ""
    for entry in entries:
        if entry.is_dir() or not _selected(entry.filename, not label):
            continue

        # The size in the zip header can lie, so reading is capped as well.
        def read(limit: int = MAX_SOURCE + 1, entry=entry) -> bytes:
            with archive.open(entry) as stream:
                return stream.read(limit)

        yield prefix + entry.filename, entry.file_size, read


# The whole grammar of a generated table: literals, containers and assignments. There
# is no way to call, import, subscript or define anything with these tokens.
_DATA_TOKENS = re.compile(
    rb"""(?:
        [\s;]++ | \#[^\n]*+
      | (?:[rRuUbB]|[bB][rR]|[rR][bB])?+
        (?: \"\"\"(?:[^"\\]|\\.|"(?!""))*+\"\"\"
          | '''(?:[^'\\]|\\.|'(?!''))*+'''
          | "(?:[^"\\\n]|\\.)*+" | '(?:[^'\\\n]|\\.)*+' )
        (?!\s*+[(.\[]) (?!\s*+\\)
      | (?:\d|\.\d)[\w.]*+(?:(?<=[eE])[+-]\d++)?+
      | (?:True|False|None)\b(?!\s*+[(.\[\\])
      | (?!(?:%s)\b)[A-Za-z_]\w*+(?=\s*+(?:=(?!=)|:[^=]|,|\)|\]))
      | [\])}](?!\s*+[(.\[\\]) | [\[({,:=+\-]
    )*+"""
    % b"|".join(k.encode() for k in keyword.kwlist),
    re.VERBOSE | re.DOTALL,
)


def _large_module(content: bytes, name: str) -> Iterator[Finding]:
    """Name an oversized module that is provably only data. Anything else is a gap."""
    if 0 < len(content) <= MAX_LARGE and _DATA_TOKENS.fullmatch(content):
        yield Finding(
            "oversized_data",
            f"{len(content) / 2**20:.1f} MiB module holds only literal data and no "
            "code. Its values were not inspected.",
            name,
        )
    else:
        yield Finding("incomplete", "Source size limit exceeded.", name)


def _link_target(path: str, link: _Link) -> str | None:
    """The member a link reads, or None when it points outside the archive."""
    target = link.target.replace("\\", "/")
    if not link.hard:
        if target.startswith("/"):
            return None
        target = posixpath.join(posixpath.dirname(path), target)
    target = posixpath.normpath(target.lstrip("/"))
    return None if target == ".." or target.startswith("../") else target


def _inspect_files(
    files: Iterator[tuple[str, int, Reader | _Link]],
    *,
    wheel: bool = False,
    scripts: BuildScripts = NO_SCRIPTS,
    guard=_call,
) -> list[Finding]:
    """Consume results as a stream. Cap every category, including parse errors.

    Each path is classified the way pip writes it: ``\\`` separates folders and
    ``.`` segments are dropped, so ``pkg/./setup.py`` is still the build script.
    """
    findings: list[Finding] = []
    counts: dict[str, int] = {}
    unreadable: list[Finding] = []
    blocking = False
    sources = total = 0
    seen = set()
    inspected = set()
    packages = set()
    links: list[tuple[str, str, _Link]] = []
    # Held until every __init__.py is known, then kept only for importable files.
    import_time: list[Finding] = []
    unsafe = None
    duplicate = None

    def keep(finding: Finding) -> None:
        check = finding.check
        counts[check] = counts.get(check, 0) + 1
        if counts[check] <= MAX_EXAMPLES:
            findings.append(finding)

    try:
        for name, size, read in files:
            if len(name) > 2048:
                raise _LimitExceeded("Archive member path is too long.")
            slashed = name.replace("\\", "/")
            if (
                slashed.startswith("/")
                or "//" in slashed
                or ".." in slashed.split("/")
                or re.search(r"(^|/)[a-zA-Z]:/", slashed)
            ):
                unsafe = unsafe or name
            path = normalized_path(name)
            key = path.casefold()
            if key in seen:
                duplicate = duplicate or name
            seen.add(key)
            if posixpath.basename(path) == "__init__.py":
                packages.add(posixpath.dirname(path))
            if isinstance(read, _Link):
                if len(links) < MAX_EXAMPLES:
                    links.append((name, path, read))
                else:
                    raise _LimitExceeded("Archive contains too many source links.")
                continue
            role = _role(path, wheel, scripts)
            if role == DATA_ROLE:
                continue
            large = size > MAX_SOURCE
            content = b"" if large else read()
            if large or len(content) > MAX_SOURCE:
                content = b""
                if role != PTH_ROLE and size <= MAX_LARGE:
                    content = read(MAX_LARGE + 1)
                    total += len(content)
                    if total > MAX_TOTAL:
                        raise _TooLarge()
                sources += role != PTH_ROLE
                for finding in guard(name, partial(_large_module, content, name)):
                    keep(finding)
                continue
            total += len(content)
            if total > MAX_TOTAL:
                raise _TooLarge()
            if not wheel and _build_config(path):
                for finding in _build_findings(content, name):
                    keep(finding)
                continue
            if role == PTH_ROLE:
                for finding in guard(name, partial(_pth_findings, content, name)):
                    if finding.check == "unreadable_source":
                        finding = replace(finding, check="incomplete")
                    keep(finding)
                continue
            sources += 1
            inspected.add(path)
            for finding in guard(name, partial(_source_findings, content, name, role)):
                if finding.check == "unreadable_source":
                    counts["unreadable_source"] = counts.get("unreadable_source", 0) + 1
                    blocking |= role in (INSTALL_ROLE, BACKEND_ROLE, STARTUP_ROLE)
                    if len(unreadable) < MAX_EXAMPLES:
                        unreadable.append(finding)
                elif finding.check == IMPORT_EXEC:
                    if len(import_time) < 10 * MAX_EXAMPLES:
                        import_time.append(finding)
                    elif not counts.get("incomplete"):
                        keep(
                            Finding(
                                "incomplete",
                                "Import-time evidence limit exceeded.",
                                name,
                            )
                        )
                else:
                    keep(finding)
    except _LimitExceeded as exc:
        keep(Finding("incomplete", str(exc)))
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        lzma.LZMAError,
        OSError,
        EOFError,
        ValueError,
        OverflowError,
        RecursionError,
        zlib.error,
        RuntimeError,
    ) as exc:
        # A corrupt late member must not erase evidence from earlier files.
        keep(
            Finding(
                "incomplete", f"Could not read archive member ({type(exc).__name__})"
            )
        )
    for finding in import_time:
        if _importable(normalized_path(finding.file or ""), wheel, packages):
            keep(finding)
    for name, path, link in links:
        # A link to inspected code is fine, unless pip gives it a special role:
        # then that code runs at build or startup time instead of on import.
        target = _link_target(path, link)
        if (
            target not in inspected
            or _build_config(path)
            or _role(path, wheel, scripts) != MODULE_ROLE
        ):
            keep(
                Finding(
                    "linked_source",
                    "Source path is a link, so the installed code was not inspected here",
                    name,
                )
            )
    if unsafe:
        keep(
            Finding(
                "unsafe_archive_path",
                "Archive contains an absolute or parent-relative source path",
                unsafe,
            )
        )
    if duplicate:
        keep(
            Finding(
                "duplicate_source",
                "Multiple archive entries define the same source path",
                duplicate,
            )
        )
    unreadable_count = counts.pop("unreadable_source", 0)
    if unreadable_count:
        # A small number of broken fixtures should not block a large package.
        blocking |= unreadable_count > sources * MAX_UNREADABLE_SHARE
        check = "unreadable_source" if blocking else "skipped_source"
        counts[check] = unreadable_count
        findings.extend(replace(f, check=check) for f in unreadable)
    for check, count in counts.items():
        if count > MAX_EXAMPLES:
            findings.append(
                Finding(check, f"{count - MAX_EXAMPLES} more similar findings omitted.")
            )
    if not (sources or links or counts.get(INSTALL_HOOK) or counts.get("incomplete")):
        findings.append(
            Finding(
                "no_python_code",
                "No Python files to check; compiled code and type stubs aren't analysed.",
            )
        )
    return findings


def pick_archives(files: list[dict]) -> list[dict]:
    """Choose which files of the selected release to inspect.

    The sdist matters because its setup.py runs during ``pip install``. The
    wheel matters because it's what pip usually installs, and nothing forces it
    to contain the same code as the sdist. Of several wheels we take the
    smallest, which is normally the pure-Python one.
    """
    named = [item for item in files if isinstance(item.get("filename"), str)]
    sdists = [
        item
        for item in named
        if item.get("packagetype") == "sdist"
        and item["filename"].endswith((".tar.gz", ".zip"))
    ]
    wheels = [
        item
        for item in named
        if item.get("packagetype") == "bdist_wheel"
        and item["filename"].endswith(".whl")
    ]
    chosen = sorted(
        sdists,
        key=lambda f: (bool(f.get("yanked")), not f["filename"].endswith(".tar.gz")),
    )[:1]
    if wheels:
        wheel = min(wheels, key=lambda f: (bool(f.get("yanked")), _declared_size(f)))
        # A huge wheel (pytorch, tensorflow) only gets picked when there's nothing
        # else, and then _inspect reports it as too big without downloading it.
        if _declared_size(wheel) <= MAX_ARCHIVE or not chosen:
            chosen.append(wheel)
    return chosen


def _declared_size(item: dict) -> int:
    size = item.get("size")
    return size if isinstance(size, int) and size >= 0 else MAX_ARCHIVE + 1


def _fingerprint(finding: Finding) -> tuple:
    """A finding without the archive's top folder, to match sdist and wheel paths.

    ``six-1.17.0/six.py`` in the sdist and ``six-1.17.0-py3-none-any.whl/six.py``
    from the wheel both become ``six.py``, as does ``pkg-1.0/src/six.py``.
    """
    path = archive_relative(finding.file or "")
    if path.partition("/")[0].endswith(".data"):
        path = _wheel_install_path(path) or path
    return finding.check, path.removeprefix("src/"), finding.line, finding.snippet


class StaticAnalysisCheck:
    """Download the selected sdist and wheel from PyPI and inspect them as data."""

    def __init__(self, client: PyPIClient, session: requests.Session | None = None):
        from pipsentry.http import Transport

        self.client = client
        # Share connections and pacing with the client unless a test supplies its own.
        shared = getattr(client, "transport", None)
        self.transport = Transport(session) if session or not shared else shared

    def run(self, package: str, files: list[dict] | None = None) -> list[Finding]:
        """Return static findings, or ``incomplete`` when something couldn't be read."""
        if files is None:
            data = self.client.get(package)
            if data is None:
                return []
            files = data.get("urls", [])
        archives = pick_archives(files)
        if not archives:
            return [
                Finding(
                    "incomplete",
                    "No eligible source distribution or wheel to inspect for this release.",
                )
            ]
        findings = self._inspect(archives[0])
        if len(archives) == 2:
            # Most wheels hold the same code as the sdist. Only report what the
            # wheel adds, which is the interesting part anyway.
            seen = {_fingerprint(finding) for finding in findings}
            findings += [
                finding
                for finding in self._inspect(archives[1])
                if finding.file is None or _fingerprint(finding) not in seen
            ]
        elif archives[0]["packagetype"] == "sdist" and any(
            f.get("packagetype") == "bdist_wheel" for f in files
        ):
            findings.append(
                Finding(
                    "skipped_wheel", "No wheel within the size limit could be selected."
                )
            )
        return findings

    def _inspect(self, item: dict) -> list[Finding]:
        """Download one file into a temporary folder, verify it, then analyse it."""
        from pipsentry.http import FetchError

        filename = item["filename"]
        if not filename.isprintable() or any(c in filename for c in "/\\:@?#"):
            return [Finding("incomplete", "Invalid archive filename.")]
        if isinstance(item.get("size"), int) and item["size"] > MAX_ARCHIVE:
            megabytes = item["size"] // (1024 * 1024)
            limit = MAX_ARCHIVE // (1024 * 1024)
            return [
                Finding(
                    "incomplete",
                    f"{filename} is {megabytes} MiB, over the {limit} MiB download limit.",
                )
            ]
        try:
            url = item.get("url", "")
            parsed = urlparse(url)
            digest = (item.get("digests") or {}).get("sha256")
            if (
                parsed.scheme != "https"
                or parsed.hostname != "files.pythonhosted.org"
                or parsed.port not in (None, 443)
                or parsed.username
                or parsed.password
                or not isinstance(digest, str)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)
            ):
                return [
                    Finding("incomplete", "Download URL or SHA-256 digest is invalid")
                ]
            with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
                target = Path(directory) / "download"
                logger.info("Downloading %s for static analysis", filename)
                sha256 = self._download(url, target)
                if sha256 != digest.lower():
                    return [
                        Finding(
                            "hash_mismatch",
                            f"SHA-256 of {filename} does not match PyPI",
                        )
                    ]
                return inspect_archive(target, filename)
        except (_LimitExceeded, FetchError) as exc:
            return [Finding("incomplete", f"Could not inspect {filename}: {exc}")]
        except (
            OSError,
            ValueError,
            TypeError,
            AttributeError,
        ) as exc:
            # Transport and URL parser errors can include credentials or tokens.
            return [
                Finding(
                    "incomplete", f"Could not inspect {filename}: {type(exc).__name__}"
                )
            ]

    def _download(self, url: str, target: Path) -> str:
        """Save ``url`` to ``target``, capped at MAX_ARCHIVE. Returns its SHA-256."""
        checksum = hashlib.sha256()

        def start() -> Callable[[bytes], object]:
            nonlocal checksum
            checksum = hashlib.sha256()
            output.seek(0)
            output.truncate()

            def write(chunk: bytes) -> None:
                checksum.update(chunk)
                output.write(chunk)

            return write

        with target.open("wb") as output:
            reply = self.transport.fetch(
                url, limit=MAX_ARCHIVE, seconds=120, start=start
            )
        if reply.status != 200:
            raise _LimitExceeded(f"HTTP status {reply.status}")
        return checksum.hexdigest()


def analyze_local(
    path: Path, expected: str | None = None
) -> tuple[list[Finding], str | None]:
    """Inspect a bounded private snapshot so the bytes checked match the digest."""
    try:
        if path.is_symlink() or not path.is_file():
            return [Finding("incomplete", "Expected a regular archive file.")], None
        if path.stat().st_size > MAX_ARCHIVE:
            return [Finding("incomplete", "Local archive size limit exceeded.")], None
        with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
            target = Path(directory) / "archive"
            checksum = hashlib.sha256()
            with path.open("rb") as source, target.open("wb") as output:
                while chunk := source.read(65536):
                    if output.tell() + len(chunk) > MAX_ARCHIVE:
                        return [
                            Finding("incomplete", "Local archive size limit exceeded.")
                        ], None
                    output.write(chunk)
                    checksum.update(chunk)
            digest = checksum.hexdigest()
            if expected and digest != expected.lower():
                return [
                    Finding(
                        "hash_mismatch",
                        "Local file does not match the expected SHA-256.",
                    )
                ], digest
            findings = inspect_archive(target, path.name)
            return findings, digest
    except OSError as exc:
        return [
            Finding(
                "incomplete", f"Could not read local archive ({type(exc).__name__})."
            )
        ], None
