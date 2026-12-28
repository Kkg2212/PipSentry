"""Look for malicious patterns in package archives without unpacking or running them."""

from __future__ import annotations

import functools
import hashlib
import io
import keyword
import logging
import lzma
import posixpath
import re
import sys
import tarfile
import tempfile
import tomllib
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from pipsentry.models import Finding
from pipsentry.scoring import INCOMPLETE_SIGNALS, rate
from pipsentry.static_analysis.behaviour import AUTOMATIC
from pipsentry.static_analysis.facts import (
    NATIVE,
    Examination,
    Facts,
    read_entry_points,
    read_metadata,
    shadowed,
)
from pipsentry.static_analysis.patterns import (
    BACKEND_ROLE,
    DATA_ROLE,
    INSTALL_HOOK,
    INSTALL_ROLE,
    INSTALL_SCRIPTS,
    MODULE_ROLE,
    PTH_ROLE,
    SCRIPT_ROLE,
    STARTUP_MODULES,
    STARTUP_ROLE,
    _pth_findings,
    _source_findings,
    analyze_pth,
    analyze_source,
    archive_relative,
    normalized_path,
    script_findings,
    support_file,
    with_snippet,
)
from pipsentry.static_analysis.pickles import (
    MAX_PICKLE,
    PICKLE_SUFFIXES,
    looks_pickled,
    pickle_findings,
)
from pipsentry.static_analysis.worker import examine_archive as inspect_archive

if TYPE_CHECKING:
    import requests

    from pipsentry.artifacts import Coverage
    from pipsentry.environment import Environment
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
MAX_MODELS = 256 * 1024 * 1024
MAX_SOURCE = 2 * 1024 * 1024
# Bigger modules are only read far enough to prove they hold data and no code.
MAX_LARGE = 32 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_MEMBERS = 50000
# A signal scores once however often it appears, so a few examples are enough
# evidence; an archive of millions of hits must not exhaust memory.
MAX_EXAMPLES = 100
OMITTED = "more similar findings omitted."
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


def _build_requires(content: bytes) -> list[str]:
    try:
        document = tomllib.loads(content.decode("utf-8-sig"))
    except (ValueError, RecursionError, OverflowError):
        return []  # Reported by _build_findings.
    requires = _table(document, "build-system").get("requires", [])
    if not isinstance(requires, list):
        return []
    return [r[:1000] for r in requires if isinstance(r, str)][:200]


# Shell, PowerShell, batch and JavaScript files. None of them run by themselves.
SCRIPT_SUFFIXES = (
    *(".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".vbs"),
    *(".js", ".mjs", ".cjs"),
)
_PYTHON_SCRIPT = re.compile(rb"#!.{0,200}python", re.IGNORECASE)


class _Once:
    """Serves later reads of one member from the first.

    Tar members are read as a stream, so a second read fails. The first reader of a
    member asks for the most: the pickle check reads whole files before the data
    files are kept for the flow analysis.
    """

    def __init__(self, read: Reader):
        self.read, self.data, self.limit = read, b"", -1
        self.crc = getattr(read, "crc", None)

    def __call__(self, limit: int = MAX_SOURCE + 1) -> bytes:
        if self.limit < 0 or (len(self.data) >= self.limit and limit > self.limit):
            self.data, self.limit = self.read(limit), limit
        return self.data[:limit]


class _Members:
    """Everything in an archive that is not a Python module or build file."""

    def __init__(self, facts: Facts, wheel: bool, guard):
        self.facts, self.wheel, self.guard = facts, wheel, guard
        self.models = 0  # bytes of model and data files read for pickles
        self.bytecode: list[tuple[str, str]] = []
        self.paths: set[str] = set()
        self.project = ""

    def _where(self, path: str) -> str:
        relative = archive_relative(path)
        return (_wheel_install_path(relative) or relative) if self.wheel else relative

    def record(self, path: str, size: int, read: Reader) -> None:
        if self.wheel and not self.project and "/" in path:
            label = path.partition("/")[0]
            self.project = re.sub(r"[-_.]+", "-", label.split("-")[0]).lower()
        where = self._where(path)
        self.facts.add_file(where, size, getattr(read, "crc", None))
        self.paths.add(where.casefold())
        if NATIVE.search(where):
            self.facts.native.append(where)

    def checksum(self, path: str, content: bytes) -> None:
        """Tar members have no CRC-32, so compute one for files we read anyway."""
        entry = self.facts.files.get(self._where(path))
        if entry and entry[1] is None:
            entry[1] = zlib.crc32(content)

    def other(self, name: str, path: str, size: int, read: Reader) -> Iterator[Finding]:
        relative = archive_relative(path)
        first, _, rest = relative.partition("/")
        command = self.wheel and first.endswith(".data") and rest.startswith("scripts/")
        lowered = relative.lower()
        if lowered.endswith(".pyc"):
            yield from self._bytecode(name, relative, read)
        elif relative.endswith(".start") and _loads_at_startup(path, self.wheel):
            yield from self._start_file(name, relative, read(MAX_SOURCE + 1))
        elif self.wheel and first.endswith(".dist-info") and rest == "METADATA":
            self.facts.metadata = read_metadata(read(MAX_SOURCE), wheel=True)
        elif self.wheel and first.endswith(".dist-info") and rest == "entry_points.txt":
            yield from self._entry_points(name, read(MAX_SOURCE))
        elif not self.wheel and relative == "PKG-INFO":
            self.facts.metadata = read_metadata(read(MAX_SOURCE), wheel=False)
        elif command or lowered.endswith(SCRIPT_SUFFIXES):
            yield from self._script(name, rest, size, read, command)
        else:
            yield from self.pickled(name, relative, size, read)

    def pickled(self, name: str, relative: str, size: int, read: Reader):
        """A model or data file whose pickle runs code when someone loads it.

        Tar members are read as a stream, so each one is read once.
        """
        if size > MAX_PICKLE or not relative.lower().endswith(PICKLE_SUFFIXES):
            return
        if self.models > MAX_MODELS:
            return
        if self.models + size > MAX_MODELS:
            # Small compressed files can expand to a lot. Unread ones may hold one.
            self.models = MAX_MODELS + 1
            yield Finding(
                "incomplete",
                f"Model and data files over {MAX_MODELS // 2**20} MiB in all were "
                "not read for pickles",
                name,
            )
            return
        content = read(MAX_PICKLE + 1)
        self.models += len(content)
        if len(content) <= MAX_PICKLE and looks_pickled(content[:16], relative):
            where = self._where(relative)
            yield from self.guard(
                name, partial(pickle_findings, content, name, where or relative)
            )

    def _script(self, name, rest, size, read, command) -> Iterator[Finding]:
        if command:
            installed = rest.removeprefix("scripts/")
            self.facts.commands.append(installed)
            if shadowed(installed, self.project):
                yield _shadow_finding(installed, name)
        content = read(MAX_SOURCE + 1)
        if command and content.startswith((b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe")):
            self.facts.native.append(rest)
            return
        if size > MAX_SOURCE or len(content) > MAX_SOURCE:
            # Bundled JavaScript is often this big. A command that runs is not.
            yield Finding(
                "incomplete" if command else "oversized_data",
                "Script over 2 MiB was not inspected.",
                name,
            )
        elif command and (rest.endswith(".py") or _PYTHON_SCRIPT.match(content)):
            yield from self.guard(
                name, partial(_source_findings, content, name, SCRIPT_ROLE)
            )
        else:
            yield from self.guard(
                name, partial(script_findings, content, name, command)
            )

    def _start_file(
        self, name: str, relative: str, content: bytes
    ) -> Iterator[Finding]:
        """PEP 829: each line names a function that Python 3.15 calls at startup."""
        self.facts.startup_files.append(relative)
        if len(content) > MAX_SOURCE:
            yield Finding("incomplete", "Startup file size limit exceeded.", name)
            return
        text = content.decode("utf-8-sig", "replace")
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not re.fullmatch(r"[\w.]+:[\w.]+", line):
                continue  # A comment, or a line that site.py rejects.
            self.facts.startup.append(line)
            yield Finding(
                INSTALL_HOOK,
                f"Startup file runs {line[:200]} each time Python 3.15+ starts",
                name,
                number,
                line[:200],
            )

    def _entry_points(self, name: str, content: bytes) -> Iterator[Finding]:
        try:
            self.facts.entry_points = read_entry_points(content)
        except ValueError as exc:
            yield Finding("incomplete", str(exc), name)
            return
        for group in ("console_scripts", "gui_scripts"):
            for command in self.facts.entry_points.get(group, {}):
                self.facts.commands.append(command)
                if shadowed(command, self.project):
                    yield _shadow_finding(command, name)

    def _bytecode(self, name: str, relative: str, read: Reader) -> Iterator[Finding]:
        if "__pycache__/" not in relative:
            self.bytecode.append((name, relative))
            return
        # PEP 552: hash-based and unchecked, so Python runs it even if it does not
        # match the .py file beside it.
        header = read(16)
        if len(header) >= 8 and int.from_bytes(header[4:8], "little") == 1:
            yield Finding(
                "unchecked_bytecode",
                "Python runs this cached bytecode without comparing it to its source",
                name,
            )

    def finish(self, packages: set[str], sources: bool) -> Iterator[Finding]:
        for name, relative in self.bytecode:
            source = self._where(normalized_path(name))[:-1].casefold()
            folder = posixpath.dirname(normalized_path(name))
            if source not in self.paths and (self.wheel or folder in packages):
                yield Finding(
                    "bytecode_only",
                    "Importable module has bytecode but no source to inspect",
                    name,
                )
        native = self.facts.native
        if native and (self.wheel or sources):
            shown = ", ".join(native[:3]) + (" and others" if len(native) > 3 else "")
            yield Finding(
                "native_code",
                f"{len(native)} native file(s) were not inspected: {shown[:600]}",
            )


_MACHO = (
    *(b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe"),
    *(b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"),
)


def native_program(content: bytes) -> bool:
    """An ELF, Mach-O or Windows program, from its header."""
    if content.startswith(b"\x7fELF") or content[:4] in _MACHO:
        return True
    if not content.startswith(b"MZ") or len(content) < 0x40:
        return False
    offset = int.from_bytes(content[0x3C:0x40], "little")
    return content[offset : offset + 4] == b"PE\0\0"


def _disguised(content: bytes, name: str, path: str) -> Iterator[Finding]:
    """A program saved under a Python file name, to be loaded with ctypes.

    Python cannot run it, so the name only hides it from people and tools.
    """
    if native_program(content):
        yield Finding(
            "disguised_native",
            "A native program is stored under a Python file name",
            name,
            severity="low" if support_file(path) else "high",
        )


def _shadow_finding(command: str, name: str) -> Finding:
    return Finding(
        "shadowed_command",
        f"Installs a command named {command[:100]}, which takes the place of a "
        "well-known tool",
        name,
    )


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


FLOW_LABEL = "Behaviour across files"
# All of a package's source is kept while the archive is read. Bigger ones are rare.
MAX_PROGRAM = 128 * 1024 * 1024
MAX_DATA = 32 * 1024
_DATA_SUFFIXES = (
    *(".txt", ".dat", ".bin", ".pxi", ".in", ".tmpl", ".tpl", ".template", ".version"),
    *("version", ".enc", ".data"),
)


# Tables of pyproject.toml that never change what a wheel holds. Others count.
_OTHER_TOOLS = frozenset(
    [
        "ruff",
        "black",
        "isort",
        "mypy",
        "pyright",
        "basedpyright",
        "ty",
        "pylint",
        "flake8",
        "pytest",
        "coverage",
        "tox",
        "nox",
        "codespell",
        "typos",
        "bandit",
        "vulture",
        "pydocstyle",
        "interrogate",
        "commitizen",
        "towncrier",
        "poe",
        "taskipy",
        "cibuildwheel",
        "semantic_release",
        "bumpversion",
        "bumpver",
        "pixi",
        "djlint",
        "sqlfluff",
        "yapf",
        "autopep8",
        "docformatter",
        "doc8",
        "rstcheck",
        "check-manifest",
        "check-wheel-contents",
    ]
)


def _install_settings(name: str, text: str) -> str:
    """The values that could say what is installed. All the text if it won't parse."""
    if not name.endswith(".toml"):
        return re.sub(r"(?m)^exclude\b.*(?:\n[ \t]+.*)*", "", text)
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):
        return text
    found: list[str] = []

    def walk(value: object, path: tuple[str, ...]) -> None:
        if isinstance(value, dict) and value.get("format") == "sdist":
            return
        if isinstance(value, dict):
            for key, item in value.items():
                skipped = key.startswith(("exclude", "sdist", "omit")) or key in (
                    *("group", "dependency-groups", "dependencies", "dev-dependencies"),
                    *("extras", "envs", "sources", "constraint-dependencies"),
                )
                if not skipped and not (path == ("tool",) and key in _OTHER_TOOLS):
                    found.append(key)
                    walk(item, (*path, key))
        elif isinstance(value, list):
            for item in value:
                walk(item, path)
        elif isinstance(value, str):
            found.append(value)

    walk({k: data[k] for k in ("tool", "build-system") if k in data}, ())
    return "\n".join(found)


class _Program:
    """The Python source of one archive, by the path it is installed at."""

    def __init__(self, wheel: bool):
        self.wheel, self.size, self.dropped, self.data = wheel, 0, 0, 0
        self.files: dict[str, bytes] = {}
        self.names: dict[str, str] = {}
        self.install: list[str] = []
        self.scripts: list[str] = []
        self.config: dict[str, str] = {}  # Build configuration, by file name.
        self.outside: set[str] = set()  # Filled by findings().

    def add(self, path: str, name: str, role: str, content: bytes) -> None:
        self.size += len(content)
        if self.size > MAX_PROGRAM:
            self.dropped += 1
            return
        relative = archive_relative(path)
        where = _wheel_install_path(relative) if self.wheel else relative
        if role == PTH_ROLE:
            where = posixpath.basename(path)
        elif where is None:
            where = relative
            if "/scripts/" in relative:
                self.scripts.append(where)
        if role in (INSTALL_ROLE, BACKEND_ROLE):
            self.install.append(where)
        self.files[where] = content
        self.names[where] = name

    def add_data(self, path: str, name: str, size: int, read: Reader) -> None:
        """Keep small text files, because code can pass one to exec."""
        relative = archive_relative(path)
        if relative == "setup.cfg" and not self.wheel:
            self.config[relative] = read(MAX_SOURCE).decode("utf-8", "replace")
        if (
            size > MAX_DATA
            or self.data > 4 * 1024 * 1024
            or not relative.lower().endswith(_DATA_SUFFIXES)
            or ".dist-info/" in relative
            or ".egg-info/" in relative
        ):
            return
        try:
            content = read(MAX_DATA)
        except (tarfile.TarError, zipfile.BadZipFile, OSError, ValueError, zlib.error):
            return  # The main loop meets damaged archives in files that matter.
        self.data += len(content)
        where = _wheel_install_path(relative) if self.wheel else relative
        if where and where not in self.files:
            self.files[where] = content
            self.names[where] = name

    def package_dirs(self) -> set[str]:
        """Folders that the build configuration names in a setting about installing."""
        config = "\n".join(_install_settings(*item) for item in self.config.items())
        found = set()
        for path in self.files:
            folder = posixpath.dirname(path)
            while folder:
                found.add(folder)
                folder = posixpath.dirname(folder)
        return {
            place
            for folder in found
            if re.search(rf"(?<![\w./-]){re.escape(folder)}(?![\w-])", config)
            for place in (folder, posixpath.dirname(folder))
        }

    def not_installed(self) -> set[str]:
        return {self.names[path] for path in self.outside}

    def findings(self, facts: Facts) -> Iterator[Finding]:
        from pipsentry.static_analysis.flow import analyze_program

        if self.dropped:
            yield Finding(
                "incomplete",
                f"{self.dropped} files were left out when following behaviour: the "
                "package has too much source.",
            )
        commands = [
            entry.partition("[")[0].strip()
            for group in ("console_scripts", "gui_scripts")
            for entry in facts.entry_points.get(group, {}).values()
        ]
        shown = {name: path for path, name in self.names.items()}
        lines: dict[str, list[str]] = {}
        for finding in analyze_program(
            self.files,
            wheel=self.wheel,
            names=self.names,
            install=self.install,
            startup=facts.startup,
            commands=commands,
            scripts=self.scripts,
            package_dirs=self.package_dirs(),
            outside=self.outside,
        ):
            path = shown.get(finding.file or "")
            if path is not None and path not in lines:
                lines[path] = self.files[path].decode("utf-8", "replace").splitlines()
            yield with_snippet(finding, lines[path]) if path else finding


def _call(name: str, analyse: Callable[[], Iterable[Finding]]) -> list[Finding]:
    """How files are analysed outside the worker process: directly."""
    return list(analyse())


def analyze_tar(
    path: Path, *, guard=_call, facts: Facts | None = None
) -> list[Finding]:
    """Inspect the .py and .pth files of a .tar.gz without extracting it."""
    try:
        scripts = _tar_scripts(path)
        with path.open("rb") as handle:
            stream = io.BufferedReader(_BoundedGzip(handle))
            # "r|" is streaming mode: members are read in order and the
            # decompressed archive is never held in memory as a whole.
            with tarfile.open(fileobj=stream, mode="r|", tarinfo=_Header) as archive:
                found = _inspect_files(
                    _tar_files(archive), scripts=scripts, guard=guard, facts=facts
                )
                if any(f.check == "incomplete" and f.file is None for f in found):
                    return found
                try:
                    return [*found, *_rest_of_tar(archive)]
                except (_LimitExceeded, *_DAMAGED) as exc:
                    # What was read before the damage still counts.
                    reason = f"Archive ends unexpectedly ({type(exc).__name__})"
                    return [*found, Finding("incomplete", reason)]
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


def analyze_wheel(
    path: Path,
    label: str = "",
    *,
    guard=_call,
    facts: Facts | None = None,
    only: frozenset[str] | None = None,
) -> list[Finding]:
    """Inspect the .py and .pth files of a wheel (a zip file) without extracting it.

    Wheel paths don't include the version, so ``label`` (the wheel's file name)
    is put in front of each path to show where a finding came from. Without a
    label the zip is a source distribution.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            scripts = NO_SCRIPTS if label else _zip_scripts(archive)
            return _inspect_files(
                _zip_files(archive, label, only),
                wheel=bool(label),
                scripts=scripts,
                guard=guard,
                facts=facts,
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


_DAMAGED = (tarfile.TarError, OSError, EOFError, ValueError, zlib.error)


class _Header(tarfile.TarInfo):
    """Notes a damaged header. tarfile takes one for the end of the archive."""

    damaged = False

    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError):
            archive.damaged = True
            raise


def _rest_of_tar(archive: tarfile.TarFile) -> Iterator[Finding]:
    """Other installers read tar files with other rules, so nothing may be left over."""
    left = getattr(archive, "damaged", False)
    while not left and (block := archive.fileobj.read(65536)):
        left = bool(block.strip(b"\0"))
    if left:
        yield Finding(
            "incomplete",
            "The archive has data after its last readable entry, which another "
            "installer may unpack.",
        )


def _tar_files(archive: tarfile.TarFile) -> Iterator[tuple[str, int, Reader | _Link]]:
    """Yield (name, size, read) for regular source files, and links at source paths."""
    for index, member in enumerate(archive):
        if index >= MAX_MEMBERS:
            raise _LimitExceeded("Archive contains too many entries.")
        if member.issym() or member.islnk():
            if not _selected(member.name):
                continue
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
    archive: zipfile.ZipFile, label: str, only: frozenset[str] | None = None
) -> Iterator[tuple[str, int, Reader]]:
    """Yield (name, size, read) for source files in a zip archive.

    Installers write zip entries as plain files, so zip links need no handling.
    """
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        raise _LimitExceeded("Archive contains too many entries.")
    prefix = f"{label}/" if label else ""
    for entry in entries:
        if entry.is_dir() or (only is not None and entry.filename not in only):
            continue

        # The size in the zip header can lie, so reading is capped as well.
        def read(limit: int = MAX_SOURCE + 1, entry=entry) -> bytes:
            with archive.open(entry) as stream:
                return stream.read(limit)

        read.crc = entry.CRC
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
    facts: Facts | None = None,
) -> list[Finding]:
    """Consume results as a stream. Cap every category, including parse errors.

    Each path is classified the way pip writes it: ``\\`` separates folders and
    ``.`` segments are dropped, so ``pkg/./setup.py`` is still the build script.
    """
    findings: list[Finding] = []
    counts: dict[str, int] = {}
    kept: Counter[tuple[str, str]] = Counter()
    unreadable: list[Finding] = []
    blocking = False
    sources = total = 0
    seen = set()
    inspected = set()
    packages = set()
    links: list[tuple[str, str, _Link]] = []
    # Installed path -> source and shown path, for following behaviour across files.
    program = _Program(wheel)
    unsafe = None
    duplicate = None
    facts = Facts() if facts is None else facts
    members = _Members(facts, wheel, guard)

    def keep(finding: Finding) -> None:
        # Each severity has its own room, so harmless hits cannot crowd out a bad one.
        check, severity = finding.check, finding.severity
        counts[check] = counts.get(check, 0) + 1
        kept[check, severity] += 1
        if kept[check, severity] <= MAX_EXAMPLES:
            findings.append(finding)

    try:
        for name, size, read in files:
            if len(name) > 2048:
                raise _LimitExceeded("Archive member path is too long.")
            path = normalized_path(name)
            if not isinstance(read, _Link):
                members.record(path, size, read)
            if not _selected(name, not wheel):
                read = _Once(read)
                for finding in members.other(name, path, size, read):
                    keep(finding)
                program.add_data(path, name, size, read)
                continue
            slashed = name.replace("\\", "/")
            if (
                slashed.startswith("/")
                or "//" in slashed
                or ".." in slashed.split("/")
                or re.search(r"(^|/)[a-zA-Z]:/", slashed)
            ):
                unsafe = unsafe or name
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
                # PyTorch saves models as .pth files inside packages.
                for finding in members.pickled(
                    name, archive_relative(path), size, read
                ):
                    keep(finding)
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
                for finding in _disguised(content, name, path):
                    keep(finding)
                for finding in guard(name, partial(_large_module, content, name)):
                    keep(finding)
                continue
            total += len(content)
            if total > MAX_TOTAL:
                raise _TooLarge()
            members.checksum(path, content)
            for finding in _disguised(content, name, path):
                keep(finding)
            if not wheel and _build_config(path):
                facts.build_requires = _build_requires(content)
                relative = archive_relative(path)
                program.config[relative] = content.decode("utf-8", "replace")
                for finding in _build_findings(content, name):
                    keep(finding)
                continue
            if role == PTH_ROLE:
                facts.startup_files.append(archive_relative(path))
                program.add(path, name, role, content)
                for finding in guard(name, partial(_pth_findings, content, name)):
                    if finding.check == "unreadable_source":
                        finding = replace(finding, check="incomplete")
                    keep(finding)
                continue
            sources += 1
            inspected.add(path)
            program.add(path, name, role, content)
            for finding in guard(name, partial(_source_findings, content, name, role)):
                if finding.check == "unreadable_source":
                    counts["unreadable_source"] = counts.get("unreadable_source", 0) + 1
                    blocking |= role in (INSTALL_ROLE, BACKEND_ROLE, STARTUP_ROLE)
                    if len(unreadable) < MAX_EXAMPLES:
                        unreadable.append(finding)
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
    local = {(f.check, f.file, f.line): i for i, f in enumerate(findings)}
    for finding in guard(FLOW_LABEL, partial(program.findings, facts)):
        # The followed version of the same evidence knows when the code runs.
        known = local.get((finding.check, finding.file, finding.line))
        if finding.check == "unreadable_source":
            blocking = True
        elif known is not None:
            findings[known] = finding
        else:
            keep(finding)
    # A source archive also carries files that no installation gets.
    away = program.not_installed()
    for index, finding in enumerate(findings):
        if finding.file in away and not finding.severity:
            gap = finding.check == "incomplete"
            check = "skipped_source" if gap else finding.check
            counts["incomplete"] = counts.get("incomplete", 0) - gap
            findings[index] = replace(finding, check=check, severity="low")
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
    for finding in members.finish(packages, bool(sources)):
        keep(finding)
    unreadable_count = counts.pop("unreadable_source", 0)
    if unreadable_count:
        # A small number of broken fixtures should not block a large package, and
        # source archives carry parser tests and templates that are never installed.
        installed = unreadable_count - sum(f.file in away for f in unreadable)
        blocking |= installed > sources * MAX_UNREADABLE_SHARE
        check = "unreadable_source" if blocking else "skipped_source"
        counts[check] = kept[check, ""] = unreadable_count
        findings.extend(replace(f, check=check) for f in unreadable)
    shown = {(f.check, f.severity) for f in findings}
    for (check, severity), count in kept.items():
        # No example left means that following the calls has rated all of them.
        if count > MAX_EXAMPLES and (check, severity) in shown:
            note = f"{count - MAX_EXAMPLES} {OMITTED}"
            findings.append(Finding(check, note, severity=severity))
    if not (sources or links or counts.get(INSTALL_HOOK) or counts.get("incomplete")):
        findings.append(
            Finding(
                "no_python_code",
                "No Python files to check; compiled code and type stubs aren't analysed.",
            )
        )
    return findings


def pick_archives(files: list[dict], env: Environment | None = None) -> list[dict]:
    """Choose which files of the selected release to read in full.

    The sdist matters because its setup.py runs during ``pip install``. The
    wheel matters because it's what pip usually installs, and nothing forces it
    to contain the same code as the sdist. ``env`` picks the wheel pip would
    install there. Without one, or if none fits, take the smallest, which is
    normally the pure-Python one.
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

    def preference(item: dict) -> tuple:
        rank = env.wheel_rank(item["filename"]) if env else None
        fits = (rank is None, rank or 0)
        return bool(item.get("yanked")), fits, _declared_size(item), item["filename"]

    if wheels:
        wheel = min(wheels, key=preference)
        # A huge wheel (pytorch, tensorflow) only gets picked when there's nothing
        # else, and then _inspect reports it as too big without downloading it.
        if _declared_size(wheel) <= MAX_ARCHIVE or not chosen:
            chosen.append(wheel)
    return chosen


def has_usable_wheel(files: list[dict], env: Environment | None) -> bool:
    """True if pip installs one of these wheels in ``env`` rather than building."""
    return env is not None and any(
        f.get("packagetype") == "bdist_wheel"
        and not f.get("yanked")
        and isinstance(f.get("filename"), str)
        and env.wheel_rank(f["filename"]) is not None
        for f in files
    )


def _module_path(path: str) -> str:
    """Without any suffix, so that ``a/b.py`` matches ``a/b.cpython-313-darwin.so``."""
    folder, _, base = path.rpartition("/")
    return f"{folder}/{base.partition('.')[0]}"


def installed_paths(facts: Facts) -> set[str]:
    return {_module_path(path) for path in facts.files}


def in_wheel(name: str, installed: set[str]) -> bool:
    """True if this file of a source archive ends up anywhere in the wheel."""
    parts = archive_relative(name).split("/")
    return any(
        _module_path("/".join(parts[start:])) in installed
        for start in range(len(parts))
    )


def unused_build(finding: Finding, installed: set[str] | None = None) -> Finding:
    """What only the source archive has matters less where pip installs a wheel.

    That is code that builds the package, and files that the wheel does not hold.
    Both still count with ``--no-binary`` or on another system, so they are not
    dropped: a proven chain of behaviour stays worth a review.
    """
    absent = bool(installed and finding.file and not in_wheel(finding.file, installed))
    if finding.trace and installed and not absent:
        # Nothing starts this chain of calls if its first file is not installed.
        first = finding.trace[0].rpartition(":")[0]
        absent = not in_wheel(f"{finding.file.partition('/')[0]}/{first}", installed)
    if finding.context != "install" and not absent:
        return finding
    if finding.check in ("incomplete", "unreadable_source"):
        reason = f"{finding.reason.rstrip('.')}. pip uses the wheel here instead."
        return replace(finding, check="skipped_source", reason=reason)
    rated = rate({"check": finding.check, "severity": finding.severity}).severity
    # Code that is neither installed nor started has nobody to call it.
    starts = finding.context in AUTOMATIC
    severity = "medium" if rated == "high" and starts else "low"
    reason = f"{finding.reason.rstrip('.')}. pip uses the wheel here instead."
    return replace(finding, severity=severity, reason=reason)


def unused_files(findings: list[Finding], installed: set[str] | None) -> list[Finding]:
    """``unused_build`` for a whole source archive, with its notes about omissions.

    A note stands for findings that were cut. They came after the ones that are shown,
    so it is only downgraded if not one of those still counts in full.
    """
    changed = [unused_build(f, installed) for f in findings]
    full = {(f.check, f.severity) for f in changed if f.file}
    for index, finding in enumerate(findings):
        if (
            finding.file is None
            and finding.reason.endswith(OMITTED)
            and (finding.check, finding.severity) not in full
        ):
            gap = finding.check in INCOMPLETE_SIGNALS
            check = "skipped_source" if gap else finding.check
            changed[index] = replace(finding, check=check, severity="low")
    return changed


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


@functools.cache
def engine_version() -> str:
    """Changes whenever the analysis code or the parser does, to retire old results."""
    digest = hashlib.sha256(sys.version.encode())
    for path in sorted(Path(__file__).parent.glob("*.py")):
        digest.update(path.read_bytes())
    return digest.hexdigest()


class StaticAnalysisCheck:
    """Download the files of a release from PyPI and inspect them as data."""

    def __init__(
        self,
        client: PyPIClient,
        session: requests.Session | None = None,
        *,
        env: Environment | None = None,
        all_wheels: bool = False,
    ):
        from pipsentry.http import Transport

        self.client = client
        self.env, self.all_wheels = env, all_wheels
        # Share connections and pacing with the client unless a test supplies its own.
        shared = getattr(client, "transport", None)
        self.transport = Transport(session) if session or not shared else shared
        self.cache = getattr(client, "analysis", None)

    def run(self, package: str, files: list[dict] | None = None) -> list[Finding]:
        """Return static findings, or ``incomplete`` when something couldn't be read."""
        if files is None:
            data = self.client.get(package)
            if data is None:
                return []
            files = data.get("urls", [])
        return self.examine(files)[0]

    def examine(self, files: list[dict]) -> tuple[list[Finding], Coverage]:
        """Findings for every file of a release, and how far each was covered."""
        from pipsentry.artifacts import Artifact, Coverage, WheelComparison

        coverage = Coverage()
        archives = pick_archives(files, self.env)
        if not archives:
            return [
                Finding(
                    "incomplete",
                    "No eligible source distribution or wheel to inspect for this release.",
                )
            ], coverage
        chosen = list(archives)
        others = [
            f
            for f in files
            if f.get("packagetype") == "bdist_wheel" and f not in archives
        ]
        if self.all_wheels:
            chosen, others = chosen + others, []
        findings: list[Finding] = []
        seen: dict[tuple, int] = {}

        def points(finding: Finding) -> int:
            return rate({"check": finding.check, "severity": finding.severity}).points

        def add(items: list[Finding]) -> None:
            # Most wheels hold the same code as the sdist. Report each place once, in
            # the archive where it is most serious.
            before = dict(seen)
            for item in items:
                if item.file is None:
                    if item not in findings:
                        findings.append(item)
                    continue
                key = _fingerprint(item)
                if key not in before:
                    seen[key] = len(findings)
                    findings.append(item)
                elif points(item) > points(findings[before[key]]):
                    findings[before[key]] = item

        primary = None
        usable = has_usable_wheel(files, self.env)
        examined = [(item, self._inspect(item)) for item in chosen]
        installed = None
        for item, examination in examined:
            whole = not any(
                f.check in INCOMPLETE_SIGNALS and f.file is None
                for f in examination.findings
            )
            if item.get("packagetype") == "bdist_wheel" and whole:
                installed = installed_paths(examination.facts)
                break
        for item, examination in examined:
            problem = next(
                (
                    f.reason
                    for f in examination.findings
                    if f.check in ("incomplete", "hash_mismatch") and f.file is None
                ),
                None,
            )
            status = "skipped" if problem else "inspected"
            coverage.artifacts.append(Artifact.of(item, status, problem))
            kind = "sdist" if item.get("packagetype") == "sdist" else "wheel"
            coverage.facts.setdefault(kind, examination.facts)
            found = examination.findings
            if kind == "sdist" and usable:
                found = unused_files(found, installed)
            if kind == "wheel" and primary is None:
                primary = item
            add(found)
        if others and primary is None:
            findings.append(
                Finding(
                    "skipped_wheel", "No wheel within the size limit could be selected."
                )
            )
            coverage.artifacts += [
                Artifact.of(f, "skipped", "Over the download size limit.")
                for f in others
            ]
        elif others:
            comparison = WheelComparison(
                self.transport,
                self.cache,
                lambda path, label, only: inspect_archive(path, label, only),
            )
            extra, records = comparison.run(primary, coverage.facts["wheel"], others)
            add(extra)
            coverage.artifacts += records
            findings.append(
                Finding(
                    "wheels_compared",
                    f"{len(others)} wheel(s) for other environments were compared by "
                    "file list, not read in full. Use --all-wheels to read them.",
                )
            )
        return findings, coverage

    def _inspect(self, item: dict) -> Examination:
        """A result for the same bytes and analyzer is reused."""
        from pipsentry.artifacts import cached

        digest = (item.get("digests") or {}).get("sha256")
        if not isinstance(digest, str):
            return self._download_and_inspect(item)
        return cached(self.cache, item, lambda: self._download_and_inspect(item))

    def _download_and_inspect(self, item: dict) -> Examination:
        """Download one file into a temporary folder, verify it, then analyse it."""
        from pipsentry.http import FetchError

        filename = item["filename"]
        if not filename.isprintable() or any(c in filename for c in "/\\:@?#"):
            return Examination([Finding("incomplete", "Invalid archive filename.")])
        if isinstance(item.get("size"), int) and item["size"] > MAX_ARCHIVE:
            megabytes = item["size"] // (1024 * 1024)
            limit = MAX_ARCHIVE // (1024 * 1024)
            return Examination(
                [
                    Finding(
                        "incomplete",
                        f"{filename} is {megabytes} MiB, over the {limit} MiB download limit.",
                    )
                ]
            )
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
                return Examination(
                    [Finding("incomplete", "Download URL or SHA-256 digest is invalid")]
                )
            with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
                target = Path(directory) / "download"
                logger.info("Downloading %s for static analysis", filename)
                sha256 = self._download(url, target)
                if sha256 != digest.lower():
                    return Examination(
                        [
                            Finding(
                                "hash_mismatch",
                                f"SHA-256 of {filename} does not match PyPI",
                            )
                        ]
                    )
                return inspect_archive(target, filename)
        except (_LimitExceeded, FetchError) as exc:
            return Examination(
                [Finding("incomplete", f"Could not inspect {filename}: {exc}")]
            )
        except (
            OSError,
            ValueError,
            TypeError,
            AttributeError,
        ) as exc:
            # Transport and URL parser errors can include credentials or tokens.
            return Examination(
                [
                    Finding(
                        "incomplete",
                        f"Could not inspect {filename}: {type(exc).__name__}",
                    )
                ]
            )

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
    examination, digest = examine_local(path, expected)
    return examination.findings, digest


def examine_local(
    path: Path, expected: str | None = None
) -> tuple[Examination, str | None]:
    """Inspect a bounded private snapshot so the bytes checked match the digest."""

    def problem(check: str, reason: str) -> Examination:
        return Examination([Finding(check, reason)])

    try:
        if path.is_symlink() or not path.is_file():
            return problem("incomplete", "Expected a regular archive file."), None
        if path.stat().st_size > MAX_ARCHIVE:
            return problem("incomplete", "Local archive size limit exceeded."), None
        with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
            target = Path(directory) / "archive"
            checksum = hashlib.sha256()
            with path.open("rb") as source, target.open("wb") as output:
                while chunk := source.read(65536):
                    if output.tell() + len(chunk) > MAX_ARCHIVE:
                        return problem(
                            "incomplete", "Local archive size limit exceeded."
                        ), None
                    output.write(chunk)
                    checksum.update(chunk)
            digest = checksum.hexdigest()
            if expected and digest != expected.lower():
                return problem(
                    "hash_mismatch", "Local file does not match the expected SHA-256."
                ), digest
            return inspect_archive(target, path.name), digest
    except OSError as exc:
        reason = f"Could not read local archive ({type(exc).__name__})."
        return problem("incomplete", reason), None
