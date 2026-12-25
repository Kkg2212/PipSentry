"""``pipsentry env``: read an installed environment as data.

Nothing in it is imported or run, and its Python is not started. Files are found through
each package's RECORD, compared with the digests there, and handed to the isolated worker
as an archive. RECORD is written at install time, so this finds later changes to files,
not a package that was malicious from the start. The other checks look for that.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import posixpath
import stat
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from pipsentry.models import Finding
from pipsentry.policy import MAX_WORKERS
from pipsentry.static_analysis.facts import NATIVE, Examination, read_metadata
from pipsentry.static_analysis.worker import examine_archive

MAX_FILE = 64 * 1024 * 1024
MAX_PACKAGE = 512 * 1024 * 1024
MAX_FILES = 200_000
MAX_TEXT = 16 * 1024 * 1024
_CODE = (".py", ".pyw", ".pth", ".start")


class NoEnvironment(ValueError):
    """There is no Python environment at this place."""


@dataclass
class Installed:
    """One package folder. ``findings`` hold what is wrong with it as installed."""

    name: str
    version: str
    public: bool = True
    files: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def find_site_packages(path: Path | None) -> list[Path]:
    """Site-packages below a virtual environment, or ``path`` itself."""
    if path is None:
        active = os.environ.get("VIRTUAL_ENV")
        candidates = [Path(active)] if active else [Path(".venv"), Path("venv")]
    else:
        candidates = [path]
    for root in candidates:
        if not root.is_dir():
            continue
        root = root.resolve()
        if any(root.glob("*.dist-info")) or root.name == "site-packages":
            return [root]
        found = [
            *root.glob("lib/python3*/site-packages"),
            *root.glob("lib64/python3*/site-packages"),
            root / "Lib" / "site-packages",
        ]
        # lib64 is often a link to lib.
        real = {f.resolve(): None for f in sorted(found) if f.is_dir()}
        if real:
            return list(real)
    raise NoEnvironment


def _read(path: Path, limit: int) -> bytes:
    """A regular file's content. Links and devices are not followed."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise OSError("not a regular file, or too large")
        return handle.read(limit + 1)


class Reader:
    """Reads one site-packages folder and keeps track of who owns each file."""

    def __init__(self, site: Path):
        self.site = site
        # .../lib/python3.x/site-packages -> the environment that scripts live in.
        parents = site.parents
        inside = site.parent.name.startswith("python") and len(parents) > 2
        self.prefix = parents[2] if inside else parents[min(1, len(parents) - 1)]
        self.owned: set[str] = set()

    def packages(self) -> list[tuple[Installed, Examination]]:
        folders = [f for f in sorted(self.site.glob("*.dist-info")) if f.is_dir()]
        with ThreadPoolExecutor(MAX_WORKERS) as pool:
            found = list(pool.map(self._package, folders))
        for old in sorted((*self.site.glob("*.egg-info"), *self.site.glob("*.egg"))):
            name = old.name.rpartition(".")[0].partition("-")[0]
            gap = "Installed in an old format without a file list, so it was not read."
            item = Installed(name, "", findings=[Finding("incomplete", gap, old.name)])
            found.append((item, Examination([])))
        rest = self._unowned()
        if rest is not None:
            found.append(rest)
        return found

    def _package(self, folder: Path) -> tuple[Installed, Examination]:
        name, _, version = folder.name.removesuffix(".dist-info").partition("-")
        item = Installed(name, version)
        try:
            metadata = read_metadata(_read(folder / "METADATA", MAX_TEXT), wheel=True)
            declared = canonicalize_name(metadata["name"], validate=True)
            if declared != canonicalize_name(name) or Version(
                metadata["version"]
            ) != Version(version):
                raise ValueError
            item.name, item.version = metadata["name"], metadata["version"]
        except (OSError, ValueError, InvalidName, InvalidVersion):
            item.findings.append(
                Finding("incomplete", "METADATA is missing or names another package.")
            )
            return item, Examination([])
        self._source(folder, item)
        try:
            text = _read(folder / "RECORD", MAX_TEXT).decode("utf-8")
            rows = list(csv.reader(io.StringIO(text)))
        except (OSError, ValueError, csv.Error):
            item.findings.append(
                Finding("incomplete", "RECORD is missing, so its files are unknown.")
            )
            return item, Examination([])
        return item, self._files(item, rows)

    def _source(self, folder: Path, item: Installed) -> None:
        """PEP 610: where it came from, if that was not an index."""
        path = folder / "direct_url.json"
        if not path.exists():
            return
        item.public = False
        try:
            data = json.loads(_read(path, 65536))
            editable = bool((data.get("dir_info") or {}).get("editable"))
        except (OSError, ValueError, AttributeError, RecursionError):
            editable = False
        if editable:
            reason = "Installed in editable mode. Its source folder was not read."
            item.findings.append(Finding("incomplete", reason))

    def _files(self, item: Installed, rows: list[list[str]]) -> Examination:
        """Check digests and put the files into an archive for the worker."""
        label = f"{canonicalize_name(item.name).replace('-', '_')}-{item.version}"
        used = 0
        with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
            target = Path(directory) / "installed.whl"
            with zipfile.ZipFile(target, "w") as archive:
                written: set[str] = set()
                for row in rows[:MAX_FILES]:
                    if len(row) != 3 or not row[0]:
                        reason = "RECORD has an unreadable line."
                        item.findings.append(Finding("incomplete", reason))
                        continue
                    place = self._place(row[0])
                    if place is None:
                        reason = "RECORD names a file outside the environment."
                        item.findings.append(
                            Finding("unsafe_archive_path", reason, row[0][:300])
                        )
                        continue
                    self.owned.add(place)
                    path = self.site / row[0]
                    shown = f"{label}/{posixpath.normpath(row[0])}"
                    try:
                        content = _read(path, MAX_FILE)
                    except FileNotFoundError:
                        # pip drops compiled files, and people delete tests.
                        if row[0].endswith(".py"):
                            item.findings.append(
                                Finding("skipped_source", "Deleted since.", shown)
                            )
                        continue
                    except OSError:
                        reason = "Not a readable regular file of a sensible size."
                        item.findings.append(Finding("incomplete", reason, shown))
                        continue
                    self._digest(item, row[1], content, shown)
                    used += len(content)
                    if used > MAX_PACKAGE:
                        reason = "Too large to read in full."
                        item.findings.append(Finding("incomplete", reason))
                        break
                    inside = _member(row[0], label)
                    if inside and inside not in written:
                        written.add(inside)
                        # Compiled code is listed by name, never analysed.
                        archive.writestr(
                            zipfile.ZipInfo(inside),
                            b"" if NATIVE.search(inside) else content,
                        )
            return examine_archive(target, f"{label}-py3-none-any.whl")

    def _digest(self, item, expected: str, content: bytes, shown: str) -> None:
        algorithm, _, value = expected.partition("=")
        if not expected:
            # RECORD itself and compiled bytecode have none.
            if not shown.endswith((".pyc", "/RECORD", "/RECORD.jws", "/RECORD.p7s")):
                reason = "RECORD has no digest for this file."
                item.findings.append(Finding("incomplete", reason, shown))
            return
        if algorithm not in ("sha256", "sha384", "sha512"):
            reason = "RECORD uses an unsupported digest."
            item.findings.append(Finding("incomplete", reason, shown))
            return
        digest = hashlib.new(algorithm, content).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != value.rstrip("="):
            reason = "Changed since it was installed. It does not match RECORD."
            item.findings.append(Finding("modified_file", reason, shown))

    def _place(self, name: str) -> str | None:
        """An absolute path inside the environment, without following links."""
        if "\0" in name:
            return None
        path = os.path.normpath(self.site / name)
        inside = Path(path).is_relative_to(self.prefix)
        return path if inside else None

    def _unowned(self) -> tuple[Installed, Examination] | None:
        """Code beside the packages that none of them installed."""
        item = Installed("(files of no package)", "", public=False)
        label, count = "unowned-0", 0
        with tempfile.TemporaryDirectory(prefix="pipsentry-") as directory:
            target = Path(directory) / "installed.whl"
            with zipfile.ZipFile(target, "w") as archive:
                for path in self._walk(item):
                    relative = path.relative_to(self.site).as_posix()
                    if str(path) in self.owned:
                        continue
                    startup = "/" not in relative and (
                        relative.endswith((".pth", ".start"))
                        or relative in ("sitecustomize.py", "usercustomize.py")
                    )
                    count += 1
                    item.findings.append(
                        Finding(
                            "unowned_file",
                            "Runs whenever Python starts, and no package installed it."
                            if startup
                            else "No installed package lists this file.",
                            f"{label}/{relative}",
                            severity="medium" if startup else "low",
                        )
                    )
                    try:
                        content = _read(path, MAX_FILE)
                    except OSError:
                        reason = "Not a readable regular file of a sensible size."
                        item.findings.append(
                            Finding("incomplete", reason, f"{label}/{relative}")
                        )
                        continue
                    archive.writestr(zipfile.ZipInfo(relative), content)
            if not count and not item.findings:
                return None
            return item, examine_archive(target, f"{label}-py3-none-any.whl")

    def _walk(self, item: Installed):
        """Python and startup files, without following links to folders."""
        seen = 0
        for folder, folders, names in os.walk(self.site):
            folders[:] = sorted(
                f for f in folders if not f.endswith((".dist-info", ".egg-info"))
            )
            for name in sorted(names):
                if not name.endswith(_CODE):
                    continue
                seen += 1
                if seen > MAX_FILES:
                    reason = "Too many files. The rest were not compared."
                    item.findings.append(Finding("incomplete", reason))
                    return
                yield Path(folder, name)


def _member(name: str, label: str) -> str | None:
    """The path this file has in a wheel. Scripts live outside site-packages."""
    path = posixpath.normpath(name.replace("\\", "/"))
    if path.startswith("../"):
        return f"{label}.data/scripts/{posixpath.basename(path)}"
    if path.endswith(".pyc") and "__pycache__/" in path:
        return None  # Python writes these itself, next to source that is read.
    return path
