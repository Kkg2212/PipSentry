"""Read-only local project audit. No registry client or cache. Reports are opt-in."""

import contextlib
import json
import os
import re
import stat
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import (
    InvalidName,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)

from pipsentry.checks.typos import TyposquatCheck
from pipsentry.extract import (
    extract_manifest,
    is_link,
    is_manifest,
    map_imports_to_packages,
)
from pipsentry.gitignore import IgnoreRules, tracked_files
from pipsentry.policy import EXIT_AUTH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, THRESHOLDS
from pipsentry.report import json_output, render_audit
from pipsentry.scoring import INCOMPLETE_SIGNALS, PARTIAL_SIGNALS, score_findings
from pipsentry.static_analysis.analyzer import (
    MAX_SOURCE,
    NO_SCRIPTS,
    _build_findings,
    _role,
    analyze_local,
    build_scripts,
)
from pipsentry.static_analysis.patterns import DATA_ROLE, SHELL_DOWNLOAD_COMMAND
from pipsentry.static_analysis.worker import inspect_sources

MAX_ENTRIES = 100_000
MAX_INDEX = 64 * 1024 * 1024
MAX_BATCH = 8 * 1024 * 1024
MAX_BATCH_FILES = 128
MAX_ALERTS = 20_000
GAPS = PARTIAL_SIGNALS | INCOMPLETE_SIGNALS
SCRIPTS = {
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".js",
    ".mjs",
    ".vbs",
    ".fish",
    ".yml",
    ".yaml",
}
BINARIES = {
    ".exe",
    ".com",
    ".dll",
    ".dylib",
    ".so",
    ".pyd",
    ".scr",
    ".msi",
    ".appimage",
}
DOCUMENTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".txt",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".csv",
    ".gif",
}
MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
)
KEYS = {
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".pypirc",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    "credentials.json",
}
PRIVATE_DIRS = {".ssh", ".aws", ".gnupg", ".kube", ".azure"}
STARTUP_DIRS = {"launchagents", "launchdaemons", "startup", "autostart", "cron.d"}
BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
KEY_HEADER = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")


def _entry_stat(entry):
    """Stat a directory entry without following links."""
    # Windows DirEntry.stat can omit the volume and file IDs.
    # Use lstat so the identity check against the open handle is valid.
    if os.name == "nt":
        return os.lstat(entry.path)
    return entry.stat(follow_symlinks=False)


def _read(path: Path, info: os.stat_result, size: int) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise OSError("File changed")
        return stream.read(size)


@dataclass
class _Audit:
    root: Path
    include_ignored: bool = False
    findings: list[dict] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)
    batch: bytearray = field(default_factory=bytearray)
    pending: list[str] = field(default_factory=list)
    typos: TyposquatCheck = field(default_factory=TyposquatCheck)
    seen: set = field(default_factory=set)
    # Importable names in each folder, to recognize the project's own modules.
    modules: dict = field(default_factory=dict)
    imports: list = field(default_factory=list)
    links: list = field(default_factory=list)
    skipped: set = field(default_factory=set)
    rules: IgnoreRules = field(default_factory=IgnoreRules)
    # Committed paths and their folders. None: not a repository we can read.
    tracked: set | None = None
    pins: dict = field(default_factory=dict)
    archives: list = field(default_factory=list)

    def flag(self, path, check, reason, severity="medium", line=None, *, gap=False):
        key = path, check, reason
        if key in self.seen:
            return
        if len(self.findings) >= MAX_ALERTS:
            self.counts["omitted"] += 1
            return
        self.seen.add(key)
        self.findings.append(
            {
                "path": path,
                "check": check,
                "reason": reason,
                "severity": severity,
                "line": line,
                "coverage_gap": gap,
            }
        )
        if gap:
            self.counts["gaps"] += 1

    def skip(self, name, reason):
        self.flag(name, "incomplete", reason, "low", gap=True)

    def evidence(self, items, archive=None):
        grouped = {}
        for item in items:
            if item.check == "import_name":
                # Judged after the walk, when every local module is known.
                self.imports.append((item.reason, item.file or "", item.line))
                continue
            path = item.file or "."
            if archive:
                path = (
                    archive
                    if not item.file
                    else f"{archive}!{item.file.removeprefix(archive.split('/')[-1] + '/')}"
                )
            grouped.setdefault(path, []).append(item)
        for path, group in grouped.items():
            risk = score_findings(
                [{"file": path, "check": item.check} for item in group]
            )
            for item in group:
                self.flag(
                    path,
                    item.check,
                    item.reason,
                    risk["severity"],
                    item.line,
                    gap=item.check in GAPS,
                )

    def first_party(self, module, path):
        """A module beside the importing file, or in a folder above it or its src."""
        folder = path
        while folder:
            folder = folder.rpartition("/")[0]
            for place in (folder, f"{folder}/src".lstrip("/")):
                if module in self.modules.get(place, ()):
                    return True
        return False

    def check_imports(self):
        for module, path, line in self.imports:
            if self.first_party(module, path):
                continue
            for package in map_imports_to_packages({module}, set()):
                try:
                    hits = self.typos.run(package)
                except InvalidName:
                    continue
                for hit in hits:
                    reason = f"Import {module} — {hit.reason}"
                    self.flag(path, hit.check, reason, line=line)

    def check_links(self):
        """A link within the audited files is covered by its target."""
        for name, path in self.links:
            try:
                target = path.resolve()
                if target == path or not target.is_relative_to(self.root):
                    raise ValueError
                relative = target.relative_to(self.root).as_posix()
                target.lstat()
            except FileNotFoundError:
                self.flag(name, "link", "Link to a missing path in this folder.", "low")
                continue
            except (OSError, RuntimeError, ValueError):
                self.skip(name, "Link leaves the audited folder. Target not followed.")
                continue
            parts = relative.split("/")
            above = ("/".join(parts[:i]) for i in range(1, len(parts) + 1))
            if self.skipped.intersection(above):
                self.skip(name, "Link to a path this audit left out.")
            else:
                self.flag(
                    name, "link", f"Link to {relative}, which is audited there.", "low"
                )

    def exclude(self, name, reason):
        self.skipped.add(name)
        self.counts["excluded"] += 1
        self.flag(name, "excluded", reason, "low")

    def excluded(self, entry, name, is_folder):
        """Why this path is left out, or None to audit it. Committed files stay in."""
        if self.include_ignored or (self.tracked and name in self.tracked):
            return None
        if is_folder:
            if entry.name == "node_modules":
                return "Installed JavaScript packages. Not part of this project."
            if entry.name == ".venv" or os.path.lexists(
                os.path.join(entry.path, "pyvenv.cfg")
            ):
                return "Virtual environment. Check it with pipsentry env."
        if self.tracked is not None and self.rules.ignored(name, is_folder):
            return "Ignored by .gitignore and not committed."
        return None

    def read_repository(self):
        """Learn which files are committed. Without an index, nothing is ignored."""
        git = self.root / ".git"
        try:
            info = (git / "index").lstat()
            if is_link(git.lstat()) or is_link(info) or info.st_size > MAX_INDEX:
                return
            names = tracked_files(_read(git / "index", info, MAX_INDEX))
        except FileNotFoundError:
            # A repository without a first "git add" has no index file.
            if not (git / "HEAD").is_file():
                return
            names = set()
        except OSError:
            return
        if names is not None:
            self.tracked = set(names)
            for name in names:
                while name := name.rpartition("/")[0]:
                    if name in self.tracked:
                        break
                    self.tracked.add(name)

    def flush(self):
        if not self.pending:
            return
        items = inspect_sources(bytes(self.batch))
        if any(item.file == "Python source batch" for item in items):
            for path in self.pending:
                self.skip(path, "Source parser failed or exceeded its resource limit.")
        else:
            self.evidence(items)
        self.batch.clear()
        self.pending.clear()

    def manifest(self, path, name):
        result = extract_manifest(path, self.root)
        self.counts["manifests"] += 1
        for warning in result.warnings:
            self.skip(name, warning.replace(str(self.root) + os.sep, ""))
        for target, (origin, line) in result.declarations.items():
            relative = Path(origin).relative_to(self.root).as_posix()
            self.counts["dependencies"] += 1
            if target.public and target.hashes:
                self.pins.setdefault(canonicalize_name(target.name), []).append(
                    (SpecifierSet(target.specifier), target.hashes, relative, line)
                )
            for hit in self.typos.run(target.name):
                self.flag(
                    relative, hit.check, f"{target.name} — {hit.reason}", line=line
                )
            if (
                path.suffix == ".txt"
                and target.public
                and not any(
                    s.operator in ("==", "===") and "*" not in s.version
                    for s in SpecifierSet(target.specifier)
                )
            ):
                self.flag(
                    relative,
                    "unpinned",
                    f"{target.name} can resolve to different releases.",
                    "low",
                    line,
                )

    def cross_check(self):
        for path, digest in self.archives:
            try:
                parse = (
                    parse_wheel_filename
                    if path.endswith(".whl")
                    else parse_sdist_filename
                )
                package, version, *_ = parse(Path(path).name)
            except ValueError:
                continue  # An arbitrary local archive may have no package identity.
            for spec, hashes, manifest, line in self.pins.get(package, ()):
                if spec.contains(version, prereleases=True) and digest not in hashes:
                    self.flag(
                        path,
                        "hash_mismatch",
                        f"SHA-256 is not listed for this release at {manifest}:{line}.",
                        "high",
                    )

    def file(self, path, name, info, scripts, project):
        base = path.name.lower()
        ext = path.suffix.lower()
        mode = info.st_mode
        executable = os.name != "nt" and bool(mode & 0o111)
        if mode & (stat.S_ISUID | stat.S_ISGID) and executable:
            self.flag(
                name, "privileged", "Executable has a setuid or setgid bit.", "high"
            )
        if (
            base in KEYS
            or ext in {".key", ".pfx", ".p12"}
            or (
                (base == ".env" or base.startswith(".env."))
                and ext not in {".sample", ".example", ".template"}
            )
        ):
            self.flag(
                name,
                "sensitive_file",
                "May contain credentials. Check permissions and version control.",
            )
        if (
            path.parent.name.lower() in STARTUP_DIRS
            or (
                ".git/hooks/" in "/" + name
                and executable
                and not base.endswith(".sample")
            )
            or base
            in {
                ".bashrc",
                ".zshrc",
                ".profile",
                ".zprofile",
                "autorun.inf",
                "microsoft.powershell_profile.ps1",
            }
        ):
            self.flag(
                name,
                "automatic_execution",
                "This location can run commands automatically.",
            )
        if base.endswith((".whl", ".tar.gz", ".zip")):
            self.counts["archives"] += 1
            items, digest = analyze_local(path)
            if digest:
                self.archives.append((name, digest))
            self.evidence(items, name)
            return
        if is_manifest(path):
            self.manifest(path, name)
        python = ext in {".py", ".pyw", ".pth"}
        script = ext in SCRIPTS
        data = _read(path, info, MAX_SOURCE + 1 if python or script else 4096)
        binary = data.startswith(MAGIC)
        if binary or ext in BINARIES:
            disguised = (binary and (ext in DOCUMENTS or python or script)) or (
                Path(path.stem).suffix.lower() in DOCUMENTS
            )
            if disguised:
                self.flag(
                    name,
                    "disguised_executable",
                    "Executable header or double extension conflicts with the apparent file type.",
                    "high",
                )
            else:
                self.flag(
                    name,
                    "native_code",
                    "Possible binary executable or library. Machine code was not analyzed.",
                    "low",
                )
        if KEY_HEADER.search(data[:4096]):
            self.flag(
                name,
                "private_key",
                "Private key header found. Check whether this file is exposed.",
                "high" if mode & 0o004 and os.name != "nt" else "medium",
            )
        if base == "pyproject.toml":
            self.evidence(_build_findings(_read(path, info, MAX_SOURCE + 1), name))
        if data.startswith(b"#!"):
            if ext in DOCUMENTS:
                self.flag(
                    name,
                    "disguised_script",
                    "Script interpreter header in a document.",
                    "high",
                )
            if not (script or python):
                python = b"python" in data[:200].split(b"\n", 1)[0].lower()
                script = not python
                data = _read(path, info, MAX_SOURCE + 1)
        if not (script or python):
            return
        if len(data) > MAX_SOURCE:
            self.skip(name, "Script exceeds the 2 MiB analysis limit.")
            return
        if python:
            self.counts["python"] += 1
            # The classifier expects a project prefix before the relative path.
            role = _role(
                "project/" + path.relative_to(project).as_posix(), False, scripts
            )
            if role == DATA_ROLE:
                return
            if path.name.lower() in {
                "setup.py",
                "sitecustomize.py",
                "usercustomize.py",
                "pdm_build.py",
            }:
                role = _role(path.name, False, scripts)
            if self.pending and (
                len(self.batch) + len(data) > MAX_BATCH
                or len(self.pending) >= MAX_BATCH_FILES
            ):
                self.flush()
            self.pending.append(name)
            self.batch.extend(json.dumps([name, role, len(data)]).encode() + b"\n")
            self.batch.extend(data)
        else:
            self.counts["scripts"] += 1
            encoding = (
                "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
            )
            for line, text in enumerate(
                data.decode(encoding, "replace").splitlines(), 1
            ):
                if not text.lstrip().startswith(
                    ("#", "//")
                ) and SHELL_DOWNLOAD_COMMAND.search(text):
                    self.flag(
                        name,
                        "shell_download",
                        "Script contains a download-and-run or encoded command.",
                        "high",
                        line,
                    )
                    break

    def walk(self):
        self.read_repository()
        stack = [(self.root, NO_SCRIPTS, self.root, self.root.lstat())]
        remaining = MAX_ENTRIES
        while stack:
            folder, scripts, project, expected = stack.pop()
            rel = folder.relative_to(self.root).as_posix()
            try:
                if not os.path.samestat(expected, folder.lstat()):
                    self.skip(rel, "Directory changed during the audit.")
                    continue
                entries = []
                with os.scandir(folder) as directory:
                    for entry in directory:
                        if not remaining:
                            self.skip(
                                rel,
                                "Entry limit reached. Remaining files were not inspected.",
                            )
                            return
                        remaining -= 1
                        entries.append(entry)
                entries.sort(key=lambda e: e.name)
            except OSError:
                self.skip(rel, "Cannot list directory.")
                continue
            self.counts["directories"] += 1
            here = "" if rel == "." else rel
            self.modules[here] = {
                Path(e.name).stem
                for e in entries
                if not e.is_symlink()
                and (e.name.endswith((".py", ".pyd", ".so")) or e.name.isidentifier())
            }
            for entry in entries:
                if entry.name == "pyproject.toml":
                    project, scripts = folder, NO_SCRIPTS
                    try:
                        info = _entry_stat(entry)
                        if (
                            stat.S_ISREG(info.st_mode)
                            and not is_link(info)
                            and info.st_size <= MAX_SOURCE
                        ):
                            scripts = build_scripts(
                                _read(Path(entry.path), info, MAX_SOURCE)
                            )
                    except OSError:
                        pass  # Ordinary file inspection below records the error.
                elif entry.name == ".gitignore" and self.tracked is not None:
                    with contextlib.suppress(OSError):
                        info = _entry_stat(entry)
                        if stat.S_ISREG(info.st_mode) and not is_link(info):
                            text = _read(Path(entry.path), info, MAX_SOURCE)
                            self.rules.add(here, text.decode("utf-8", "replace"))
            for entry in entries:
                path = Path(entry.path)
                name = path.relative_to(self.root).as_posix()
                try:
                    info = _entry_stat(entry)
                    if BIDI.search(entry.name) or any(ord(c) < 32 for c in entry.name):
                        self.flag(
                            name,
                            "deceptive_name",
                            "Control characters can hide the real filename.",
                            "high",
                        )
                    if is_link(info):
                        self.links.append((name, path))
                        continue
                    reason = self.excluded(entry, name, stat.S_ISDIR(info.st_mode))
                    if reason:
                        self.exclude(name, reason)
                        continue
                    if (
                        os.name != "nt"
                        and info.st_mode & 0o002
                        and not info.st_mode & stat.S_ISVTX
                    ):
                        self.flag(
                            name, "world_writable", "Other users can modify this path."
                        )
                    if stat.S_ISDIR(info.st_mode):
                        if entry.name.lower() in PRIVATE_DIRS:
                            self.flag(
                                name,
                                "credential_folder",
                                "Credential or key storage folder inside the audit scope.",
                            )
                        if entry.name.lower() in STARTUP_DIRS:
                            self.flag(
                                name,
                                "startup_folder",
                                "Files placed here may run automatically.",
                            )
                        if path.name == "objects" and path.parent.name == ".git":
                            self.exclude(
                                name, "Git history is outside the working tree audit."
                            )
                        else:
                            stack.append((path, scripts, project, info))
                    elif stat.S_ISREG(info.st_mode):
                        self.counts["files"] += 1
                        self.file(path, name, info, scripts, project)
                    else:
                        self.skip(
                            name,
                            "Special file. Devices, sockets and pipes are never opened.",
                        )
                except (
                    OSError,
                    ValueError,
                    OverflowError,
                    RecursionError,
                    RuntimeError,
                ):
                    self.skip(name, "Could not safely read or parse this item.")

    def report(self):
        self.walk()
        self.flush()
        self.check_imports()
        self.check_links()
        self.cross_check()
        self.findings.sort(
            key=lambda f: (
                {"high": 0, "medium": 1, "low": 2}[f["severity"]],
                f["path"],
                f["line"] or 0,
            )
        )
        levels = Counter(f["severity"] for f in self.findings)
        counts = {
            key: self.counts[key]
            for key in (
                "directories",
                "files",
                "manifests",
                "dependencies",
                "archives",
                "python",
                "scripts",
                "gaps",
                "omitted",
                "excluded",
            )
        }
        counts.update({level: levels[level] for level in ("high", "medium", "low")})
        return {
            "mode": "local-audit",
            "scope": self.root.name or ".",
            "limitations": [
                "No live vulnerability queries",
                "No native-code analysis",
                "No Git history inspection",
            ],
            "summary": counts,
            "findings": self.findings,
        }


def run(
    path: Path,
    as_json: bool,
    *,
    details: bool = False,
    html: Path | None = None,
    fail_on: str = "block",
    require_auth: bool = False,
    include_ignored: bool = False,
) -> int:
    if require_auth:
        from pipsentry import auth

        if not auth.authorize():
            print(
                "PipSentry could not verify your identity, which --require-auth asks "
                f"for. Audit cancelled.\n{auth.requirements()}\n"
                "Leave out --require-auth to audit without this check.",
                file=sys.stderr,
            )
            return EXIT_AUTH
    try:
        if (
            str(path).startswith(("//", "\\\\"))
            or is_link(path.lstat())
            or not path.is_dir()
        ):
            raise ValueError
        root = path.resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        print("Choose an existing local directory, not a link.", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = _Audit(root, include_ignored).report()
    except OSError:
        print("Could not access the audit directory.", file=sys.stderr)
        return EXIT_USAGE
    s = report["summary"]
    if as_json:
        json_output(report)
    else:
        render_audit(report, details=details)
    if html is not None:
        from pipsentry.html_report import write_html

        try:
            write_html(html, report)
        except (OSError, ValueError):
            print(
                "Could not create report. Choose a new writable local .html file.",
                file=sys.stderr,
            )
            return EXIT_USAGE
        print("HTML report saved.", file=sys.stderr)
    review = THRESHOLDS[fail_on] == "review" and s["medium"]
    failed = s["high"] or s["gaps"] or s["omitted"] or review
    return EXIT_FAILED if failed else EXIT_OK
