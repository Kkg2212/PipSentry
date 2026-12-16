"""Look for malicious patterns in package archives without unpacking or running them."""

from __future__ import annotations

import ast
import hashlib
import io
import logging
import re
import sys
import tarfile
import tempfile
import time
import tokenize
import warnings
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlparse

import requests

from pipsentry.models import Finding
from pipsentry.pypi_client import PyPIClient

logger = logging.getLogger(__name__)
Reader = Callable[[], bytes]

# Limits are sized from real sdists: numpy is ~20 MiB compressed, botocore expands
# to ~140 MiB and django has ~10,000 archive entries. Expanded data is streamed and
# never written to disk, so these limits bound CPU time rather than disk usage.
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_SOURCE = 2 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_MEMBERS = 50000
# A signal scores once however often it appears, so a few examples are enough
# evidence; an archive of millions of hits must not exhaust memory.
MAX_EXAMPLES = 100
# Seconds to wait before retrying a dropped download.
RETRY_DELAY = 2

# Each signal name is a scoring category (see scoring.WEIGHTS).
INSTALL_HOOK = "install_hook"
CREDENTIALS = "credential_access"
DYNAMIC_EXEC = "dynamic_exec"
ENCODED = "encoded_payload"
ENVIRONMENT = "env_access"
OBFUSCATION = "obfuscation"

# Calls that reach the network or start processes. In setup.py they run at install time.
INSTALL_CALL_PREFIXES = (
    "subprocess.",
    "socket.",
    "requests.",
    "urllib.request.",
    "urllib3.",
    "http.client.",
    "httpx.",
    "aiohttp.",
    "ftplib.",
    "smtplib.",
    "os.exec",
    "os.spawn",
)
INSTALL_CALLS = {"os.system", "os.popen", "os.startfile", "pty.spawn"}
EXEC_CALLS = {"exec", "eval", "compile"}
# Calls that return a module or attribute chosen by a string, a common way to hide
# ``os.system`` from simple pattern matching.
DYNAMIC_IMPORTS = {"__import__", "importlib.import_module"}
ENV_CALLS = {"os.getenv", "os.getenvb"}
DECODE_CALLS = {
    "bytes.fromhex",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "binascii.a2b_hex",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "marshal.loads",
}
# Path components that name credential stores (compared as whole components, so
# os.path.join(home, ".ssh", "id_rsa") matches as well as "~/.ssh/id_rsa").
# .netrc and .pypirc are left out: HTTP clients and upload tools read them
# legitimately (requests reads .netrc for credentials).
CREDENTIAL_PARTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".git-credentials",
    "id_rsa",
    "id_ed25519",
}
# Multi-word browser stores and persistence (startup) locations.
SENSITIVE_SUBSTRINGS = (
    "login data",
    ".config/autostart",
    "start menu/programs/startup",
    "library/launchagents",
    "currentversion/run",
    # Cron locations, not the bare word: mypy maps "crontab" to a stub package.
    "/etc/cron",
    "/var/spool/cron",
)
# Every name we look for has a few dotted parts (urllib.request.urlopen). Longer
# chains are ignored: walking each node of an a.b.b.b... chain to its root
# would take quadratic time, so a crafted file could stall the scanner.
MAX_DOTTED_PARTS = 8
OBFUSCATED_NAME = re.compile(r"_0x[0-9a-fA-F]{4,}|[Il1]{8,}|[O0]{8,}")


def _name(node: ast.AST) -> str:
    """``os.environ.get`` for the matching Name/Attribute chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        if len(parts) >= MAX_DOTTED_PARTS:
            return ""
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_string(args: list[ast.expr], index: int) -> bool:
    """True if positional argument ``index`` is a string literal."""
    return (
        len(args) > index
        and isinstance(args[index], ast.Constant)
        and isinstance(args[index].value, str)
    )


def is_install_script(filename: str) -> bool:
    """True for the setup.py pip runs: the one at the top of the archive.

    Big projects keep other setup.py files in subfolders (mypy has one under
    mypyc/lib-rt/) and pip never runs those.
    """
    return Path(filename).name == "setup.py" and filename.count("/") <= 1


def _docstrings(tree: ast.AST) -> set[int]:
    """ids of the string nodes that are docstrings.

    Docs often mention ~/.ssh/id_rsa or show base64 examples, and a docstring
    on its own does nothing. Code that decodes or runs one is still caught by
    the call checks.
    """
    found = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                found.add(id(body[0].value))
    return found


def _string_reasons(text: str) -> list[tuple[str, str]]:
    """Check a string literal for credential paths and encoded blobs."""
    reasons = []
    value = text.lower().replace("\\", "/")
    parts = set(value.split("/"))
    if parts & CREDENTIAL_PARTS or any(s in value for s in SENSITIVE_SUBSTRINGS):
        reasons.append((CREDENTIALS, "References a credential or startup location"))
    if (
        len(text) >= 120
        and len(text) % 4 == 0
        and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text)
    ):
        reasons.append((ENCODED, "Long base64-like string"))
    if len(value) >= 120 and re.fullmatch(r"[0-9a-f]+", value):
        reasons.append((ENCODED, "Long hexadecimal string"))
    return reasons


def _parse(source: bytes, filename: str) -> ast.AST:
    """ast.parse, with warnings switched off.

    Bad escapes in the code we're reading raise SyntaxWarning, which would print
    the attacker's text to our terminal and fail under ``-W error``.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source, filename=filename)


def analyze_source(source: bytes, filename: str) -> list[Finding]:
    """Find suspicious calls, names and strings in one Python file."""
    try:
        tree = _parse(source, filename)
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
        lines = source.decode(encoding, errors="replace").splitlines()
    except (SyntaxError, ValueError, RecursionError, LookupError) as exc:
        # ast can only read syntax the running interpreter knows; numpy's
        # ``type X = ...`` statements, for example, need Python 3.12.
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        return [
            Finding(
                "unreadable_source",
                f"Could not parse Python source with Python {version}: {exc}",
                filename,
            )
        ]
    # Map local names back to modules: ``from os import environ`` means environ is
    # os.environ, and ``import subprocess as sp`` means sp is subprocess.
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                aliases[alias.asname or alias.name] = node.module + "." + alias.name

    def simple(node: ast.AST) -> str:
        """Dotted name with import aliases applied."""
        name = _name(node)
        first, dot, rest = name.partition(".")
        return aliases.get(first, first) + (dot + rest if dot else "")

    def resolved(node: ast.AST) -> str:
        """Like ``simple``, but also sees through common hiding tricks:
        ``__import__("os").system``, ``importlib.import_module("os").system``,
        ``getattr(os, "system")`` and ``builtins.exec`` resolve to the real name.
        """
        attributes = []
        while isinstance(node, ast.Attribute):
            if len(attributes) >= MAX_DOTTED_PARTS:
                return ""
            attributes.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            base = aliases.get(node.id, node.id)
        elif isinstance(node, ast.Call):
            function = simple(node.func)
            if function in DYNAMIC_IMPORTS and _is_string(node.args, 0):
                base = node.args[0].value
            elif function == "getattr" and _is_string(node.args, 1):
                base = simple(node.args[0]) + "." + node.args[1].value
            else:
                return ""
        else:
            return ""
        return ".".join([base, *reversed(attributes)]).removeprefix("builtins.")

    # ``sp = subprocess``, ``run = exec`` or ``sp = __import__("subprocess")``
    # create a new name for a module or builtin; follow it like an import alias.
    modules = {name.split(".")[0] for name in aliases.values()}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id not in aliases
        ):
            target = resolved(node.value)
            if target and (
                target.split(".")[0] in modules
                or target in EXEC_CALLS
                or isinstance(node.value, ast.Call)
            ):
                aliases[node.targets[0].id] = target

    findings = []
    seen_identifiers = set()
    docstrings = _docstrings(tree)
    is_setup = is_install_script(filename)
    for node in ast.walk(tree):
        reasons = []
        if isinstance(node, ast.Call):
            name = resolved(node.func)
            if name.startswith(INSTALL_CALL_PREFIXES) or name in INSTALL_CALLS:
                if is_setup:
                    reasons.append(
                        (INSTALL_HOOK, "Network or process call in setup.py")
                    )
            if name in EXEC_CALLS:
                reasons.append((DYNAMIC_EXEC, "Dynamic code execution or compilation"))
                if is_setup:
                    reasons.append((INSTALL_HOOK, "Dynamic code execution in setup.py"))
            # getattr(os, "environ") is a call that returns os.environ.
            if name in ENV_CALLS or resolved(node) == "os.environ":
                reasons.append((ENVIRONMENT, "Reads an environment variable"))
            if name in DECODE_CALLS or (
                name.startswith("base64.") and name.endswith("decode")
            ):
                reasons.append((ENCODED, "Decodes or decompresses an encoded value"))
        elif isinstance(node, (ast.Attribute, ast.Name)):
            # Covers os.environ["X"], os.environ.get(...), dict(os.environ), etc.
            if resolved(node) == "os.environ":
                reasons.append((ENVIRONMENT, "Accesses environment variables"))
            # Long descriptive names are normal; machine-generated ones look like
            # _0x4f2a or IlIlIlIl.
            if isinstance(node, ast.Name) and node.id not in seen_identifiers:
                if OBFUSCATED_NAME.fullmatch(node.id):
                    seen_identifiers.add(node.id)
                    reasons.append(
                        (OBFUSCATION, "Unusual identifier; inspect for obfuscation")
                    )
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes))
            and id(node) not in docstrings
        ):
            text = node.value
            if isinstance(text, bytes):
                text = text.decode("latin-1")
            reasons.extend(_string_reasons(text))
        for kind, reason in reasons:
            line = getattr(node, "lineno", None)
            snippet = (
                lines[line - 1].strip()[:200] if line and line <= len(lines) else None
            )
            findings.append(Finding(kind, reason, filename, line, snippet))
    return findings


def analyze_pth(content: bytes, filename: str) -> list[Finding]:
    """Lines in a .pth file that start with ``import`` run every time Python starts."""
    findings = []
    for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
        if line.startswith(("import ", "import\t")):
            findings.append(
                Finding(
                    INSTALL_HOOK,
                    "Executable .pth line runs code at every Python start",
                    filename,
                    number,
                    line.strip()[:200],
                )
            )
    return findings


class _BoundedGzip(io.RawIOBase):
    """Decompress gzip on demand and give up after ``MAX_TOTAL`` bytes (zip bombs)."""

    def __init__(self, handle):
        self.handle = handle
        self.inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.buffer = b""
        self.total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, target) -> int:
        while not self.buffer:
            if self.inflater.eof:
                return 0
            # Feed at most 64 KiB of output at a time, so one small compressed
            # chunk cannot expand into gigabytes of memory.
            data = self.inflater.unconsumed_tail or self.handle.read(65536)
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


SOURCE_SUFFIXES = (".py", ".pth")

# One file in a big project that Python can't parse is normal (Django ships a
# test file with a deliberate syntax error). Beyond this share of files, or for
# setup.py, we're probably missing real code and the scan counts as incomplete.
MAX_UNREADABLE_SHARE = 0.10


def analyze_tar(path: Path) -> list[Finding]:
    """Inspect the .py and .pth files of a .tar.gz without extracting it."""
    try:
        with path.open("rb") as handle:
            stream = io.BufferedReader(_BoundedGzip(handle))
            # "r|" is streaming mode: members are read in order and the
            # decompressed archive is never held in memory as a whole.
            with tarfile.open(fileobj=stream, mode="r|") as archive:
                return _inspect_files(_tar_files(archive))
    except _LimitExceeded as exc:
        return [Finding("incomplete", str(exc))]
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error) as exc:
        return [Finding("incomplete", f"Could not read source archive: {exc}")]


def analyze_wheel(path: Path, label: str = "") -> list[Finding]:
    """Inspect the .py and .pth files of a wheel (a zip file) without extracting it.

    Wheel paths don't include the version, so ``label`` (the wheel's file name)
    is put in front of each path to show where a finding came from.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            return _inspect_files(_zip_files(archive, label))
    except _LimitExceeded as exc:
        return [Finding("incomplete", str(exc))]
    except (
        zipfile.BadZipFile,
        OSError,
        EOFError,
        ValueError,
        zlib.error,
        NotImplementedError,  # unsupported compression method
        RuntimeError,  # encrypted entry
    ) as exc:
        return [Finding("incomplete", f"Could not read wheel: {exc}")]


def _tar_files(archive: tarfile.TarFile) -> Iterator[tuple[str, int, Reader]]:
    """Yield (name, size, read) for regular source files. Links are skipped."""
    for index, member in enumerate(archive):
        if index >= MAX_MEMBERS:
            raise _LimitExceeded("Archive contains too many entries.")
        if member.isfile() and member.name.endswith(SOURCE_SUFFIXES):

            def read(member: tarfile.TarInfo = member) -> bytes:
                stream = archive.extractfile(member)
                if stream is None:
                    return b""
                with stream:
                    return stream.read(MAX_SOURCE + 1)

            yield member.name, member.size, read


def _zip_files(
    archive: zipfile.ZipFile, label: str
) -> Iterator[tuple[str, int, Reader]]:
    """Yield (name, size, read) for source files in a zip archive."""
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        raise _LimitExceeded("Archive contains too many entries.")
    prefix = f"{label}/" if label else ""
    for entry in entries:
        if entry.is_dir() or not entry.filename.endswith(SOURCE_SUFFIXES):
            continue

        # The size in the zip header can lie, so reading is capped as well.
        def read(entry: zipfile.ZipInfo = entry) -> bytes:
            with archive.open(entry) as stream:
                return stream.read(MAX_SOURCE + 1)

        yield prefix + entry.filename, entry.file_size, read


def _inspect_files(files: Iterator[tuple[str, int, Reader]]) -> list[Finding]:
    """Analyse each file, keeping memory bounded however hostile the archive is."""
    findings: list[Finding] = []
    counts: dict[str, int] = {}
    unreadable: list[Finding] = []
    sources = 0
    total = 0

    def keep(new: list[Finding]) -> None:
        for finding in new:
            counts[finding.check] = counts.get(finding.check, 0) + 1
            if counts[finding.check] <= MAX_EXAMPLES:
                findings.append(finding)

    try:
        for name, size, read in files:
            content = b"" if size > MAX_SOURCE else read()
            if size > MAX_SOURCE or len(content) > MAX_SOURCE:
                findings.append(
                    Finding("incomplete", "Source size limit exceeded.", name)
                )
                continue
            total += len(content)
            if total > MAX_TOTAL:
                raise _TooLarge()
            if name.endswith(".pth"):
                keep(analyze_pth(content, name))
                continue
            sources += 1
            result = analyze_source(content, name)
            if result and result[0].check == "unreadable_source":
                unreadable.append(result[0])
            else:
                keep(result)
    except _LimitExceeded as exc:
        findings.append(Finding("incomplete", str(exc)))
    for check, count in counts.items():
        if count > MAX_EXAMPLES:
            findings.append(
                Finding(check, f"{count - MAX_EXAMPLES} more similar findings omitted.")
            )
    findings.extend(_judge_unreadable(unreadable, sources))
    if not sources:
        # Stub packages (.pyi only), meta-packages and compiled-only wheels have
        # nothing to parse. That's not a failed scan, but say so.
        findings.append(
            Finding(
                "no_python_code",
                "No Python files to check; compiled code and type stubs aren't analysed.",
            )
        )
    return findings


def _judge_unreadable(unreadable: list[Finding], sources: int) -> list[Finding]:
    """Decide whether files we couldn't parse leave a hole in the scan.

    A broken setup.py, or many broken files (often a package written for a newer
    Python than the one running the scan), means real code went unchecked, so
    those stay ``unreadable_source`` and mark the scan incomplete. A stray broken
    file is downgraded to ``skipped_source``, which is shown but doesn't block.
    """
    blocking = (
        any(is_install_script(finding.file or "") for finding in unreadable)
        or len(unreadable) > sources * MAX_UNREADABLE_SHARE
    )
    kept = unreadable[:MAX_EXAMPLES]
    if blocking:
        return kept
    return [replace(finding, check="skipped_source") for finding in kept]


def pick_archives(files: list[dict]) -> list[dict]:
    """Choose which files of the latest release to inspect.

    The sdist matters because its setup.py runs during ``pip install``. The
    wheel matters because it's what pip usually installs, and nothing forces it
    to contain the same code as the sdist. Of several wheels we take the
    smallest, which is normally the pure-Python one.
    """
    named = [item for item in files if isinstance(item.get("filename"), str)]
    sdists = [
        item
        for item in named
        if item.get("packagetype") == "sdist" and item["filename"].endswith(".tar.gz")
    ]
    wheels = [
        item
        for item in named
        if item.get("packagetype") == "bdist_wheel"
        and item["filename"].endswith(".whl")
    ]
    chosen = sdists[:1]
    if wheels:
        wheel = min(wheels, key=_declared_size)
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
    from the wheel both become ``six.py``.
    """
    path = (finding.file or "").partition("/")[2]
    return finding.check, path, finding.line, finding.snippet


class StaticAnalysisCheck:
    """Download the latest sdist and wheel from PyPI and inspect them as data."""

    def __init__(self, client: PyPIClient, session: requests.Session | None = None):
        self.client = client
        self.session = session or requests.Session()

    def run(self, package: str) -> list[Finding]:
        """Return static findings, or ``incomplete`` when something couldn't be read."""
        data = self.client.get(package)
        if data is None:
            return []
        archives = pick_archives(data.get("urls", []))
        if not archives:
            return [
                Finding(
                    "incomplete",
                    "The latest release has no source distribution or wheel to inspect.",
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
        return findings

    def _inspect(self, item: dict) -> list[Finding]:
        """Download one file into a temporary folder, verify it, then analyse it."""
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
                try:
                    sha256 = self._download(url, target)
                except (requests.ConnectionError, requests.Timeout) as exc:
                    # The file host sometimes drops a long download. One retry
                    # after a short pause fixes that without hammering it.
                    logger.info("Retrying %s after %s", filename, type(exc).__name__)
                    time.sleep(RETRY_DELAY)
                    sha256 = self._download(url, target)
                if sha256 != digest.lower():
                    return [
                        Finding(
                            "incomplete", f"SHA-256 of {filename} does not match PyPI"
                        )
                    ]
                if filename.endswith(".whl"):
                    return analyze_wheel(target, filename)
                return analyze_tar(target)
        except _LimitExceeded as exc:
            return [Finding("incomplete", f"{filename}: {exc}")]
        except (
            requests.RequestException,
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
        total = 0
        with self.session.get(
            url, stream=True, timeout=30, allow_redirects=False
        ) as response:
            if response.status_code != 200:
                raise requests.HTTPError(response=response)
            with target.open("wb") as output:
                for chunk in response.iter_content(65536):
                    total += len(chunk)
                    if total > MAX_ARCHIVE:
                        raise _LimitExceeded("Archive exceeds the download size limit")
                    checksum.update(chunk)
                    output.write(chunk)
        return checksum.hexdigest()
