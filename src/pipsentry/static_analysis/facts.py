"""What an archive contains, next to the findings about it. Plain data for JSON."""

from __future__ import annotations

import configparser
import re
from dataclasses import dataclass, field

from pipsentry.models import Finding

MAX_LISTED = 50_000
NATIVE = re.compile(
    r"\.(?:so(?:\.\d+)*|pyd|dll|dylib|exe|node|wasm|jar|class|a|lib|sys)$",
    re.IGNORECASE,
)
# Commands people and other programs run by name. A package that installs one of
# these takes its place in the environment. Owners may ship their own command.
COMMANDS: dict[str, frozenset[str]] = {
    **dict.fromkeys(
        (
            *("python", "python3", "pythonw", "py", "sh", "bash", "zsh", "dash", "env"),
            *("sudo", "su", "doas", "ssh", "scp", "sftp", "ssh-add", "gpg", "openssl"),
            *("git", "curl", "wget", "docker", "podman", "kubectl", "npx", "yarn"),
            *("ls", "cat", "cp", "mv", "rm", "cd", "ps", "kill", "grep", "find", "sed"),
            *("tar", "unzip", "make", "gcc", "cc", "clang", "brew", "apt", "apt-get"),
            *("powershell", "pwsh", "cmd", "vim", "vi", "nano", "less", "chmod"),
        ),
        frozenset(),
    ),
    **dict.fromkeys(("node", "npm"), frozenset({"nodejs-wheel", "nodejs-bin"})),
    **dict.fromkeys(("pip", "pip3"), frozenset({"pip"})),
    **dict.fromkeys(("uv", "uvx"), frozenset({"uv"})),
    "poetry": frozenset({"poetry"}),
    "pdm": frozenset({"pdm"}),
    "pipx": frozenset({"pipx"}),
    "conda": frozenset({"conda"}),
    "twine": frozenset({"twine"}),
    "pytest": frozenset({"pytest"}),
    "pre-commit": frozenset({"pre-commit"}),
    "aws": frozenset({"awscli"}),
    "gcloud": frozenset(),
    "az": frozenset({"azure-cli"}),
}


@dataclass
class Facts:
    """Paths are relative to site-packages (wheel) or to the project (sdist)."""

    # path -> [size, CRC-32]. The CRC is null for sdist files that were not read.
    files: dict[str, list] = field(default_factory=dict)
    native: list[str] = field(default_factory=list)
    # .start entries: "package.module:callable", run by Python 3.15 at startup.
    startup: list[str] = field(default_factory=list)
    # .pth files and .start files at the top of site-packages.
    startup_files: list[str] = field(default_factory=list)
    entry_points: dict[str, dict[str, str]] = field(default_factory=dict)
    commands: list[str] = field(default_factory=list)
    build_requires: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    # Only for list_wheels: the members of each wheel in the batch.
    listings: list[list] = field(default_factory=list)

    def add_file(self, path: str, size: int, crc: int | None) -> None:
        if len(self.files) < MAX_LISTED:
            self.files[path] = [size, crc]


@dataclass
class Examination:
    findings: list[Finding]
    facts: Facts = field(default_factory=Facts)


def read_metadata(content: bytes, *, wheel: bool) -> dict:
    """Core metadata fields that matter for dependencies and identity."""
    from email.parser import HeaderParser

    message = HeaderParser().parsestr(content.decode("utf-8", "replace")[:1_000_000])

    def values(name: str) -> list[str]:
        return [str(v).strip() for v in message.get_all(name, [])][:2000]

    version = message.get("Metadata-Version", "")
    match = re.fullmatch(r"(\d+)\.(\d+)", str(version).strip())
    dynamic = {v.lower() for v in values("Dynamic")}
    # PEP 643: only from 2.2 on does a source archive promise its dependencies.
    promised = bool(match) and (int(match[1]), int(match[2])) >= (2, 2)
    return {
        "name": str(message.get("Name", "")).strip(),
        "version": str(message.get("Version", "")).strip(),
        "requires_dist": values("Requires-Dist"),
        "requires_python": str(message.get("Requires-Python", "")).strip(),
        "provides_extra": values("Provides-Extra"),
        "static_dependencies": wheel or (promised and "requires-dist" not in dynamic),
    }


def read_entry_points(content: bytes) -> dict[str, dict[str, str]]:
    """Groups in entry_points.txt. Names keep their case."""
    parser = configparser.RawConfigParser(delimiters=("=",), strict=False)
    parser.optionxform = str
    try:
        parser.read_string(content.decode("utf-8", "replace"))
    except (configparser.Error, RecursionError):
        raise ValueError("entry_points.txt could not be parsed") from None
    return {s: dict(parser.items(s)) for s in parser.sections()}


def shadowed(command: str, project: str) -> bool:
    """True if this installs a well-known command that another project owns."""
    name = command.lower()
    for suffix in (".exe", ".py", ".bat", ".cmd", ".ps1", ".sh"):
        name = name.removesuffix(suffix)
    return name in COMMANDS and project not in COMMANDS[name]
