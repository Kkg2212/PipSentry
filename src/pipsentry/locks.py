"""Read public PyPI targets from TOML lockfiles without following embedded URLs."""

import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.models import Target

MAX_LOCK = 8 * 1024 * 1024
_PUBLIC_INDEX = "https://pypi.org/simple"


def is_lock(path: Path) -> bool:
    return path.name in {"poetry.lock", "uv.lock"} or bool(
        re.fullmatch(r"pylock(?:\.[^/]+)?\.toml", path.name)
    )


def _inside_project(value: object) -> bool:
    """A relative folder below the lockfile, such as a workspace member."""
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts


def _local_project(entry: dict, source: dict, filename: str) -> bool:
    """The project itself or a folder it contains: code under review, not a download.

    Archives and folders outside the project still need a manual check.
    """
    if filename == "uv.lock":
        kinds = [
            kind for kind in ("editable", "virtual", "directory") if kind in source
        ]
        return (
            len(source) == 1 and len(kinds) == 1 and _inside_project(source[kinds[0]])
        )
    if filename == "poetry.lock":
        return source.get("type") == "directory" and _inside_project(source.get("url"))
    folder = entry.get("directory")
    return (
        isinstance(folder, dict)
        and _inside_project(folder.get("path"))
        and not any(key in entry for key in ("archive", "vcs", "sdist", "wheels"))
    )


def _artifacts(entry: dict, poetry: bool) -> list:
    if poetry:
        return entry.get("files", [])
    wheels = entry.get("wheels", [])
    if not isinstance(wheels, list):
        raise TypeError
    return [entry["sdist"], *wheels] if "sdist" in entry else wheels


def locked_target(entry: dict, filename: str) -> Target | None:
    """None for the project's own folders. Other non-registry sources require review."""
    if not isinstance(entry, dict):
        raise TypeError
    source = entry.get("source", {})
    if not isinstance(source, dict):
        raise TypeError
    if _local_project(entry, source, filename):
        return None
    if any(key in entry for key in ("directory", "archive", "vcs")):
        raise ValueError
    if filename == "uv.lock":
        index = source.get("registry")
    elif filename == "poetry.lock":
        index = source.get("url") if source else _PUBLIC_INDEX
    else:
        index = entry.get("index", _PUBLIC_INDEX)
    if not isinstance(index, str) or index.rstrip("/") != _PUBLIC_INDEX:
        raise ValueError
    name, version = entry.get("name"), entry.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise TypeError
    canonicalize_name(name, validate=True)
    pin = str(Version(version))
    files = _artifacts(entry, filename == "poetry.lock")
    if not isinstance(files, list):
        raise TypeError
    hashes = set()
    for artifact in files:
        if not isinstance(artifact, dict) or "path" in artifact:
            raise ValueError
        if "url" in artifact:
            link = artifact["url"]
            if not isinstance(link, str):
                raise ValueError
            parsed = urlsplit(link)
            if parsed.scheme != "https" or parsed.netloc != "files.pythonhosted.org":
                raise ValueError
        if "hashes" in artifact:
            digests = artifact["hashes"]
            if not isinstance(digests, dict):
                raise ValueError
            sha = digests.get("sha256")
        else:
            raw = artifact.get("hash", "")
            if not isinstance(raw, str) or not raw.startswith("sha256:"):
                raise ValueError
            sha = raw[7:]
        if not isinstance(sha, str) or not re.fullmatch("[a-fA-F0-9]{64}", sha):
            raise ValueError
        hashes.add(sha.lower())
    return Target(name, "==" + pin, frozenset(hashes))
