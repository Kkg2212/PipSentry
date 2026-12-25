"""Read public PyPI targets from TOML lockfiles without following embedded URLs."""

import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.models import Target
from pipsentry.reqformat import normalized_marker

MAX_LOCK = 8 * 1024 * 1024
_ARCHIVES = (".whl", ".tar.gz", ".tgz", ".zip")
PUBLIC_INDEX = "https://pypi.org/simple"
_PUBLIC_INDEXES = {PUBLIC_INDEX, "https://pypi.python.org/simple"}


def is_public_index(url: object) -> bool:
    """True only for the official index. Credentials or a query make it another URL."""
    return isinstance(url, str) and url.rstrip("/") in _PUBLIC_INDEXES


def is_lock(path: Path) -> bool:
    return path.name in {"poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"} or bool(
        re.fullmatch(r"pylock(?:\.[^/]+)?\.toml", path.name)
    )


def _inside_project(value: object) -> bool:
    """A relative folder below the lockfile, such as a workspace member."""
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts


def _group(names: object, main: str) -> str:
    """Runtime when the main group needs it, otherwise the groups that do."""
    if not isinstance(names, list) or not names or main in names:
        return ""
    if not all(isinstance(n, str) for n in names):
        raise TypeError
    return "group:" + ",".join(
        sorted(re.sub(r"[^A-Za-z0-9_.-]", "?", n) for n in names)
    )


def _declared(entry: dict, filename: str) -> tuple[str, str]:
    """(marker, group) recorded for a locked package."""
    if filename == "uv.lock":
        markers = entry.get("resolution-markers", [])
        if not isinstance(markers, list):
            raise TypeError
        return " or ".join(f"({m})" for m in map(normalized_marker, markers)), ""
    if filename == "poetry.lock":
        marker = entry.get("markers", "")
        if isinstance(marker, dict):  # One marker per group.
            values = [normalized_marker(m) for m in marker.values()]
            marker = " or ".join(f"({m})" for m in values) if all(values) else ""
        legacy = entry.get("category")  # Poetry before 1.5.
        names = entry.get("groups", [legacy] if isinstance(legacy, str) else [])
        return marker, _group(names, "main")
    if filename == "pdm.lock":
        return entry.get("marker", ""), _group(entry.get("groups"), "default")
    return entry.get("marker", ""), ""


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
    if filename == "pdm.lock":
        path = entry.get("path")
        return _inside_project(path) and not path.lower().endswith(_ARCHIVES)
    folder = entry.get("directory")
    return (
        isinstance(folder, dict)
        and _inside_project(folder.get("path"))
        and not any(key in entry for key in ("archive", "vcs", "sdist", "wheels"))
    )


def _artifacts(entry: dict, listed: bool) -> list:
    if listed:
        return entry.get("files", [])
    wheels = entry.get("wheels", [])
    if not isinstance(wheels, list):
        raise TypeError
    return [entry["sdist"], *wheels] if "sdist" in entry else wheels


def locked_edges(entry: object, project: bool) -> list[tuple[str, set[str]]]:
    """(package, what it needs). Used to explain a package, never to judge it."""
    if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
        return []
    needs: set[str] = set()
    groups = [entry.get("dependencies")]
    for key in ("optional-dependencies", "dev-dependencies"):  # uv
        value = entry.get(key)
        groups += value.values() if isinstance(value, dict) else []
    for group in groups:
        for item in group if isinstance(group, (list, dict)) else ():
            # A table (uv, pylock), a key (Poetry) or a requirement string (PDM).
            name = item.get("name") if isinstance(item, dict) else item
            match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(name))
            if match:
                needs.add(canonicalize_name(match[0]))
    return [("" if project else canonicalize_name(entry["name"]), needs)]


def locked_target(entry: dict, filename: str) -> Target | None:
    """None for the project's own folders. Other non-registry sources require review."""
    if not isinstance(entry, dict):
        raise TypeError
    source = entry.get("source", {})
    if not isinstance(source, dict):
        raise TypeError
    if _local_project(entry, source, filename):
        return None
    other = ["directory", "archive", "vcs"]
    if filename == "pdm.lock":
        other += ["path", "url", "git", "hg", "svn", "bzr"]
    if any(key in entry for key in other):
        raise ValueError
    if filename == "uv.lock":
        index = source.get("registry")
    elif filename == "poetry.lock":
        index = source.get("url") if source else PUBLIC_INDEX
    else:
        index = entry.get("index", PUBLIC_INDEX)
    if not is_public_index(index):
        raise ValueError
    name, version = entry.get("name"), entry.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise TypeError
    canonicalize_name(name, validate=True)
    pin = str(Version(version))
    files = _artifacts(entry, filename in ("poetry.lock", "pdm.lock"))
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
    extras = entry.get("extras", []) if filename == "pdm.lock" else []
    marker, group = _declared(entry, filename)
    return Target(
        name,
        "==" + pin,
        frozenset(hashes),
        extras=frozenset(canonicalize_name(e) for e in extras),
        marker=normalized_marker(marker),
        group=group,
    )
