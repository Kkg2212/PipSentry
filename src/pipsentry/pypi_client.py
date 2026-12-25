"""Bounded PyPI lookups: project and release JSON, the Simple index and provenance."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry.cache import DiskCache, default_root
from pipsentry.http import FetchError, Transport

if TYPE_CHECKING:
    import requests

MAX_JSON = 64 * 1024 * 1024
MAX_CACHE = 256 * 1024 * 1024
MAX_SECONDS = 60
MAX_METADATA = 4 * 1024 * 1024
# Seconds an answer may be reused. Advisories, new releases and quarantine arrive
# at any time, so anything that carries them expires within the hour. Files are
# immutable on PyPI, so data tied to a file or a digest can be kept longer.
TTL = {
    "metadata": 3600,
    "index": 3600,
    "missing": 600,
    "osv": 3600,
    "provenance": 7 * 86400,
    "core-metadata": 30 * 86400,
}
SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
OSV_URL = "https://api.osv.dev/v1/query"
OSV_FIELDS = (
    *("id", "aliases", "withdrawn", "severity", "affected", "database_specific"),
)
MAX_PAGES = 20
_SHA256 = re.compile(r"[a-fA-F0-9]{64}")


def _now() -> float:
    return time.time()


class PyPIError(Exception):
    """PyPI couldn't be reached, or sent something we can't use."""


def _fields(data: dict, fields: tuple[str, ...]) -> dict:
    return {key: data[key] for key in fields if key in data}


def _history_files(files: list) -> list[dict]:
    """Keep just the release start, last upload and whether every file was yanked."""
    if not files:
        return []
    first = last = None
    yanked = True
    for item in files:
        if not isinstance(item, dict) or not isinstance(
            item.get("yanked", False), bool
        ):
            raise PyPIError("Invalid release file metadata")
        yanked &= item.get("yanked", False)
        raw = item.get("upload_time_iso_8601")
        try:
            stamp = datetime.fromisoformat(raw)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=UTC)
        except (TypeError, ValueError, OverflowError):
            continue
        if first is None or stamp < first[0]:
            first = (stamp, raw)
        if last is None or stamp > last[0]:
            last = (stamp, raw)
    status = {"yanked": True} if yanked else {}
    if first is None:
        return [status]
    bounds = (first,) if first == last else (first, last)
    return [{"upload_time_iso_8601": raw, **status} for _, raw in bounds]


def _compact(data: dict, name: str, version: str | None) -> dict:
    """Validate the identity and keep only fields used by the scanner.

    For old releases we need upload dates and yanked status, never artifact
    URLs or descriptions. The selected release carries its own file list.
    """
    if not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        raise PyPIError("PyPI metadata must contain an info object")
    info = data["info"]
    try:
        if canonicalize_name(info.get("name", ""), validate=True) != name:
            raise PyPIError("PyPI returned a different project")
        parsed = Version(info.get("version", ""))
        if version is not None and parsed != Version(version):
            raise PyPIError("PyPI returned a different release")
    except (ValueError, TypeError, AttributeError):
        raise PyPIError("Invalid name or version in PyPI metadata") from None
    if info.get("project_urls") is not None and not isinstance(
        info["project_urls"], dict
    ):
        raise PyPIError("Invalid project URLs")
    if "yanked" in info and not isinstance(info["yanked"], bool):
        raise PyPIError("Invalid yanked status")
    result = {
        "info": _fields(
            info,
            (
                "name",
                "version",
                "project_urls",
                "home_page",
                "yanked",
                "requires_python",
                "requires_dist",
                "provides_extra",
                "dynamic",
            ),
        )
    }
    for key in ("requires_dist", "provides_extra", "dynamic"):
        value = info.get(key)
        if value is not None and (
            not isinstance(value, list) or not all(isinstance(v, str) for v in value)
        ):
            raise PyPIError("Invalid dependency metadata")
    if "urls" in data:
        files = data["urls"]
        if not isinstance(files, list) or any(
            not isinstance(f, dict) or not isinstance(f.get("yanked", False), bool)
            for f in files
        ):
            raise PyPIError("Invalid release file list")
        result["urls"] = [
            _fields(
                f,
                (
                    "filename",
                    "url",
                    "size",
                    "packagetype",
                    "digests",
                    "yanked",
                    "requires_python",
                    "upload_time_iso_8601",
                ),
            )
            for f in files
        ]
    if "releases" in data:
        releases = data["releases"]
        if not isinstance(releases, dict):
            raise PyPIError("Invalid release history")
        for key, files in releases.items():
            if not isinstance(files, list):
                raise PyPIError("Invalid release file list")
            releases[key] = _history_files(files)
        result["releases"] = releases
    if "vulnerabilities" in data:
        entries = data["vulnerabilities"]
        if not isinstance(entries, list) or any(
            not isinstance(v, dict) for v in entries
        ):
            raise PyPIError("Invalid PyPI advisory list")
        result["vulnerabilities"] = [
            _fields(v, ("id", "aliases", "fixed_in", "withdrawn")) for v in entries
        ]
    roles = data.get("ownership")
    if isinstance(roles, dict):
        people = roles.get("roles")
        result["ownership"] = {
            "organization": roles.get("organization"),
            "users": sorted(
                {
                    r["user"]
                    for r in (people if isinstance(people, list) else [])
                    if isinstance(r, dict) and isinstance(r.get("user"), str)
                }
            ),
        }
    return result


def _index_file(item: dict) -> dict:
    """One Simple API file entry, reduced to the fields that decide installation."""
    hashes = item.get("hashes")
    digest = hashes.get("sha256") if isinstance(hashes, dict) else None
    metadata = item.get("core-metadata") or item.get("data-dist-info-metadata")
    checksum = metadata.get("sha256") if isinstance(metadata, dict) else None
    filename, url = item.get("filename"), item.get("url")
    if not isinstance(filename, str) or not isinstance(url, str):
        raise PyPIError("Invalid file in the PyPI index")
    python = item.get("requires-python")
    size, uploaded = item.get("size"), item.get("upload-time")
    return {
        "filename": filename,
        "url": url,
        "sha256": digest.lower()
        if isinstance(digest, str) and _SHA256.fullmatch(digest)
        else None,
        "size": size if isinstance(size, int) else None,
        "upload_time": uploaded if isinstance(uploaded, str) else None,
        # The Simple API uses a reason string or true for a yanked file.
        "yanked": bool(item.get("yanked")),
        "requires_python": python if isinstance(python, str) else None,
        "metadata_sha256": checksum.lower()
        if isinstance(checksum, str) and _SHA256.fullmatch(checksum)
        else None,
        "provenance": bool(item.get("provenance")),
    }


def _compact_index(data: object, name: str) -> dict:
    """Project status (PEP 792) and every file from the Simple API."""
    if not isinstance(data, dict) or not isinstance(data.get("meta"), dict):
        raise PyPIError("Invalid PyPI index response")
    if str(data["meta"].get("api-version", "")).partition(".")[0] != "1":
        raise PyPIError("Unsupported PyPI index version")
    if canonicalize_name(str(data.get("name", ""))) != name:
        raise PyPIError("PyPI returned a different project")
    files = data.get("files")
    if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
        raise PyPIError("Invalid PyPI index file list")
    status = data.get("project-status")
    status = status.get("status", "active") if isinstance(status, dict) else "active"
    if not isinstance(status, str):
        raise PyPIError("Invalid PyPI project status")
    return {"status": status, "files": [_index_file(f) for f in files]}


class PyPIClient:
    """Hold only the active project and release. Bound disk storage separately."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        session: requests.Session | None = None,
        ttl: int = 86400,
        transport: Transport | None = None,
    ):
        self.transport = transport or Transport(session)
        self.session = session
        self.ttl = ttl
        self.cache_dir = (cache_dir or default_root()) / "v3"
        self.cache = DiskCache(
            self.cache_dir, max_bytes=MAX_CACHE, clock=lambda: _now()
        )
        self._indexes: dict[str, dict | None] = {}
        self._lock = threading.Lock()
        # Per thread, so parallel lookups cannot evict each other's project.
        self._local = threading.local()
        # Results tied to a file digest. Kept apart so they cannot push out metadata.
        self.analysis = (
            DiskCache(
                (cache_dir or default_root()) / "analysis",
                max_bytes=2 * MAX_CACHE,
                clock=lambda: _now(),
            )
            if ttl > 0
            else None
        )
        self._ages: dict[tuple[str, str | None], float] = {}

    @property
    def _memory(self) -> dict[tuple[str, str | None], dict | None]:
        if not hasattr(self._local, "memory"):
            self._local.memory = {}
        return self._local.memory

    def get(self, package: str, version: str | None = None) -> dict | None:
        """404 means absent. A failed request always raises PyPIError."""
        name = canonicalize_name(package, validate=True)
        if version is not None:
            version = str(Version(version))
        key = (name, version)
        if key in self._memory:
            return self._memory[key]
        value = self._fetch(name, version)
        while len(self._memory) >= 2:
            del self._memory[next(iter(self._memory))]
        self._memory[key] = value
        return value

    def fetched_at(self, package: str, version: str | None = None) -> float | None:
        """When PyPI sent the data ``get`` returned, as Unix time."""
        return self._ages.get((canonicalize_name(package), version))

    def _cache_path(self, name: str, version: str | None = None) -> Path:
        return self.cache.path("metadata", f"{name}=={version or ''}")

    def _cached(self, kind: str, key: str, load, check=lambda value: value):
        """A fresh cached value, or ``load()`` stored for next time, and its age.

        ``check`` validates again on the way out, so an old format is refetched.
        """
        entry = None
        if self.ttl > 0:
            entry = self.cache.get(kind, key, min(self.ttl, TTL[kind]))
            if entry and entry.value is None:
                entry = self.cache.get(kind, key, min(self.ttl, TTL["missing"]))
        if entry:
            try:
                value = None if entry.value is None else check(entry.value)
                return value, entry.stored
            except (PyPIError, KeyError, TypeError, AttributeError, ValueError):
                pass
        value = load()
        stored = _now()
        if self.ttl > 0:
            stored = self.cache.put(kind, key, value)
        return value, stored

    def _fetch(self, name: str, version: str | None) -> dict | None:
        value, stored = self._cached(
            "metadata",
            f"{name}=={version or ''}",
            lambda: self._request(name, version),
            lambda data: _compact(data, name, version),
        )
        self._ages[name, version] = stored
        return value

    def _json(self, path: str, name: str, accept: str) -> object:
        try:
            reply = self.transport.fetch(
                f"https://pypi.org/{path}",
                limit=MAX_JSON,
                seconds=MAX_SECONDS,
                headers={"Accept": accept},
            )
        except FetchError as exc:
            raise PyPIError(f"Could not query PyPI for {name}: {exc}") from None
        if reply.status == 404:
            return None
        if reply.status != 200:
            raise PyPIError(f"Unexpected PyPI HTTP status {reply.status}")
        try:
            return json.loads(reply.body)
        except (ValueError, RecursionError) as exc:
            raise PyPIError(
                f"Could not query PyPI for {name}: {type(exc).__name__}"
            ) from None

    def _request(self, name: str, version: str | None) -> dict | None:
        endpoint = quote(name, safe="")
        if version is not None:
            endpoint += "/" + quote(version, safe="")
        data = self._json(f"pypi/{endpoint}/json", name, "application/json")
        if data is None:
            return None
        try:
            return _compact(data, name, version)
        except (RecursionError, OverflowError) as exc:
            raise PyPIError(
                f"Could not query PyPI for {name}: {type(exc).__name__}"
            ) from None

    def index(self, package: str) -> dict | None:
        """Project status and all files, including provenance and metadata digests."""
        name = canonicalize_name(package, validate=True)
        with self._lock:
            if name in self._indexes:
                return self._indexes[name]

        def load():
            data = self._json(f"simple/{quote(name, safe='')}/", name, SIMPLE_JSON)
            return None if data is None else _compact_index(data, name)

        def check(value):
            if not isinstance(value["status"], str) or not isinstance(
                value["files"], list
            ):
                raise TypeError
            return value

        value, stored = self._cached("index", name, load, check)
        self._ages[name, "index"] = stored
        with self._lock:
            # The resolver and the inspection both read it.
            while len(self._indexes) >= 256:
                del self._indexes[next(iter(self._indexes))]
            self._indexes[name] = value
        return value

    def provenance(self, package: str, version: str, filename: str) -> dict | None:
        """The PEP 740 provenance object for one file, or None when it has none."""
        name = canonicalize_name(package, validate=True)
        path = "/".join(quote(part, safe="") for part in (name, version, filename))

        def load():
            data = self._json(
                f"integrity/{path}/provenance",
                name,
                "application/vnd.pypi.integrity.v1+json",
            )
            if data is not None and not isinstance(data, dict):
                raise PyPIError("Invalid provenance response")
            return data

        return self._cached("provenance", path, load)[0]

    def osv(self, package: str, version: str) -> list[dict]:
        """Every OSV record for one release. OSV splits long answers into pages."""
        name = canonicalize_name(package, validate=True)

        def load():
            found, token = [], None
            for _ in range(MAX_PAGES):
                query = {
                    "package": {"name": name, "ecosystem": "PyPI"},
                    "version": version,
                    **({"page_token": token} if token else {}),
                }
                try:
                    reply = self.transport.fetch(
                        OSV_URL,
                        limit=MAX_JSON,
                        seconds=MAX_SECONDS,
                        headers={"Content-Type": "application/json"},
                        data=json.dumps(query).encode(),
                    )
                    if reply.status != 200:
                        raise PyPIError(f"OSV returned HTTP status {reply.status}")
                    page = json.loads(reply.body)
                    records = page.get("vulns") or []
                    token = page.get("next_page_token")
                    found += [_fields(r, OSV_FIELDS) for r in records]
                except FetchError as exc:
                    raise PyPIError(f"Could not query OSV for {name}: {exc}") from None
                except (ValueError, TypeError, AttributeError, RecursionError):
                    raise PyPIError("OSV sent an unreadable answer") from None
                if not token:
                    return found
            raise PyPIError("OSV returned too many pages")

        def check(value):
            if not isinstance(value, list) or not all(
                isinstance(r, dict) for r in value
            ):
                raise TypeError
            return value

        value, stored = self._cached("osv", f"{name}=={version}", load, check)
        self._ages[name, "osv"] = stored
        return value

    def core_metadata(self, file: dict) -> str:
        """A wheel's METADATA, served separately (PEP 658) and checked by digest."""
        digest = file["metadata_sha256"]
        if not digest:
            raise PyPIError("The index has no separate metadata for this file")

        def load():
            try:
                reply = self.transport.fetch(
                    file["url"] + ".metadata", limit=MAX_METADATA
                )
            except FetchError as exc:
                raise PyPIError(f"Could not fetch wheel metadata: {exc}") from None
            if reply.status != 200:
                raise PyPIError(f"Wheel metadata returned HTTP status {reply.status}")
            if hashlib.sha256(reply.body).hexdigest() != digest:
                raise PyPIError("Wheel metadata does not match its published SHA-256")
            return reply.body.decode("utf-8", "replace")

        return self._cached("core-metadata", digest, load)[0]
