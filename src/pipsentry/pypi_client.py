"""Bounded, rate-limited PyPI project and release metadata lookups."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from packaging.utils import canonicalize_name
from packaging.version import Version

from pipsentry import __version__

if TYPE_CHECKING:
    import requests

logger = logging.getLogger(__name__)
MAX_JSON = 64 * 1024 * 1024
MAX_CACHE_ENTRY = 4 * 1024 * 1024
MAX_CACHE = 32 * 1024 * 1024
MAX_CACHE_FILES = 2048
MAX_SECONDS = 60
USER_AGENT = {"User-Agent": f"PipSentry/{__version__}"}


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
            info, ("name", "version", "project_urls", "home_page", "yanked")
        )
    }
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
    return result


def _retry_delay(value: str) -> float:
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        from email.utils import parsedate_to_datetime

        try:
            seconds = parsedate_to_datetime(value).timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError):
            return 60
    return max(1, seconds) if math.isfinite(seconds) else 60


class PyPIClient:
    """Hold only the active project and release. Bound disk storage separately."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        session: requests.Session | None = None,
        ttl: int = 86400,
    ):
        import requests

        root = cache_dir or Path.home() / ".cache" / "pipsentry"
        self.cache_dir = root / "v2"
        self.session = session or requests.Session()
        self.ttl = ttl
        self._next_request = 0.0
        self._memory: dict[tuple[str, str | None], dict | None] = {}
        self._available = 0
        self._slots = 0

    def get(self, package: str, version: str | None = None) -> dict | None:
        """404 means absent. A failed request always raises PyPIError."""
        name = canonicalize_name(package, validate=True)
        if version is not None:
            version = str(Version(version))
        key = (name, version)
        if key not in self._memory:
            if len(self._memory) >= 2:
                del self._memory[next(iter(self._memory))]
            self._memory[key] = self._fetch(name, version)
        return self._memory[key]

    def _cache_path(self, name: str, version: str | None = None) -> Path:
        # Fixed length on every filesystem, even with a long valid project name.
        key = hashlib.sha256(f"{name}=={version or ''}".encode()).hexdigest()
        return self.cache_dir / f"{key}.json"

    def _fetch(self, name: str, version: str | None) -> dict | None:
        path = self._cache_path(name, version)
        if self.ttl > 0:
            try:
                if path.is_file() and not path.is_symlink():
                    with path.open("rb") as handle:
                        raw = handle.read(MAX_CACHE_ENTRY + 1)
                    if len(raw) <= MAX_CACHE_ENTRY:
                        cached = json.loads(raw)
                        age = time.time() - cached["time"]
                        if (
                            0 <= age < self.ttl
                            and cached["name"] == name
                            and cached["version"] == version
                        ):
                            data = cached["data"]
                            if data is None:
                                return None
                            return _compact(data, name, version)
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                OverflowError,
                RecursionError,
                PyPIError,
            ):
                pass
        data = self._request(name, version)
        if self.ttl > 0:
            self._store(
                path,
                {"time": time.time(), "name": name, "version": version, "data": data},
            )
        return data

    def _request(self, name: str, version: str | None) -> dict | None:
        import requests

        delay = self._next_request - time.monotonic()
        if delay > 60:
            raise PyPIError("PyPI requested a cooldown; try again later")
        if delay > 0:
            time.sleep(delay)
        endpoint = quote(name, safe="")
        if version is not None:
            endpoint += "/" + quote(version, safe="")
        logger.info("Querying PyPI for %s", endpoint)
        response = None
        try:
            started = time.monotonic()
            response = self.session.get(
                f"https://pypi.org/pypi/{endpoint}/json",
                timeout=15,
                stream=True,
                allow_redirects=False,
                headers=USER_AGENT,
            )
            if response.status_code in (429, 503):
                self._next_request = time.monotonic() + _retry_delay(
                    response.headers.get("Retry-After", "60")
                )
                raise PyPIError(
                    "PyPI rate limited or temporarily unavailable; retry later"
                )
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise PyPIError(f"Unexpected PyPI HTTP status {response.status_code}")
            raw = bytearray()
            for chunk in response.iter_content(65536):
                if time.monotonic() - started > MAX_SECONDS:
                    raise PyPIError("PyPI metadata time limit exceeded")
                if len(raw) + len(chunk) > MAX_JSON:
                    raise PyPIError("PyPI JSON exceeds size limit")
                raw.extend(chunk)
            data = json.loads(raw)
            del raw
            return _compact(data, name, version)
        except (
            requests.RequestException,
            ValueError,
            RecursionError,
            OverflowError,
        ) as exc:
            raise PyPIError(
                f"Could not query PyPI for {name}: {type(exc).__name__}"
            ) from None
        finally:
            self._next_request = max(self._next_request, time.monotonic() + 0.2)
            if response is not None:
                response.close()

    def _make_room(self, size: int) -> None:
        """Evict expired entries, then the oldest. Only touch our own cache files."""
        entries = []
        total = 0
        now = time.time()
        for path in self.cache_dir.glob("*.json"):
            if len(path.stem) != 64 or not all(
                c in "0123456789abcdef" for c in path.stem
            ):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            stat = path.stat()
            if now - stat.st_mtime >= self.ttl:
                path.unlink(missing_ok=True)
                continue
            total += stat.st_size
            entries.append((stat.st_mtime, path, stat.st_size))
        entries.sort(reverse=True)
        while entries and (total + size > MAX_CACHE or len(entries) >= MAX_CACHE_FILES):
            _, old, length = entries.pop()
            old.unlink(missing_ok=True)
            total -= length
        self._available = MAX_CACHE - total
        self._slots = MAX_CACHE_FILES - len(entries)

    def _store(self, path: Path, record: dict) -> None:
        temporary = None
        try:
            raw = json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode()
            if len(raw) > min(MAX_CACHE_ENTRY, MAX_CACHE):
                return
            self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            if len(raw) > self._available or not self._slots:
                self._make_room(len(raw))
            with tempfile.NamedTemporaryFile(
                dir=self.cache_dir, delete=False
            ) as handle:
                temporary = Path(handle.name)
                handle.write(raw)
            os.replace(temporary, path)
            temporary = None
            self._available -= len(raw)
            self._slots -= 1
        except (OSError, ValueError, RecursionError):
            logger.debug("Could not write cache")
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    logger.debug("Could not remove cache temporary file")
