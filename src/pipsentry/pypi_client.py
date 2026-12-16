"""Fetch package metadata from PyPI, with a disk cache and rate limiting."""

from __future__ import annotations

import json
import logging
import math
import os
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
from packaging.utils import canonicalize_name

from pipsentry import __version__

logger = logging.getLogger(__name__)
# ddtrace's metadata, with thousands of releases, is about 40 MB.
MAX_JSON = 64 * 1024 * 1024


class PyPIError(Exception):
    """PyPI couldn't be reached, or sent something we can't use."""


def validate_metadata(data: Any) -> None:
    """Make sure the JSON has the shape the checks expect.

    It comes off the network or out of a cache file, so don't take it on trust.
    """
    if not isinstance(data, dict) or not isinstance(data.get("info"), dict):
        raise PyPIError("PyPI metadata must contain an info object")
    releases, urls = data.get("releases", {}), data.get("urls", [])
    if not isinstance(releases, dict) or not isinstance(urls, list):
        raise PyPIError("Invalid releases or source file list")
    if any(not isinstance(items, list) for items in releases.values()):
        raise PyPIError("Invalid release file list")
    for item in urls + [item for items in releases.values() for item in items]:
        if not isinstance(item, dict):
            raise PyPIError("Invalid file metadata")
    project_urls = data["info"].get("project_urls")
    if project_urls is not None and not isinstance(project_urls, dict):
        raise PyPIError("Invalid project URLs")


class PyPIClient:
    """Caches responses for a day, spaces out requests and respects Retry-After."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        session: requests.Session | None = None,
        ttl: int = 86400,
    ):
        self.cache_dir = cache_dir or Path.home() / ".cache" / "pipsentry"
        self.session = session or requests.Session()
        self.ttl = ttl
        self._next_request = 0.0
        # Several checks ask for the same package; never fetch it twice per run,
        # even when the disk cache is unwritable.
        self._memory: dict[str, dict | None] = {}

    def get(self, package: str) -> dict | None:
        """Metadata for ``package``, or None if PyPI says it doesn't exist (404)."""
        name = canonicalize_name(package, validate=True)
        if name not in self._memory:
            self._memory[name] = self._fetch(name)
        return self._memory[name]

    def _fetch(self, name: str) -> dict | None:
        """Cache first, then PyPI. ``name`` is already canonical."""
        path = self.cache_dir / f"{name}.json"
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_JSON + 1)
            if len(raw) > MAX_JSON:
                raise ValueError("Cache entry too large")
            cached = json.loads(raw)
            if 0 <= time.time() - cached["time"] < self.ttl:
                data = cached["data"]
                if data is not None:
                    validate_metadata(data)
                logger.debug("Cache hit for %s", name)
                return data
        except (OSError, ValueError, KeyError, TypeError, RecursionError, PyPIError):
            pass
        delay = self._next_request - time.monotonic()
        if delay > 60:
            raise PyPIError("PyPI requested a cooldown; try again later")
        if delay > 0:
            time.sleep(delay)
        response = None
        logger.info("Querying PyPI for %s", name)
        try:
            response = self.session.get(
                f"https://pypi.org/pypi/{quote(name, safe='')}/json",
                timeout=15,
                stream=True,
                allow_redirects=False,
                headers={"User-Agent": f"PipSentry/{__version__}"},
            )
            if response.status_code in (429, 503):
                from email.utils import parsedate_to_datetime

                retry = response.headers.get("Retry-After", "60")
                try:
                    seconds = float(retry)
                except ValueError:
                    try:
                        seconds = parsedate_to_datetime(retry).timestamp() - time.time()
                    except (TypeError, ValueError, OverflowError):
                        seconds = 60
                if not math.isfinite(seconds):
                    seconds = 60
                self._next_request = time.monotonic() + max(1, seconds)
                raise PyPIError(
                    "PyPI rate limited or temporarily unavailable; retry later"
                )
            if response.status_code == 404:
                data = None
            elif response.status_code == 200:
                raw = bytearray()
                for chunk in response.iter_content(65536):
                    raw.extend(chunk)
                    if len(raw) > MAX_JSON:
                        raise PyPIError("PyPI JSON exceeds size limit")
                data = json.loads(raw)
                validate_metadata(data)
            else:
                raise PyPIError(f"Unexpected PyPI HTTP status {response.status_code}")
        except (requests.RequestException, ValueError, RecursionError) as exc:
            # Transport errors can echo authenticated URLs, including proxy details.
            raise PyPIError(
                f"Could not query PyPI for {name}: {type(exc).__name__}"
            ) from None
        finally:
            self._next_request = max(self._next_request, time.monotonic() + 0.2)
            if response is not None:
                response.close()
        temporary = None
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.cache_dir, delete=False, encoding="utf-8"
            ) as handle:
                temporary = Path(handle.name)
                json.dump({"time": time.time(), "data": data}, handle)
            os.replace(temporary, path)
        except OSError as exc:
            logger.debug("Could not write cache: %s", exc)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError as exc:
                    logger.debug("Could not remove cache temporary file: %s", exc)
        return data
