"""HTTPS requests to the few hosts PipSentry uses, with retries and pacing."""

from __future__ import annotations

import logging
import math
import queue
import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from pipsentry import __version__

if TYPE_CHECKING:
    import requests

logger = logging.getLogger(__name__)
USER_AGENT = f"PipSentry/{__version__}"
# host -> (parallel requests, seconds between request starts)
HOSTS = {
    "pypi.org": (8, 0.03),
    "files.pythonhosted.org": (16, 0.0),
    "api.osv.dev": (4, 0.0),
}
ATTEMPTS = 4
BACKOFF = 0.5
MAX_BACKOFF = 8.0
# Wait this long when a server asks for it. Beyond that, fail and say so.
MAX_RETRY_AFTER = 30.0
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})


def _monotonic() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


class FetchError(Exception):
    """A request that failed or was refused. The message never contains the URL."""


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    body: bytes
    headers: dict[str, str]


@dataclass
class _Host:
    slots: threading.BoundedSemaphore
    interval: float
    lock: threading.Lock = field(default_factory=threading.Lock)
    next_start: float = 0.0
    cooldown: float = 0.0


def retry_after(value: str | None) -> float | None:
    """Seconds from a Retry-After header, which holds a number or a date."""
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        from email.utils import parsedate_to_datetime

        try:
            seconds = parsedate_to_datetime(value).timestamp() - time.time()
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    return max(0.0, seconds) if math.isfinite(seconds) else None


def _host_of(url: str) -> str:
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise FetchError("Invalid request URL") from None
    if (
        parts.scheme != "https"
        or host not in HOSTS
        or port not in (None, 443)
        or parts.username is not None
        or parts.password is not None
    ):
        raise FetchError("Request to an unexpected host was refused")
    return host


def _no_credentials(request):
    """Stop requests from adding a login found in the user's .netrc file."""
    return request


class Transport:
    """One shared set of connections. Safe to use from several threads."""

    def __init__(self, session: requests.Session | None = None):
        self._session = session
        # Idle sessions. Reusing one avoids a TLS handshake for each short-lived thread.
        self._idle: queue.LifoQueue[requests.Session] = queue.LifoQueue()
        self._hosts: dict[str, _Host] = {}
        self._lock = threading.Lock()

    @contextmanager
    def _connection(self) -> Iterator[requests.Session]:
        """Lend a session to one thread at a time."""
        if self._session is not None:
            yield self._session
            return
        try:
            session = self._idle.get_nowait()
        except queue.Empty:
            import requests

            session = requests.Session()
        try:
            yield session
        finally:
            self._idle.put(session)

    def _host(self, name: str) -> _Host:
        with self._lock:
            if name not in self._hosts:
                parallel, interval = HOSTS[name]
                self._hosts[name] = _Host(
                    threading.BoundedSemaphore(parallel), interval
                )
            return self._hosts[name]

    def _pace(self, host: _Host) -> None:
        with host.lock:
            now = _monotonic()
            if host.cooldown > now:
                raise FetchError("The server requested a cooldown; try again later")
            start = max(now, host.next_start)
            host.next_start = start + host.interval
        if start > now:
            _sleep(start - now)

    def fetch(
        self,
        url: str,
        *,
        limit: int,
        seconds: float = 60,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        start: Callable[[], Callable[[bytes], object]] | None = None,
    ) -> Reply:
        """GET ``url`` (or POST ``data``), retrying temporary failures.

        ``start`` returns a fresh writer for each attempt, for bodies that go to a
        file. Any status outside RETRY_STATUS is returned for the caller to judge.
        """
        import requests

        host = self._host(_host_of(url))
        for attempt in range(ATTEMPTS):
            wait = None
            with host.slots:
                self._pace(host)
                try:
                    reply = self._once(url, limit, seconds, headers, data, start)
                except (requests.ConnectionError, requests.Timeout) as exc:
                    problem = type(exc).__name__
                except requests.exceptions.ChunkedEncodingError as exc:
                    problem = type(exc).__name__
                except (requests.RequestException, ValueError) as exc:
                    # Transport errors can repeat URLs with credentials.
                    raise FetchError(type(exc).__name__) from None
                else:
                    if reply.status not in RETRY_STATUS:
                        return reply
                    problem = f"HTTP status {reply.status}"
                    wait = retry_after(reply.headers.get("Retry-After"))
            if wait is not None and wait > MAX_RETRY_AFTER:
                with host.lock:
                    host.cooldown = _monotonic() + wait
                raise FetchError(
                    "The server is rate limited or unavailable; retry later"
                )
            if attempt + 1 < ATTEMPTS:
                delay = min(MAX_BACKOFF, BACKOFF * 2**attempt)
                delay = max(random.uniform(delay / 2, delay), wait or 0)
                logger.info("Retrying a request after %s", problem)
                _sleep(delay)
        raise FetchError(f"{problem} after {ATTEMPTS} attempts")

    def _once(self, url, limit, seconds, headers, data, start) -> Reply:
        options = {
            "timeout": 30,
            "stream": True,
            "allow_redirects": False,
            "headers": {"User-Agent": USER_AGENT, **(headers or {})},
            "auth": _no_credentials,
        }
        started = _monotonic()
        with self._connection() as session:
            sender = (
                session.get(url, **options)
                if data is None
                else session.post(url, data=data, **options)
            )
            with closing(sender) as response:
                status = response.status_code
                if status in RETRY_STATUS:
                    return Reply(status, b"", dict(response.headers))
                body = bytearray()
                write = body.extend if start is None or status != 200 else start()
                total = 0
                for chunk in response.iter_content(65536):
                    if _monotonic() - started > seconds:
                        raise FetchError("Response time limit exceeded")
                    total += len(chunk)
                    if total > limit:
                        raise FetchError("Response exceeds the size limit")
                    write(chunk)
                return Reply(status, bytes(body), dict(response.headers))
