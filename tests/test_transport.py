"""Retries, backoff, pacing, cooldowns and the integrity-checked cache."""

import json
import threading

import pytest
import requests

from pipsentry import http
from pipsentry.cache import DiskCache
from pipsentry.http import FetchError, Transport

URL = "https://pypi.org/pypi/example/json"


class Response:
    def __init__(self, status=200, body=b"{}", headers=None, fail_after=None):
        self.status_code, self.body = status, body
        self.headers, self.fail_after = headers or {}, fail_after
        self.closed = False

    def iter_content(self, size):
        for index in range(0, len(self.body), size):
            if self.fail_after is not None and index >= self.fail_after:
                raise requests.exceptions.ChunkedEncodingError("cut")
            yield self.body[index : index + size]

    def close(self):
        self.closed = True


class Session:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


@pytest.fixture
def clock(monkeypatch):
    """Virtual time: sleeping advances it, nothing really waits."""

    class Clock:
        def __init__(self):
            self.now = 100.0
            self.sleeps = []

        def time(self):
            return self.now

        def sleep(self, seconds):
            self.sleeps.append(seconds)
            self.now += seconds

    fake = Clock()
    monkeypatch.setattr(http, "BACKOFF", 0.5)
    monkeypatch.setattr(http, "_monotonic", fake.time)
    monkeypatch.setattr(http, "_sleep", fake.sleep)
    monkeypatch.setattr(http.random, "uniform", lambda low, high: high)
    return fake


@pytest.mark.parametrize(
    "failure",
    [
        requests.ConnectionError("x"),
        requests.Timeout("x"),
        *(Response(status) for status in (429, 500, 502, 503, 504)),
        Response(body=b"x" * 70000, fail_after=1),
    ],
)
def test_transient_failures_are_retried(clock, failure):
    session = Session(failure, Response(body=b"[1]"))
    assert Transport(session).fetch(URL, limit=100_000).body == b"[1]"
    assert len(session.calls) == 2


def test_backoff_grows_is_capped_and_gives_up(clock):
    session = Session(requests.ConnectionError("https://user:token@x.invalid"))
    with pytest.raises(FetchError, match="ConnectionError") as error:
        Transport(session).fetch(URL, limit=10)
    assert "token" not in str(error.value)
    assert len(session.calls) == http.ATTEMPTS
    waits = [s for s in clock.sleeps if s >= 0.4]
    assert waits == sorted(waits) and max(waits) <= http.MAX_BACKOFF
    assert waits[0] == pytest.approx(0.5)


def test_jitter_spreads_retries(clock, monkeypatch):
    seen = []
    monkeypatch.setattr(
        http.random, "uniform", lambda low, high: seen.append((low, high)) or low
    )
    Transport(Session(Response(503), Response())).fetch(URL, limit=10)
    assert seen and seen[0][0] < seen[0][1]


def test_short_retry_after_is_honoured(clock):
    session = Session(Response(429, headers={"Retry-After": "7"}), Response())
    assert Transport(session).fetch(URL, limit=10).status == 200
    assert max(clock.sleeps) >= 7


def test_long_retry_after_stops_every_request_to_that_host(clock):
    session = Session(Response(429, headers={"Retry-After": "120"}))
    transport = Transport(session)
    with pytest.raises(FetchError):
        transport.fetch(URL, limit=10)
    with pytest.raises(FetchError, match="cooldown"):
        transport.fetch(URL, limit=10)
    assert len(session.calls) == 1
    session.replies = [Response()]
    assert transport.fetch("https://files.pythonhosted.org/a", limit=10).status == 200
    clock.now += 121
    assert transport.fetch(URL, limit=10).status == 200


@pytest.mark.parametrize("status", [301, 302, 400, 403, 404, 410])
def test_definite_answers_are_not_retried(clock, status):
    session = Session(Response(status))
    assert Transport(session).fetch(URL, limit=10).status == status
    assert len(session.calls) == 1
    assert session.calls[0][1]["allow_redirects"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.org/x",
        "https://example.invalid/x",
        "https://pypi.org:444/x",
        "https://user@pypi.org/x",
        "https://pypi.org.example.invalid/",
        "file:///etc/passwd",
        "https://files.pythonhosted.org:bad/a",
    ],
)
def test_only_known_https_hosts_are_contacted(url):
    session = Session(Response())
    with pytest.raises(FetchError):
        Transport(session).fetch(url, limit=10)
    assert not session.calls


def test_size_and_time_limits(clock):
    with pytest.raises(FetchError, match="size limit"):
        Transport(Session(Response(body=b"x" * 11))).fetch(URL, limit=10)

    class Slow(Response):
        def iter_content(self, size):
            clock.now += 100
            yield b"x"

    with pytest.raises(FetchError, match="time limit"):
        Transport(Session(Slow())).fetch(URL, limit=10, seconds=60)


def test_requests_to_one_host_are_bounded(monkeypatch):
    active, peak, lock = 0, 0, threading.Lock()
    release = threading.Event()
    monkeypatch.setitem(http.HOSTS, "pypi.org", (3, 0.0))

    class Counting(Session):
        def get(self, url, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            release.wait(0.05)
            with lock:
                active -= 1
            return Response()

    transport = Transport(Counting(Response()))
    threads = [
        threading.Thread(target=transport.fetch, args=(URL,), kwargs={"limit": 10})
        for _ in range(12)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert 1 < peak <= 3


# Cache


def test_cache_round_trip_expiry_and_age(tmp_path):
    now = [1000.0]
    cache = DiskCache(tmp_path, clock=lambda: now[0])
    cache.put("metadata", "a", {"x": 1})
    now[0] += 50
    entry = cache.get("metadata", "a", ttl=60)
    assert entry.value == {"x": 1} and entry.stored == 1000
    now[0] += 11
    assert cache.get("metadata", "a", ttl=60) is None
    assert cache.get("metadata", "b", ttl=60) is None


def test_none_is_a_cached_answer(tmp_path):
    cache = DiskCache(tmp_path)
    cache.put("metadata", "gone", None)
    assert cache.get("metadata", "gone", ttl=60).value is None


@pytest.mark.parametrize("change", ["flip", "truncate", "swap", "future", "nested"])
def test_damaged_or_misplaced_entries_are_ignored(tmp_path, change):
    now = [1000.0]
    cache = DiskCache(tmp_path, clock=lambda: now[0])
    cache.put("metadata", "a", {"vulnerabilities": ["bad"]})
    path = cache.path("metadata", "a")
    raw = path.read_bytes()
    if change == "flip":
        path.write_bytes(raw.replace(b"bad", b"bax"))
    elif change == "truncate":
        path.write_bytes(raw[:-3])
    elif change == "swap":
        # A valid entry for another key must not answer for this one.
        cache.put("metadata", "b", {"vulnerabilities": []})
        path.write_bytes(cache.path("metadata", "b").read_bytes())
    elif change == "future":
        now[0] = 500.0
    else:
        path.write_bytes(b"[" * 100_000)
    assert cache.get("metadata", "a", ttl=60) is None


def test_cache_does_not_follow_links_and_survives_bad_folders(tmp_path):
    outside = tmp_path / "outside"
    cache = DiskCache(tmp_path / "cache")
    cache.put("metadata", "a", 1)
    path = cache.path("metadata", "a")
    path.rename(outside)
    path.symlink_to(outside)
    assert cache.get("metadata", "a", ttl=60) is None
    blocked = tmp_path / "file"
    blocked.write_text("")
    DiskCache(blocked / "cache").put("metadata", "a", 1)


def test_cache_evicts_oldest_and_leaves_foreign_files(tmp_path):
    now = [1000.0]
    cache = DiskCache(tmp_path, max_bytes=2000, clock=lambda: now[0])
    cache.put("metadata", "seed", 1)
    foreign = cache.path("metadata", "seed").with_name("notes.json")
    foreign.write_text("keep")
    for index in range(40):
        now[0] += 1
        cache.put("metadata", f"k{index}", "x" * 100)
    files = [p for p in tmp_path.rglob("*.json") if p != foreign]
    assert 0 < sum(p.stat().st_size for p in files) <= 2000
    assert cache.get("metadata", "k39", ttl=600)
    assert foreign.read_text() == "keep"


def test_client_uses_short_lifetimes_for_missing_projects(tmp_path, monkeypatch):
    from pipsentry import pypi_client

    now = [1_000_000.0]
    monkeypatch.setattr(pypi_client, "_now", lambda: now[0])
    session = Session(Response(404))
    client = pypi_client.PyPIClient(tmp_path, session)
    assert client.get("example") is None
    assert pypi_client.TTL["missing"] < pypi_client.TTL["metadata"] <= 3600
    now[0] += pypi_client.TTL["missing"] + 1
    info = {"info": {"name": "example", "version": "1"}, "vulnerabilities": []}
    session.replies = [Response(body=json.dumps(info).encode())]
    client = pypi_client.PyPIClient(tmp_path, session)
    assert client.get("example")["info"]["version"] == "1"
    now[0] += 100
    client = pypi_client.PyPIClient(tmp_path, session)
    client.get("example")
    # Reports can say how old the advisory data is.
    assert client.fetched_at("example") == now[0] - 100
    assert len(session.calls) == 2
    now[0] += pypi_client.TTL["metadata"]
    pypi_client.PyPIClient(tmp_path, session).get("example")
    assert len(session.calls) == 3
