"""The PyPI client: caching, rate limiting and rejecting malformed responses."""

import json
import time
from pathlib import Path

import pytest
import requests

from pipsentry.http import ATTEMPTS, HOSTS
from pipsentry.pypi_client import PyPIClient, PyPIError

INFO = {"name": "example", "version": "1"}


class Response:
    def __init__(self, data=None, status=200, headers=None):
        self.status_code = status
        self.headers = headers or {}
        self.data = data
        self.closed = False

    def iter_content(self, size):
        yield json.dumps(self.data).encode()

    def close(self):
        self.closed = True


class Session:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = 0
        self.urls = []

    def get(self, *args, **kwargs):
        self.calls += 1
        self.urls.append(args[0])
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


def test_corrupt_cache_is_not_trusted(tmp_path):
    client = PyPIClient(tmp_path, Session([Response(status=404)]))
    client.cache_dir.mkdir()
    client._cache_path("example").write_text(
        json.dumps(
            {"time": time.time(), "name": "example", "version": None, "data": []}
        )
    )
    assert client.get("example") is None
    assert client.session.calls == 1


def test_network_failure_is_not_reported_as_missing(tmp_path):
    session = Session(
        [requests.ConnectionError("https://user:fake-token@example.invalid")] * ATTEMPTS
    )
    with pytest.raises(PyPIError, match="ConnectionError") as error:
        PyPIClient(tmp_path, session).get("example")
    assert "fake-token" not in str(error.value)
    assert session.calls == ATTEMPTS


def test_pypi_response_is_cached_offline(tmp_path):
    fixture = json.loads(
        (Path(__file__).parent / "fixtures/pypi-example.json").read_text()
    )
    session = Session([Response(fixture)])
    client = PyPIClient(tmp_path, session)
    assert client.get("example-fixture") == fixture
    assert client.get("example_fixture") == fixture
    assert session.calls == 1


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"info": {}},
        {"info": {"name": "example"}},
        {"info": {"version": "1"}},
        {"info": INFO, "releases": {"1": [{"yanked": "no"}]}},
        {"info": INFO, "releases": []},
        {"info": INFO, "urls": [None]},
        {"info": INFO, "project_urls": {}, "releases": {"1": None}},
    ],
)
def test_invalid_registry_shapes_are_not_cached(tmp_path, data):
    response = Response(data)
    with pytest.raises(PyPIError):
        PyPIClient(tmp_path, Session([response])).get("example")
    assert response.closed
    assert not list(tmp_path.rglob("*.json"))


def test_expired_cache_refresh_and_negative_cache(tmp_path, monkeypatch):
    monkeypatch.setattr("pipsentry.pypi_client.time.time", lambda: 1000)
    session = Session([Response(status=404)])
    client = PyPIClient(tmp_path, session, ttl=100)
    client.cache_dir.mkdir()
    client._cache_path("example").write_text(
        json.dumps(
            {"time": 0, "name": "example", "version": None, "data": {"info": INFO}}
        )
    )
    assert client.get("example") is None
    assert client.get("example") is None
    assert session.calls == 1


def test_failed_requests_are_paced(tmp_path, monkeypatch):
    sleeps = []
    monkeypatch.setattr("pipsentry.pypi_client.time.monotonic", lambda: 100)
    monkeypatch.setattr("pipsentry.pypi_client.time.sleep", sleeps.append)
    monkeypatch.setitem(HOSTS, "pypi.org", (1, 0.2))
    client = PyPIClient(
        tmp_path, Session([requests.ConnectionError(), Response(status=404)])
    )
    # The retry happens inside one call and still waits for its turn.
    assert client.get("example") is None
    assert pytest.approx(0.2) in sleeps


def test_long_retry_after_does_not_send_another_request(tmp_path):
    session = Session([Response(status=429, headers={"Retry-After": "120"})])
    client = PyPIClient(tmp_path, session)
    with pytest.raises(PyPIError):
        client.get("example")
    with pytest.raises(PyPIError, match="cooldown"):
        client.get("example")
    assert session.calls == 1


def test_unwritable_cache_still_fetches_each_package_once(tmp_path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("")
    session = Session([Response({"info": INFO, "releases": {}, "urls": []})])
    client = PyPIClient(blocker / "cache", session)
    for _ in range(3):
        client.get("example")
    assert session.calls == 1


def test_disk_cache_is_shared_between_clients(tmp_path):
    session = Session([Response({"info": INFO, "releases": {}, "urls": []})])
    PyPIClient(tmp_path, session).get("example")
    PyPIClient(tmp_path, session).get("example")
    assert session.calls == 1


def test_deeply_nested_cache_entry_is_refetched(tmp_path):
    session = Session([Response({"info": INFO, "releases": {}, "urls": []})])
    client = PyPIClient(tmp_path, session)
    client.cache_dir.mkdir()
    nested = "[" * 100_000 + "]" * 100_000
    client._cache_path("example").write_text(
        f'{{"time": {time.time()}, "data": {nested}}}'
    )
    assert client.get("example") == {"info": INFO, "releases": {}, "urls": []}
    assert session.calls == 1


@pytest.mark.parametrize(
    "response",
    [
        {"info": {"name": "someone-else", "version": "1"}},
        {"info": {"name": "example", "version": "2"}},
        {"info": {"name": "example", "version": None}},
        {"info": {"name": {}, "version": "1"}},
        {"info": {"name": "example", "version": "1"}, "vulnerabilities": [False]},
    ],
)
def test_reject_wrong_identity_or_unsafe_advisory_shape(tmp_path, response):
    client = PyPIClient(tmp_path, Session([Response(response)]))
    with pytest.raises(PyPIError):
        client.get("example", "1")
    assert not list(tmp_path.rglob("*.json"))


def test_release_and_project_cache_are_independent(tmp_path, monkeypatch):
    monkeypatch.setattr("pipsentry.pypi_client.time.sleep", lambda _: None)
    session = Session(
        [Response({"info": {"name": "example", "version": v}}) for v in ("3", "1", "2")]
    )
    client = PyPIClient(tmp_path, session)
    for version in (None, "1", "2", None, "1"):
        assert client.get("Example", version)["info"]["version"] == (version or "3")
        assert len(client._memory) <= 2
    assert session.urls == [
        "https://pypi.org/pypi/example/json",
        "https://pypi.org/pypi/example/1/json",
        "https://pypi.org/pypi/example/2/json",
    ]
    assert len(list(client.cache_dir.glob("*.json"))) == 3


def test_cache_size_cap_and_foreign_files(tmp_path, monkeypatch):
    monkeypatch.setattr("pipsentry.pypi_client.time.sleep", lambda _: None)
    monkeypatch.setattr("pipsentry.pypi_client.MAX_CACHE", 410)
    client = PyPIClient(
        tmp_path,
        Session(
            [
                Response(
                    {
                        "info": {
                            "name": f"pkg-{i}",
                            "version": "1",
                            "description": "discard" * 5000,
                        }
                    }
                )
                for i in range(15)
            ]
        ),
    )
    client.cache_dir.mkdir()
    unrelated = client.cache_dir / "notes.json"
    unrelated.write_text("untouched")
    for i in range(15):
        assert client.get(f"pkg-{i}") == {"info": {"name": f"pkg-{i}", "version": "1"}}
    files = set(client.cache_dir.glob("*.json")) - {unrelated}
    assert 0 < len(files) < 15
    assert sum(p.stat().st_size for p in files) <= 410
    assert unrelated.read_text() == "untouched"


def test_zero_ttl_neither_reads_nor_writes_disk(tmp_path):
    client = PyPIClient(tmp_path, Session([Response({"info": INFO})]), ttl=0)
    assert client.get("example") == client.get("example") == {"info": INFO}
    assert not client.cache_dir.exists()


def test_response_deadline_closes_the_stream(tmp_path, monkeypatch):
    now = iter([0, 0, 90, 91])
    monkeypatch.setattr("pipsentry.pypi_client.time.monotonic", lambda: next(now))
    response = Response({"info": INFO})
    with pytest.raises(PyPIError, match="time limit"):
        PyPIClient(tmp_path, Session([response])).get("example")
    assert response.closed


@pytest.mark.parametrize("flags", [(True, False, True), (True, True, True)])
def test_compact_history_preserves_date_bounds_and_yanked_status(tmp_path, flags):
    from pipsentry.checks.registry import release_history

    stamp = "upload_time_iso_8601"
    items = [
        {stamp: f"2024-01-0{day}T00:00:00Z", "yanked": flag, "url": "unused"}
        for day, flag in zip((3, 2, 1), flags, strict=True)
    ]
    data = {"info": INFO, "releases": {"1": items, "2": [], "3": [{}]}}
    session = Session([Response(data)])
    for _ in range(2):
        compact = PyPIClient(tmp_path, session).get("example")
        assert release_history(compact) == release_history(data)
        files = compact["releases"]["1"]
        assert len(files) == 2
        assert all(f.get("yanked", False) for f in files) == all(flags)
        assert all("url" not in f for f in files)
    assert session.calls == 1
