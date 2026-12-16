"""The PyPI client: caching, rate limiting and rejecting malformed responses."""

import json
import time
from pathlib import Path

import pytest
import requests

from pipsentry.pypi_client import PyPIClient, PyPIError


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

    def get(self, *args, **kwargs):
        self.calls += 1
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


class CountingSession:
    def __init__(self, data):
        self.data = data
        self.calls = 0

    def get(self, *args, **kwargs):
        self.calls += 1
        return FakeResponse(self.data)


class FakeResponse:
    def __init__(self, data, status=200):
        self.status_code = status
        self.headers = {}
        self.data = data

    def iter_content(self, size):
        yield json.dumps(self.data).encode()

    def close(self):
        pass


def test_corrupt_cache_is_not_trusted(tmp_path):
    import time

    (tmp_path / "example.json").write_text(
        json.dumps({"time": time.time(), "data": []})
    )

    class Response:
        status_code = 404

        def close(self):
            pass

    class Session:
        def get(self, *args, **kwargs):
            return Response()

    assert PyPIClient(tmp_path, Session()).get("example") is None


def test_network_failure_is_not_reported_as_missing(tmp_path):
    session = Session(
        [requests.ConnectionError("https://user:fake-token@example.invalid")]
    )
    with pytest.raises(PyPIError, match="ConnectionError") as error:
        PyPIClient(tmp_path, session).get("example")
    assert "fake-token" not in str(error.value)


def test_pypi_response_is_cached_offline(tmp_path):
    import json

    fixture = json.loads(
        (Path(__file__).parent / "fixtures/pypi-example.json").read_text()
    )

    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def iter_content(self, size):
            yield json.dumps(fixture).encode()

        def close(self):
            pass

    class Session:
        calls = 0

        def get(self, *args, **kwargs):
            self.calls += 1
            return Response()

    session = Session()
    client = PyPIClient(tmp_path, session)
    assert client.get("example-fixture") == fixture
    assert client.get("example_fixture") == fixture
    assert session.calls == 1


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"info": {}, "releases": []},
        {"info": {}, "urls": [None]},
        {"info": {}, "project_urls": {}, "releases": {"1": None}},
    ],
)
def test_invalid_registry_shapes_are_not_cached(tmp_path, data):
    response = Response(data)
    with pytest.raises(PyPIError):
        PyPIClient(tmp_path, Session([response])).get("example")
    assert response.closed
    assert not (tmp_path / "example.json").exists()


def test_expired_cache_refresh_and_negative_cache(tmp_path, monkeypatch):
    monkeypatch.setattr("pipsentry.pypi_client.time.time", lambda: 1000)
    (tmp_path / "example.json").write_text(
        json.dumps({"time": 0, "data": {"info": {}}})
    )
    session = Session([Response(status=404)])
    client = PyPIClient(tmp_path, session, ttl=100)
    assert client.get("example") is None
    assert client.get("example") is None
    assert session.calls == 1


def test_failed_requests_are_paced(tmp_path, monkeypatch):
    sleeps = []
    monkeypatch.setattr("pipsentry.pypi_client.time.monotonic", lambda: 100)
    monkeypatch.setattr("pipsentry.pypi_client.time.sleep", sleeps.append)
    client = PyPIClient(
        tmp_path, Session([requests.ConnectionError(), Response(status=404)])
    )
    with pytest.raises(PyPIError):
        client.get("example")
    assert client.get("example") is None
    assert sleeps == [pytest.approx(0.2)]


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
    session = CountingSession({"info": {}, "releases": {}, "urls": []})
    client = PyPIClient(blocker / "cache", session)
    for _ in range(3):
        client.get("example")
    assert session.calls == 1


def test_disk_cache_is_shared_between_clients(tmp_path):
    session = CountingSession({"info": {}, "releases": {}, "urls": []})
    PyPIClient(tmp_path, session).get("example")
    PyPIClient(tmp_path, session).get("example")
    assert session.calls == 1


def test_deeply_nested_cache_entry_is_refetched(tmp_path):
    (tmp_path / "example.json").write_text(
        '{"time": %f, "data": %s}' % (time.time(), "[" * 100_000 + "]" * 100_000)
    )
    session = CountingSession({"info": {}, "releases": {}, "urls": []})
    assert PyPIClient(tmp_path, session).get("example") == {
        "info": {},
        "releases": {},
        "urls": [],
    }
