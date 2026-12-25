"""Tests run offline. Anything that needs PyPI gets a fake session."""

import socket

import pytest


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("Tests must not use the network")

    monkeypatch.setattr(socket.socket, "connect", denied)
    monkeypatch.setattr(socket.socket, "connect_ex", denied)


@pytest.fixture(autouse=True)
def no_retry_delay(monkeypatch):
    monkeypatch.setattr("pipsentry.http.BACKOFF", 0)


def simple_index(name, releases, digest="a" * 64, **fields):
    """A project's file list as PyPIClient.index returns it: one sdist per version."""
    return {
        "status": "active",
        "files": [
            {
                "filename": f"{name}-{version}.tar.gz",
                "url": f"https://files.pythonhosted.org/{name}-{version}.tar.gz",
                "sha256": digest,
                "size": 100,
                "upload_time": item.get("upload_time_iso_8601", "2020-01-01T00:00:00Z"),
                "yanked": bool(item.get("yanked")),
                "requires_python": None,
                "metadata_sha256": None,
                "provenance": False,
                **fields,
            }
            for version, items in releases.items()
            for item in items
        ],
    }
