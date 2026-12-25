"""Tests run offline. Anything that needs PyPI gets a fake session."""

import base64
import hashlib
import io
import json
import socket
import zipfile

import pytest
from packaging.version import Version

from pipsentry.checks.advisories import affects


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


class FakePyPI:
    """PyPI, its file host and OSV, answering like the real ones. Nothing is sent.

    ``projects`` is {name: {version: {filename: content}}}.
    """

    def __init__(self, projects):
        self.projects = projects
        self.uploaded = {}  # version -> time
        self.publisher = {}  # filename -> GitHub repository
        self.osv = []
        self.requests = []

    def _index(self, name):
        return {
            "meta": {"api-version": "1.4"},
            "name": name,
            "project-status": {"status": "active"},
            "files": [
                {
                    "filename": filename,
                    "url": f"https://files.pythonhosted.org/{filename}",
                    "hashes": {"sha256": hashlib.sha256(content).hexdigest()},
                    "size": len(content),
                    "upload-time": self.uploaded.get(version, "2024-01-01T00:00:00Z"),
                    "requires-python": None,
                    "yanked": False,
                    "provenance": "https://x" if filename in self.publisher else None,
                    **self._metadata(content),
                }
                for version, files in self.projects[name].items()
                for filename, content in files.items()
            ],
        }

    @staticmethod
    def _core(content):
        if not zipfile.is_zipfile(io.BytesIO(content)):
            return None
        with zipfile.ZipFile(io.BytesIO(content)) as wheel:
            return next(
                (wheel.read(n) for n in wheel.namelist() if n.endswith("/METADATA")),
                None,
            )

    def _metadata(self, content):
        core = self._core(content)
        digest = hashlib.sha256(core).hexdigest() if core else None
        return {"core-metadata": {"sha256": digest}} if core else {}

    def _project(self, name, version):
        return {
            "info": {
                "name": name,
                "version": version or list(self.projects[name])[-1],
                "home_page": "https://x.example",
            },
            "releases": {
                v: [{"upload_time_iso_8601": "2024-01-01T00:00:00Z"}]
                for v in self.projects[name]
            },
            "urls": [],
            "vulnerabilities": [],
        }

    def _provenance(self, filename):
        sha256 = hashlib.sha256(self._file(filename)).hexdigest()
        subject = [{"name": filename, "digest": {"sha256": sha256}}]
        raw = base64.b64encode(json.dumps({"subject": subject}).encode()).decode()
        return {
            "attestation_bundles": [
                {
                    "publisher": {
                        "kind": "GitHub",
                        "repository": self.publisher[filename],
                    },
                    "attestations": [{"envelope": {"statement": raw}}],
                }
            ]
        }

    def _file(self, filename):
        for versions in self.projects.values():
            for files in versions.values():
                if filename in files:
                    return files[filename]
        return None

    def _answer(self, url):
        host, _, path = url.removeprefix("https://").partition("/")
        parts = path.strip("/").split("/")
        if host == "files.pythonhosted.org":
            name = parts[-1]
            if name.endswith(".metadata"):
                return self._core(self._file(name.removesuffix(".metadata")))
            return self._file(name)
        assert host == "pypi.org"
        if parts[1] not in self.projects:
            return None
        if parts[0] == "simple":
            return self._index(parts[1])
        if parts[0] == "integrity":
            return self._provenance(parts[3])
        return self._project(parts[1], parts[2] if len(parts) == 4 else None)

    def get(self, url, headers=None, **_):
        self.requests.append(url)
        answer = self._answer(url)
        if isinstance(answer, dict):
            answer = json.dumps(answer).encode()
        status, wanted = 200, (headers or {}).get("Range")
        if answer is None:
            status, answer = 404, b""
        elif wanted:
            first, last = wanted.removeprefix("bytes=").split("-")
            status, answer = 206, answer[int(first) : int(last) + 1]
        return _Response(status, answer)

    def post(self, url, data=None, **_):
        assert url == "https://api.osv.dev/v1/query"
        self.requests.append(url)
        asked = json.loads(data)
        found = [
            r
            for r in self.osv
            if affects(r, asked["package"]["name"], Version(asked["version"]))
        ]
        return _Response(200, json.dumps({"vulns": found}).encode())

    def close(self):
        pass


class _Response:
    def __init__(self, status, body):
        self.status_code, self.body, self.headers = status, body, {}

    def iter_content(self, size):
        yield self.body

    def close(self):
        pass


def make_wheel(name, version, files, requires=()):
    """A wheel that is valid enough to inspect."""
    info = f"{name}-{version}.dist-info"
    lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
    lines += [f"Requires-Dist: {r}" for r in requires]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, content in files.items():
            archive.writestr(zipfile.ZipInfo(path.replace("INFO", info)), content)
        archive.writestr(zipfile.ZipInfo(f"{info}/METADATA"), "\n".join(lines) + "\n")
    return {f"{name}-{version}-py3-none-any.whl": buffer.getvalue()}


@pytest.fixture
def pypi(monkeypatch, tmp_path):
    """Put a FakePyPI behind every client the CLI creates."""

    def install(projects):
        fake = FakePyPI(projects)
        monkeypatch.setattr("requests.Session", lambda: fake)
        monkeypatch.setattr(
            "pipsentry.pypi_client.default_root", lambda: tmp_path / "c"
        )
        monkeypatch.setattr(
            "pipsentry.attestations.verify", lambda *_: ("verified", "")
        )
        return fake

    return install
