"""The command line, run end to end against fake PyPI responses."""

import hashlib
import io
import json
import tarfile

import pytest
from conftest import simple_index

from pipsentry import __version__
from pipsentry.cli import inspect_packages, main
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.scoring import score_findings
from pipsentry.tree import Tree


def finding(kind):
    return {
        "check": kind,
        "reason": "example",
        "file": None,
        "line": None,
        "snippet": None,
    }


def test_scan_requirements_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda packages, client, **_: (
            {
                p: {
                    "findings": [],
                    "risk": {"score": 0, "severity": "low", "contributions": []},
                }
                for p in packages
            },
            [],
        ),
    )
    path = tmp_path / "requirements.txt"
    path.write_text("requests>=2\nPyYAML\n")
    monkeypatch.setattr(
        "pipsentry.cli.expand", lambda result, *_, **__: Tree([*result.declarations])
    )
    assert main(["scan", str(path), "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output.pop("schema_version") == "1.0"
    assert output.pop("tool") == {"name": "PipSentry", "version": __version__}
    assert output.pop("data").keys() == {"popular_names", "import_names"}
    assert output == {
        "packages": {
            p: {
                "findings": [],
                "risk": {"score": 0, "severity": "low", "contributions": []},
                "declared_at": f"{path.resolve()}:{line}",
                "verdict": "PASS",
            }
            for p, line in (("PyYAML", 2), ("requests", 1))
        },
        "warnings": [],
        "verdict": "PASS",
        "source_checked": True,
        "mode": "full",
        "dependencies": {"method": "resolved", "direct": 2, "total": 2},
    }


def test_scan_warns_on_unparseable_dependency(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages", lambda packages, client, **_: ({}, [])
    )
    path = tmp_path / "requirements.txt"
    path.write_text("not a valid requirement ???\n")
    assert main(["scan", str(path)]) == 1
    assert "could not parse" in capsys.readouterr().err


def test_json_declared_at_is_relative_inside_working_directory(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda packages, client, **_: (
            {p: {"findings": [], "risk": {"severity": "low"}} for p in packages},
            [],
        ),
    )
    (tmp_path / "requirements.txt").write_text("six\n")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "requirements.txt", "--no-deps", "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["packages"]["six"]["declared_at"] == "requirements.txt:1"


@pytest.mark.parametrize("command", ["requirements", "pyproject", "source", "check"])
@pytest.mark.parametrize("mode", [[], ["--json"], ["--sarif"]])
def test_all_cli_paths(tmp_path, monkeypatch, capsys, command, mode):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, source in {
            "setup.py": b'print("never run")\n',
            "PKG-INFO": b"Metadata-Version: 2.2\nName: requests\nVersion: 1\n",
        }.items():
            member = tarfile.TarInfo("fixture/" + name)
            member.size = len(source)
            tar.addfile(member, io.BytesIO(source))
    content = buffer.getvalue()
    metadata = {
        "info": {
            "home_page": "https://example.org",
            "name": "requests",
            "version": "1",
        },
        "vulnerabilities": [],
        "releases": {"1": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]},
        "urls": [
            {
                "packagetype": "sdist",
                "filename": "requests-1.tar.gz",
                "url": "https://files.pythonhosted.org/a",
                "digests": {"sha256": hashlib.sha256(content).hexdigest()},
            }
        ],
    }
    [item] = metadata["urls"]
    index = {
        "meta": {"api-version": "1.4"},
        "name": "requests",
        "files": [
            {
                "filename": item["filename"],
                "url": item["url"],
                "hashes": item["digests"],
                "upload-time": "2020-01-01T00:00:00Z",
            }
        ],
    }

    class Response:
        status_code = 200

        def __init__(self, data):
            self.data = data
            self.headers = {}

        def iter_content(self, size):
            yield self.data

        def close(self):
            pass

    class Session:
        def post(self, url, **kwargs):
            assert url == "https://api.osv.dev/v1/query"
            return Response(b"{}")

        def get(self, url, **kwargs):
            if url.startswith("https://pypi.org/simple/"):
                return Response(json.dumps(index).encode())
            return Response(
                json.dumps(metadata).encode()
                if url.startswith("https://pypi.org/")
                else content
            )

    monkeypatch.setattr("requests.Session", Session)
    monkeypatch.setattr(
        "pipsentry.cli.PyPIClient", lambda: PyPIClient(tmp_path / "cache", Session())
    )
    (tmp_path / "requirements.txt").write_text("requests\n")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies=["requests"]\n')
    (tmp_path / "src").mkdir()
    (tmp_path / "src/main.py").write_text("import requests\n")
    targets = {
        "requirements": ["scan", str(tmp_path / "requirements.txt")],
        "pyproject": ["scan", str(tmp_path / "pyproject.toml")],
        "source": ["scan", str(tmp_path / "src")],
        "check": ["check", "requests"],
    }
    assert main(targets[command] + mode) == 0
    output = capsys.readouterr()
    assert not output.err
    if mode:
        report = json.loads(output.out)
        assert (
            report["version"] == "2.1.0"
            if mode == ["--sarif"]
            else "requests" in report["packages"]
        )
    else:
        assert "requests:" in output.out


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["check"],
        ["scan", "/does-not-exist"],
        ["check", "requests", "--json", "--sarif"],
    ],
)
def test_usage_errors_exit_two(args):
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2


def test_invalid_name_is_json_error_not_crash(capsys):
    assert main(["check", "../oops", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["warnings"]


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "https://user:fake-password@example.invalid/requirements.txt"],
        ["scan", "//user:fake-password@example.invalid/requirements.txt"],
        [
            "scan",
            "requirements.txt",
            "--index-url",
            "https://user:fake-password@example.invalid",
        ],
        ["check", "requests", "--token", "fake-password"],
        ["check", "requests", "--fail-on", "fake-password"],
        ["check", "requests", "--json=https://user:fake-password@example.invalid"],
        ["https://user:fake-password@example.invalid"],
    ],
)
def test_argument_errors_do_not_echo_credentials(args, capsys):
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
    assert "fake-password" not in capsys.readouterr().err


@pytest.mark.parametrize("mode", [[], ["--json"], ["--sarif"]])
def test_private_input_stays_out_of_reports_and_logs(
    mode, tmp_path, capsys, caplog, monkeypatch
):
    caplog.set_level("DEBUG")
    monkeypatch.setenv("COLUMNS", "240")
    url = "https://user:fake-password@example.invalid/simple?token=fake-token"
    path = tmp_path / "requirements.txt"
    path.write_text(f"--index-url {url}\ninvalid @ {url} extra text\n-r {url}\n")
    for args in (["scan", str(path)], ["check", url]):
        assert main([*args, "--verbose", *mode]) == 1
        out, err = capsys.readouterr()
        combined = out + err + caplog.text
        for secret in ("fake-password", "fake-token", "example.invalid"):
            assert secret not in combined
        if args[0] == "scan":
            for line in (1, 2, 3):
                assert f"requirements.txt:{line}" in combined
        if mode == ["--json"]:
            report = json.loads(out)
            assert report["warnings"] and not report["packages"]
        elif mode == ["--sarif"]:
            invocation = json.loads(out)["runs"][0]["invocations"][0]
            assert not invocation["executionSuccessful"]
            assert invocation["toolExecutionNotifications"]


def test_cli_fails_for_high_risk(monkeypatch, capsys):
    items = [finding("missing")]
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda packages, client, **_: (
            {"bad": {"findings": items, "risk": score_findings(items)}},
            [],
        ),
    )
    assert main(["check", "bad", "--json", "--no-deps", "--fail-on-high"]) == 1
    assert '"score": 70' in capsys.readouterr().out


def test_cli_reports_incomplete_scan(monkeypatch, capsys):
    items = [finding("incomplete")]
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda packages, client, **_: (
            {"pkg": {"findings": items, "risk": score_findings(items)}},
            [],
        ),
    )
    assert main(["check", "pkg", "--no-deps", "--sarif"]) == 1
    assert '"ruleId": "incomplete"' in capsys.readouterr().out


def test_registry_outage_still_reports_typosquat():
    class Offline:
        def get(self, name):
            raise PyPIError("offline")

    reports, errors = inspect_packages({"reqeusts"}, Offline())
    checks = {f["check"] for f in reports["reqeusts"]["findings"]}
    assert checks == {"typosquat", "incomplete"}
    assert errors


class Registry:
    """Just enough PyPI metadata for the registry checks to pass quietly."""

    def osv(self, name, version):
        return []

    def index(self, package):
        return simple_index(package, self.get(package)["releases"])

    def get(self, package):
        return {
            "info": {
                "home_page": "https://example.org",
                "name": package,
                "version": "22",
            },
            "vulnerabilities": [],
            "releases": {
                v: [{"upload_time_iso_8601": f"20{v}-01-01T00:00:00Z"}]
                for v in ("20", "21", "22")
            },
            "urls": [],
        }


def test_no_download_never_runs_static_analysis(monkeypatch):
    class Forbidden:
        def __init__(self, client, **_):
            pass

        def examine(self, files):
            raise AssertionError("archives must not be downloaded")

    monkeypatch.setattr("pipsentry.cli.StaticAnalysisCheck", Forbidden)
    reports, errors = inspect_packages({"six"}, Registry(), download=False)
    assert errors == []
    assert not [f for f in reports["six"]["findings"] if f["check"] == "incomplete"]
    with pytest.raises(AssertionError):
        inspect_packages({"six"}, Registry())


def test_no_download_is_visible_in_every_output(monkeypatch, capsys):
    seen = []

    def fake(packages, client, download=True, **_):
        seen.append(download)
        return {p: {"findings": [], "risk": score_findings([])} for p in packages}, []

    monkeypatch.setattr("pipsentry.cli.inspect_packages", fake)
    assert main(["check", "six", "--no-download", "--no-deps", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["source_checked"] is False
    assert main(["check", "six", "--no-download", "--no-deps"]) == 0
    assert "Source code was not checked" in capsys.readouterr().out
    assert seen == [False, False]


def test_version_flag(capsys):
    from pipsentry import __version__

    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert capsys.readouterr().out.strip() == f"pipsentry {__version__}"


def test_offline_is_name_only_and_never_opens_registry(monkeypatch, capsys):
    monkeypatch.setattr(
        "pipsentry.cli.PyPIClient", lambda: pytest.fail("registry used")
    )
    assert (
        main(["check", "reqeusts==1.0", "--offline", "--fail-on", "medium", "--json"])
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert report["mode"] == "offline" and report["source_checked"] is False
    assert [f["check"] for f in report["packages"]["reqeusts"]["findings"]] == [
        "typosquat"
    ]
    assert main(["check", "reqeusts", "--offline", "--fail-on-high"]) == 0


def test_local_archive_hash_verification_precedes_analysis(
    tmp_path, monkeypatch, capsys
):
    import zipfile

    path = tmp_path / "local.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("demo/__init__.py", "import os\nos.getenv('KEY')\n")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(
        "pipsentry.cli.PyPIClient", lambda: pytest.fail("registry used")
    )
    assert main(["scan", str(path), "--json", "--sha256", digest.upper()]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "archive" and data["source_checked"]
    report = data["packages"]["local.whl"]
    assert report["sha256"] == digest
    assert "env_access" in {f["check"] for f in report["findings"]}
    monkeypatch.setattr(
        "pipsentry.static_analysis.analyzer.inspect_archive",
        lambda *args: pytest.fail("unverified archive read"),
    )
    assert main(["scan", str(path), "--sha256", "0" * 64, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert not result["source_checked"]
    assert result["packages"]["local.whl"]["findings"][0]["check"] == "hash_mismatch"


def test_local_archive_refuses_links_and_bad_hash_arguments(tmp_path, capsys):
    real = tmp_path / "source.tar.gz"
    real.write_bytes(b"invalid")
    link = tmp_path / "link.tar.gz"
    link.symlink_to(real)
    assert main(["scan", str(link), "--offline", "--sarif"]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert not run["invocations"][0]["executionSuccessful"]
    assert run["invocations"][0]["properties"]["mode"] == "archive"
    with pytest.raises(SystemExit, match="2"):
        main(["scan", str(real), "--sha256", "invalid"])


@pytest.mark.parametrize(
    "path",
    [r"\\example.invalid\share\requirements.txt", "//example.invalid/share/uv.lock"],
)
def test_scan_rejects_unc_before_stat(path, monkeypatch):
    from pathlib import Path

    monkeypatch.setattr(Path, "exists", lambda self: pytest.fail("network path probed"))
    with pytest.raises(SystemExit) as error:
        main(["scan", path, "--offline"])
    assert error.value.code == 2
