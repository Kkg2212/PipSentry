"""Version selection and security decisions, with no external services."""

import json

import pytest
from conftest import simple_index

from pipsentry.checks.advisories import advisories
from pipsentry.checks.releases import check_release, select_release
from pipsentry.cli import main
from pipsentry.environment import Environment
from pipsentry.models import Target
from pipsentry.pypi_client import PyPIError
from pipsentry.static_analysis.facts import Examination


def release(version, **fields):
    return {
        "info": {
            "name": "example",
            "version": version,
            "home_page": "https://example.invalid",
        },
        "vulnerabilities": [],
        "urls": [
            {
                "filename": f"example-{version}.tar.gz",
                "packagetype": "sdist",
                "digests": {"sha256": "a" * 64},
            }
        ],
        **fields,
    }


class Registry:
    def osv(self, name, version):
        return []

    def __init__(self):
        self.calls = []
        self.project = release(
            "2.0",
            releases={
                "bad version": [{}],
                "1.0": [{"upload_time_iso_8601": "2022-01-01T12:00:00Z"}],
                "1.1": [{"upload_time_iso_8601": "2023-03-01T12:00:00Z"}],
                "1.5": [{"yanked": True}],
                "1.6": [],
                "2.0": [{"upload_time_iso_8601": "2024-03-01T12:00:00Z"}],
                "3.0rc1": [{}],
            },
        )

    def index(self, name):
        return simple_index("example", self.project["releases"])

    def get(self, name, version=None):
        self.calls.append((name, version))
        if version is None:
            return self.project
        data = release(version)
        if version == "1.0":
            data["vulnerabilities"] = [
                {"id": "PYSEC-0001", "aliases": ["CVE-2000-0001"], "fixed_in": ["1.1"]}
            ]
        if version == "1.5":
            data["info"]["yanked"] = True
        return data


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("", "2.0"),
        ("==1", "1.0"),
        ("==1.0.0", "1.0"),
        ("<2", "1.1"),
        (">=1,<2,!=1.1", "1.0"),
        ("~=1.0", "1.1"),
        ("==1.*", "1.1"),
        ("==1.5", "1.5"),
        ("==1.6", None),
        ("==999", None),
        ("==2", "2.0"),
        (">=3.0rc1", "3.0rc1"),
        ("==1,>2", None),
    ],
)
def test_select_release(spec, expected):
    registry = Registry()
    result = select_release(
        registry.project,
        registry.index("example"),
        Target("example", spec),
        registry,
        Environment.current(),
    )
    assert (result[0]["info"]["version"] if result else None) == expected
    assert not result or [f["filename"] for f in result[1]] == [
        f"example-{expected}.tar.gz"
    ]
    if expected is None or expected == "2.0":
        assert not registry.calls


def test_missing_history_is_not_a_clean_scan():
    with pytest.raises(PyPIError):
        select_release(
            release("2.0"),
            None,
            Target("example", "<2"),
            Registry(),
            Environment.current(),
        )


def test_alias_groups_merge_transitively_and_omit_withdrawn_advisories():
    data = release(
        "1",
        vulnerabilities=[
            {"id": "PYSEC-1", "aliases": ["CVE-1"], "fixed_in": ["1.1"]},
            {"id": "GHSA-2", "fixed_in": ["1.2"]},
            {"id": "GHSA-1", "aliases": ["GHSA-2", "CVE-1"]},
            {"id": "PYSEC-9", "withdrawn": "2023-01-01"},
            {"id": "CVE-3", "details": "must not be logged"},
        ],
    )
    hits = advisories(data)
    assert len(hits) == 2
    assert all(hit.check == "known_vulnerability" for hit in hits)
    assert all(
        text in hits[0].reason
        for text in ["1.1", "1.2", "CVE-1", "GHSA-2", "GHSA-1", "PYSEC-1"]
    )
    assert "PYSEC-9" not in str(hits) and "must not be logged" not in str(hits)


def test_advisory_errors_are_visible():
    assert advisories({"info": {"version": "1"}})[0].check == "incomplete"
    assert (
        advisories(release("1", vulnerabilities=[{"id": "bad\ntext"}]))[0].check
        == "incomplete"
    )


@pytest.mark.parametrize(
    "hashes,expected",
    [
        (["a"], []),
        (["a", "b"], ["hash_mismatch"]),
        (["b"], ["hash_mismatch"]),
    ],
)
def test_hashes_limit_eligible_downloads(hashes, expected):
    data = release("1.0")
    data["urls"].append({"digests": {"sha256": "c" * 64}})
    target = Target("example", "==1", frozenset(v * 64 for v in hashes))
    signals, files = check_release(target, data, data["urls"])
    assert [f.check for f in signals] == expected
    assert files == ([data["urls"][0]] if "a" in hashes else [])


@pytest.mark.parametrize(
    "spec,signal",
    [
        ("==999", "missing_release"),
        ("==1.0", "known_vulnerability"),
        ("==1.5", "yanked"),
    ],
)
def test_cli_risky_pins(monkeypatch, capsys, spec, signal):
    monkeypatch.setattr("pipsentry.cli.PyPIClient", Registry)
    assert (
        main(
            [
                "check",
                "example" + spec,
                "--json",
                "--no-download",
                "--no-deps",
                "--fail-on-high",
            ]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)["packages"]["example"]
    assert report["risk"]["severity"] == "high"
    assert signal in {f["check"] for f in report["findings"]}


@pytest.mark.parametrize("manifest", ["requirements.txt", "pyproject.toml"])
def test_scan_preserves_distinct_platform_pins_and_locations(
    tmp_path, monkeypatch, capsys, manifest
):
    path = tmp_path / manifest
    deps = [
        "Example==1.0; python_version < '3.12'",
        "example==2.0; python_version >= '3.12'",
    ]
    if manifest == "requirements.txt":
        path.write_text("\n".join(deps))
    else:
        path.write_text("[project]\ndependencies = " + json.dumps(deps, indent=2))
    monkeypatch.setattr("pipsentry.cli.PyPIClient", Registry)
    assert (
        main(
            [
                "scan",
                str(path),
                "--json",
                "--no-download",
                "--no-deps",
                "--fail-on-high",
            ]
        )
        == 1
    )
    data = json.loads(capsys.readouterr().out)
    assert set(data["packages"]) == {"Example==1.0", "Example==2.0"}
    for i, (label, report) in enumerate(data["packages"].items(), 1):
        assert label.endswith(report["version"])
        assert report["declared_at"].endswith(
            f":{i + (2 if manifest.endswith('toml') else 0)}"
        )


def test_only_the_pinned_and_matching_archive_is_inspected(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "requirements.txt"
    path.write_text("example==1.1 --hash=sha256:" + "a" * 64 + "\n")
    selected = []
    monkeypatch.setattr("pipsentry.cli.PyPIClient", Registry)
    monkeypatch.setattr(
        "pipsentry.cli.StaticAnalysisCheck._inspect",
        lambda self, item: selected.append(item["filename"]) or Examination([]),
    )
    assert main(["scan", str(path), "--json", "--no-deps"]) == 0
    assert selected == ["example-1.1.tar.gz"]
    path.write_text("example==1.1 --hash=sha256:" + "f" * 64 + "\n")
    assert main(["scan", str(path), "--json", "--no-deps"]) == 1
    assert selected == ["example-1.1.tar.gz"]


def test_no_download_scope_in_sarif(monkeypatch, capsys):
    monkeypatch.setattr("pipsentry.cli.PyPIClient", Registry)
    assert main(["check", "example", "--no-download", "--no-deps", "--sarif"]) == 0
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["properties"]["source_checked"] is False
