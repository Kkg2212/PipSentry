"""Extras, markers, groups, constraints and origins survive extraction, diff and the PR gate."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

from pipsentry.cli import main
from pipsentry.extract import extract_manifest, extract_pyproject, extract_requirements
from pipsentry.tree import Tree


def by_name(result):
    return {t.name: t for t in result.declarations}


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_requirement_fields_are_preserved(tmp_path):
    path = write(
        tmp_path / "requirements.txt",
        'Requests[Socks,security]>=2; python_version < "3.13"\nsix\n',
    )
    target = by_name(extract_requirements(path))["Requests"]
    assert target.extras == {"socks", "security"}
    assert target.marker == 'python_version < "3.13"'
    assert target.group == "" and not target.prereleases
    assert target.sources == ((str(path.resolve()), 1),)


def test_every_declaring_line_is_kept(tmp_path):
    write(tmp_path / "more.txt", "six\n")
    path = write(tmp_path / "requirements.txt", "six\n-r more.txt\n")
    [target] = extract_requirements(path).declarations
    assert [(Path(p).name, line) for p, line in target.sources] == [
        ("requirements.txt", 1),
        ("more.txt", 1),
    ]


def test_pyproject_groups_are_named(tmp_path):
    path = write(
        tmp_path / "pyproject.toml",
        '[build-system]\nrequires=["setuptools"]\n'
        '[project]\nname="demo"\ndependencies=["six"]\n'
        '[project.optional-dependencies]\ntest=["pytest"]\nall=["demo[test]"]\n'
        '[dependency-groups]\ndev=["ruff"]\n',
    )
    result = extract_pyproject(path)
    assert not result.warnings
    # demo[test] refers to the project itself: its members are already listed.
    assert {t.name: t.group for t in result.declarations} == {
        "setuptools": "build-system",
        "six": "",
        "pytest": "extra:test",
        "ruff": "group:dev",
    }


@pytest.mark.parametrize(
    ("before", "after", "note"),
    [
        ("requests", "requests[socks]", "Extras added: socks."),
        ('six; python_version < "3.9"', "six", "An environment marker was removed."),
        ("six", 'six; sys_platform == "linux"', "An environment marker was added."),
        ("six", "--pre\nsix", "Pre-releases are now allowed."),
    ],
)
def test_diff_reports_each_kind_of_change(tmp_path, capsys, before, after, note):
    old = write(tmp_path / "old/requirements.txt", before + "\n")
    new = write(tmp_path / "new/requirements.txt", after + "\n")
    assert main(["diff", str(old), str(new), "--json", "--fail-on-change"]) == 1
    [change] = json.loads(capsys.readouterr().out)["changes"]
    assert change["kind"] == "changed" and note in change["review"]
    assert main(["diff", str(old), str(new)]) == 0
    assert note in capsys.readouterr().out


def test_diff_reports_group_and_constraint_changes(tmp_path, capsys):
    text = (
        '[project]\nname="demo"\ndependencies=[{0}]\n[dependency-groups]\ndev=[{1}]\n'
    )
    old = write(tmp_path / "old/pyproject.toml", text.format("", '"six"'))
    new = write(tmp_path / "new/pyproject.toml", text.format('"six"', ""))
    main(["diff", str(old), str(new), "--json"])
    [change] = json.loads(capsys.readouterr().out)["changes"]
    assert change["before"][0]["group"] == "group:dev"
    assert change["after"][0]["group"] == ""
    for side, pin in (("old", "<2"), ("new", "<3")):
        write(tmp_path / side / "requirements.txt", "six\n-c limits.txt\n")
        write(tmp_path / side / "limits.txt", f"six{pin}\nunused==1\n")
    paths = [str(tmp_path / side / "requirements.txt") for side in ("old", "new")]
    main(["diff", *paths, "--json"])
    changes = json.loads(capsys.readouterr().out)["changes"]
    # A constraint for a package nobody requires installs nothing.
    assert [c["name"] for c in changes] == ["six"]
    assert changes[0]["after"][0]["constraints"] == ["<3"]


@pytest.fixture
def pr_check():
    path = Path(__file__).resolve().parents[1] / "scripts/check_added.py"
    spec = importlib.util.spec_from_file_location("check_added", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # These tests are about what changed. test_tree covers resolving.
    module.expand = lambda result, *_, **__: Tree(list(result.declarations))
    return module


def commit(repo, message):
    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True
        ).stdout

    git("add", "-A")
    identity = ["-c", "user.name=Fixture", "-c", "user.email=f@example.invalid"]
    git(*identity, "commit", "-qm", message)
    return git("rev-parse", "HEAD").decode().strip()


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("requests\n", "requests[socks]\n"),
        ('six; python_version < "3"\n', "six\n"),
        ("six\n", "--pre\nsix\n"),
        ("six\n-c limits.txt\n", "six\n"),
    ],
)
def test_pr_gate_sees_each_kind_of_change(
    tmp_path, monkeypatch, pr_check, before, after
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    write(tmp_path / "limits.txt", "six==1.16.0\n")
    write(tmp_path / "requirements.txt", before)
    base = commit(tmp_path, "base")
    write(tmp_path / "requirements.txt", after)
    head = commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    seen = []
    monkeypatch.setattr(
        pr_check,
        "inspect_packages",
        lambda targets, client, **_: (seen.extend(targets.values()) or {}, []),
    )
    pr_check.main([base, head])
    assert len(seen) == 1


def test_report_shows_what_was_declared(tmp_path, capsys):
    path = write(
        tmp_path / "requirements.txt", 'requests[socks]>=2; python_version > "3"\n'
    )
    main(["scan", str(path), "--offline", "--json"])
    report = json.loads(capsys.readouterr().out)["packages"]["requests"]
    assert report["extras"] == ["socks"]
    assert report["marker"] == 'python_version > "3"'


# pip's own file format rules (pip/_internal/req/req_file.py)


def test_comment_ending_in_a_backslash_does_not_hide_the_next_line(tmp_path):
    path = write(tmp_path / "requirements.txt", "# note \\\nsix\nrequests \\\n# x\n")
    assert set(by_name(extract_requirements(path))) == {"six", "requests"}


@pytest.mark.parametrize(
    "data",
    [
        "# -*- coding: utf-7 -*-\n+AHMAaQB4-\n".encode("ascii"),
        "six\n".encode("utf-16"),
        b"\xff\xfe\x00\x00" + "six\n".encode("utf-32-le"),
    ],
    ids=["pep263", "utf-16", "utf-32"],
)
def test_requirements_encoding_follows_pip(tmp_path, data):
    path = tmp_path / "requirements.txt"
    path.write_bytes(data)
    result = extract_requirements(path)
    assert set(by_name(result)) == {"six"}, result.warnings


@pytest.mark.parametrize(
    "line",
    [
        "--prefer-binary --index-url https://private.invalid/simple",
        "--extra-index https://private.invalid/simple",
        "--prefer-binary -i https://private.invalid/simple",
        "--pypi-url https://private.invalid/simple",
    ],
)
def test_every_option_on_a_line_is_read(tmp_path, line):
    path = write(tmp_path / "requirements.txt", f"internal\n{line}\n")
    result = extract_requirements(path)
    assert not by_name(result)["internal"].public
    assert result.warnings and "private.invalid" not in str(result.warnings)


@pytest.mark.parametrize(
    "line",
    [
        "-i https://pypi.org/simple",
        "--index-url=https://pypi.org/simple/",
        "--extra-index-url https://pypi.python.org/simple",
        "--no-require-hashes",
        "--only-final :all:",
    ],
)
def test_official_index_and_neutral_options_are_accepted(tmp_path, line):
    path = write(tmp_path / "requirements.txt", f"{line}\nsix\n")
    result = extract_requirements(path)
    assert not result.warnings
    assert by_name(result)["six"].public


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ("--pre", {"six": True, "attrs": True}),
        ("--all-releases :all:", {"six": True, "attrs": True}),
        ("--all-releases=six", {"six": True, "attrs": False}),
    ],
)
def test_prerelease_options_apply_to_targets(tmp_path, options, expected):
    path = write(tmp_path / "requirements.txt", f"six\nattrs\n{options}\n")
    result = extract_requirements(path)
    assert not result.warnings
    assert {t.name: t.prereleases for t in result.declarations} == expected


def test_constraints_only_limit_what_is_required(tmp_path):
    write(tmp_path / "limits.txt", "urllib3<3\nsix==1.16.0\n-r nested.txt\n")
    write(tmp_path / "nested.txt", 'idna<4; python_version < "3"\n')
    path = write(tmp_path / "requirements.txt", "six>=1\nidna\n-c limits.txt\n")
    result = extract_requirements(path)
    assert not result.warnings
    found = by_name(result)
    assert set(found) == {"six", "idna"}
    assert found["six"].specifier == ">=1"
    assert found["six"].constraints == ("==1.16.0",)
    # Everything in a constraints file is a constraint, including its -r files.
    assert found["idna"].constraints == ('<4; python_version < "3"',)
    assert {c.name for c in result.constraints} == {"urllib3", "six", "idna"}


@pytest.mark.parametrize("line", ["-e .", "--editable=.[test]", ".", "./", "-e ./lib"])
def test_in_tree_projects_supply_their_dependencies(tmp_path, line):
    config = (
        '[project]\nname="demo"\ndependencies=["six"]\n'
        '[project.optional-dependencies]\ntest=["pytest"]\nother=["never-installed"]\n'
    )
    write(tmp_path / "pyproject.toml", config)
    write(tmp_path / "lib/pyproject.toml", config)
    path = write(tmp_path / "requirements.txt", line + "\n")
    result = extract_requirements(path)
    assert not result.warnings
    expected = {"six", "pytest"} if "[test]" in line else {"six"}
    assert set(by_name(result)) == expected


def test_editable_outside_project_or_remote_is_a_private_warning(tmp_path):
    for line in ("-e ../other", "-e git+https://token@example.invalid/r", "/srv/lib"):
        path = write(tmp_path / "requirements.txt", line + "\n")
        result = extract_requirements(path)
        assert not result.declarations
        [warning] = result.warnings
        assert "token" not in warning and "/srv/lib" not in warning


def test_setup_py_project_uses_literal_dependencies_only(tmp_path):
    path = write(tmp_path / "requirements.txt", "-e .\n")
    write(
        tmp_path / "setup.py",
        "from setuptools import setup\nDEPS = ['six>=1']\n"
        "setup(name='x', install_requires=DEPS, extras_require={'t': ['pytest']})\n",
    )
    result = extract_requirements(path)
    assert set(by_name(result)) == {"six"} and not result.warnings
    write(tmp_path / "setup.py", "setup(install_requires=open('r').read())\n")
    result = extract_requirements(path)
    assert not result.declarations and "without running" in result.warnings[0]


# Item 3: more manifests


def test_setup_cfg(tmp_path):
    write(tmp_path / "base.txt", "attrs\n")
    path = write(
        tmp_path / "setup.cfg",
        "[metadata]\nname = demo\n[options]\ninstall_requires =\n  six>=1\n"
        "  # comment\n  file: base.txt\nsetup_requires = wheel; idna\n"
        "[options.extras_require]\ntest = pytest\n  demo[other]\nother = file: base.txt\n",
    )
    result = extract_manifest(path, tmp_path)
    groups = {(t.name, t.group) for t in result.declarations}
    assert ("six", "") in groups and ("pytest", "extra:test") in groups
    assert ("attrs", "extra:other") in groups
    assert ("wheel", "build-system") in groups and ("idna", "build-system") in groups
    # setuptools does not allow file: mixed into a list.
    assert len(result.warnings) == 1
    line = next(loc[1] for t, loc in result.declarations.items() if t.name == "six")
    assert line == 5


def test_setup_cfg_for_tools_only_is_silent(tmp_path):
    path = write(tmp_path / "setup.cfg", "[flake8]\nmax-line-length = 88\n")
    result = extract_manifest(path, tmp_path)
    assert not result.declarations and not result.warnings


def test_pep723_script_metadata(tmp_path, capsys):
    path = write(
        tmp_path / "tool.py",
        "#!/usr/bin/env python\n# /// script\n# requires-python = '>=3.11'\n"
        "# dependencies = [\n#   'six[extra]>=1',\n# ]\n# ///\nimport six, yaml\n",
    )
    main(["scan", str(path), "--offline", "--json"])
    packages = json.loads(capsys.readouterr().out)["packages"]
    assert set(packages) == {"six", "PyYAML"}
    assert packages["six"]["extras"] == ["extra"]
    assert packages["six"]["declared_at"].endswith("tool.py:5")
    assert packages["PyYAML"]["guessed"] is True
    block = "# /// script\n# dependencies = []\n# ///\n"
    path.write_text(block + "x = 1\n" + block)
    assert main(["scan", str(path), "--offline"]) == 1
    assert "script" in capsys.readouterr().err


def test_scan_directory_reads_manifests_and_imports(tmp_path, capsys):
    write(tmp_path / "app/main.py", "import requests, yaml, mystery_module\n")
    write(tmp_path / "requirements.txt", "requests==2.32.3\n")
    write(tmp_path / "sub/pyproject.toml", '[project]\ndependencies=["six"]\n')
    write(tmp_path / ".venv/requirements.txt", "hidden\n")
    main(["scan", str(tmp_path), "--offline", "--json"])
    packages = json.loads(capsys.readouterr().out)["packages"]
    # The declared pin wins over the import. Undeclared imports are guesses.
    assert set(packages) == {"requests", "six", "PyYAML", "mystery_module"}
    assert packages["requests"]["specifier"] == "==2.32.3"
    assert "guessed" not in packages["requests"]
    assert packages["mystery_module"]["guessed"] is True


def test_unmapped_import_missing_from_pypi_is_a_weak_guess(
    tmp_path, capsys, monkeypatch
):
    class Registry:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, name, version=None):
            return None

        def index(self, name):
            return None

    monkeypatch.setattr("pipsentry.cli.PyPIClient", Registry)
    write(tmp_path / "main.py", "import mystery_module\n")
    assert main(["scan", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)["packages"]["mystery_module"]
    assert report["risk"]["severity"] == "low"
    assert [f["check"] for f in report["findings"]] == ["unresolved_import"]
