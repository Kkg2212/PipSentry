"""The full dependency tree: lockfiles, pip reports, and wheel-only resolution."""

import json

import pytest

from pipsentry.environment import Environment
from pipsentry.extract import extract_requirements
from pipsentry.models import Constraint, Target
from pipsentry.pypi_client import PyPIError
from pipsentry.tree import resolve

LINUX = Environment.parse("3.12-linux-x86_64")


class Registry:
    """{name: {version: [requirements] or None for an sdist without static metadata}}"""

    def __init__(self, projects, fail=()):
        self.projects, self.fail, self.calls = projects, set(fail), []

    def osv(self, name, version):
        return []

    def index(self, name):
        self.calls.append(name)
        if name in self.fail:
            raise PyPIError("offline")
        versions = self.projects.get(name)
        if versions is None:
            return None
        files = []
        for version, requires in versions.items():
            sdist = requires is None or isinstance(requires, tuple)
            files.append(
                {
                    "filename": f"{name}-{version}.tar.gz"
                    if sdist
                    else f"{name.replace('-', '_')}-{version}-py3-none-any.whl",
                    "url": f"https://files.pythonhosted.org/{name}-{version}",
                    "sha256": "a" * 64,
                    "size": 10,
                    "upload_time": "2020-01-01T00:00:00Z",
                    "yanked": False,
                    "requires_python": None,
                    "metadata_sha256": None if sdist else "b" * 64,
                    "provenance": False,
                }
            )
        return {"status": "active", "files": files}

    def core_metadata(self, file):
        name, _, version = file["url"].rsplit("/", 1)[1].rpartition("-")
        lines = [f"Requires-Dist: {r}" for r in self.projects[name][version]]
        return "\n".join(["Metadata-Version: 2.1", f"Name: {name}", *lines, ""])

    def sdist_metadata(self, file):
        name, _, version = file["url"].rsplit("/", 1)[1].rpartition("-")
        requires = self.projects[name][version]
        return {
            "requires_dist": list(requires or ()),
            "static_dependencies": requires is not None,
        }


def run(projects, *targets, constraints=(), env=LINUX, **kwargs):
    registry = Registry(projects, **kwargs)
    return resolve(
        list(targets), list(constraints), registry, env, registry.sdist_metadata
    )


def versions(tree):
    return {t.name: t.specifier for t in tree.targets if t.via}


def test_transitive_packages_with_the_path_that_needs_them():
    tree = run(
        {
            "a": {"1": ["b>=1", "d; extra == 'x'"]},
            "b": {"1": [], "2": ["c"]},
            "c": {"1": []},
        },
        Target("a"),
    )
    assert versions(tree) == {"b": "==2", "c": "==1"}
    paths = {t.name: t.via for t in tree.targets}
    assert paths == {"a": (), "b": ("a",), "c": ("a", "b")}
    assert not tree.problems


def test_extras_markers_and_constraints():
    projects = {
        "a": {"1": ["b; extra == 'x'", "win; sys_platform == 'win32'", "e[y]"]},
        "b": {"1": [], "2": []},
        "e": {"1": ["f; extra == 'y'"]},
        "f": {"1": []},
        "win": {"1": []},
    }
    tree = run(
        projects,
        Target("a", extras=frozenset({"x"})),
        constraints=[Constraint("b", "<2")],
    )
    assert versions(tree) == {"b": "==1", "e": "==1", "f": "==1"}


def test_backtracking_finds_a_consistent_set():
    projects = {
        "a": {"1": ["c<2"], "2": ["c>=2"]},
        "b": {"1": ["c<2"]},
        "c": {"1": [], "2": []},
    }
    tree = run(projects, Target("a"), Target("b"))
    chosen = {t.name: t.resolved for t in tree.targets if not t.via}
    assert chosen == {"a": "1", "b": "1"}
    assert versions(tree) == {"c": "==1"}


def test_conflicting_groups_are_resolved_apart():
    projects = {
        "a": {"1": ["c<2"]},
        "b": {"1": ["c>=2"]},
        "c": {"1": [], "2": []},
    }
    tree = run(
        projects,
        Target("a", sources=(("r.txt", 1),)),
        Target("b", group="group:dev", sources=(("dev.txt", 1),)),
    )
    assert not tree.problems
    assert {t.specifier for t in tree.targets if t.name == "c"} == {"==1", "==2"}
    tree = run(projects, Target("a"), Target("b"))
    assert "conflict" in tree.problems[0] and "c" in tree.problems[0]


def test_sdists_are_never_built_to_learn_dependencies():
    projects = {"a": {"1": ["old", "new"]}, "old": {"1": None}, "new": {"1": ("b",)}}
    projects["b"] = {"1": []}
    tree = run(projects, Target("a"))
    assert versions(tree) == {"old": "==1", "new": "==1", "b": "==1"}
    [problem] = tree.problems
    assert "old 1" in problem and "without building" in problem


@pytest.mark.parametrize(
    "requirement,word",
    [("x @ https://user:secret@h.invalid/x.whl", "URL"), ("???", "could not be read")],
)
def test_requirements_that_cannot_be_followed(requirement, word):
    tree = run({"a": {"1": [requirement]}}, Target("a"))
    assert word in tree.problems[0] and "secret" not in tree.problems[0]


def test_missing_dependency_is_kept_as_a_target_to_report():
    tree = run({"a": {"1": ["ghost"]}}, Target("a"), Target("nothing"))
    assert {(t.name, t.via) for t in tree.targets} == {
        ("a", ()),
        ("ghost", ("a",)),
        ("nothing", ()),
    }


def test_registry_failure_leaves_the_tree_incomplete():
    tree = run({"a": {"1": ["b"]}}, Target("a"), fail={"b"})
    assert any("offline" in p for p in tree.problems)
    assert [t.name for t in tree.targets] == ["a"]


def test_other_environments_and_private_targets_are_kept_but_not_resolved():
    projects = {"a": {"1": ["b"]}, "b": {"1": []}}
    tree = run(
        projects,
        Target("a", marker='sys_platform == "win32"'),
        Target("private", public=False),
    )
    assert {t.name for t in tree.targets} == {"a", "private"}


def test_endless_dependency_graphs_stop():
    projects = {
        f"p{i}": {
            str(v): [f"p{(i + 1) % 30}!={v}", f"p{(i + 7) % 30}<{v}"]
            for v in range(1, 9)
        }
        for i in range(30)
    }
    tree = run(projects, *(Target(f"p{i}") for i in range(30)))
    assert tree.problems


# Lockfiles


@pytest.mark.parametrize(
    "name,text",
    [
        (
            "uv.lock",
            (
                '[[package]]\nname="app"\nversion="0"\nsource={virtual="."}\n'
                'dependencies=[{name="a"}]\n'
                '[[package]]\nname="a"\nversion="1"\n'
                'source={registry="https://pypi.org/simple"}\ndependencies=[{name="b"}]\n'
                '[[package]]\nname="b"\nversion="2"\n'
                'source={registry="https://pypi.org/simple"}\n'
            ),
        ),
        (
            "poetry.lock",
            (
                '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nB=">=1"\n'
                '[[package]]\nname="b"\nversion="2"\n'
            ),
        ),
        (
            "pdm.lock",
            (
                '[[package]]\nname="a"\nversion="1"\ndependencies=["b>=1"]\n'
                '[[package]]\nname="b"\nversion="2"\n'
            ),
        ),
        (
            "pylock.toml",
            (
                'lock-version="1.0"\n[[packages]]\nname="a"\nversion="1"\n'
                'dependencies=[{name="b"}]\n[[packages]]\nname="b"\nversion="2"\n'
            ),
        ),
    ],
)
def test_lockfiles_show_who_needs_each_package(tmp_path, name, text):
    from pipsentry.extract import extract_manifest

    path = tmp_path / name
    path.write_text(text)
    result = extract_manifest(path, tmp_path)
    assert not result.warnings
    registry = Registry({})
    tree = resolve(
        list(result.declarations),
        [],
        registry,
        LINUX,
        registry.sdist_metadata,
        edges=result.edges,
    )
    assert {t.name: t.via for t in tree.targets} == {"a": (), "b": ("a",)}
    assert not registry.calls


# pip installation reports


def report(tmp_path, *items, version="1"):
    path = tmp_path / "report.json"
    path.write_text(
        json.dumps(
            {
                "version": version,
                "pip_version": "26.0",
                "install": list(items),
                "environment": {
                    "python_full_version": "3.12.4",
                    "python_version": "3.12",
                },
            }
        )
    )
    return path


def item(name, requires=(), requested=False, **info):
    info = info or {
        "url": f"https://files.pythonhosted.org/packages/{name}-1-py3-none-any.whl",
        "archive_info": {"hashes": {"sha256": "c" * 64}},
    }
    return {
        "download_info": info,
        "is_direct": "url" not in info or "pythonhosted" not in info["url"],
        "requested": requested,
        "metadata": {"name": name, "version": "1", "requires_dist": list(requires)},
    }


def test_pip_report_gives_exact_artifacts_and_paths(tmp_path):
    from pipsentry.pip_report import extract_pip_report

    path = report(tmp_path, item("a", ["B>=1; python_version > '3'"], True), item("b"))
    result, env = extract_pip_report(path)
    assert {(t.name, t.specifier, t.hashes) for t in result.declarations} == {
        (n, "==1", frozenset(["c" * 64])) for n in "ab"
    }
    assert result.edges == {"a": {"b"}}
    assert env.python == "3.12.4"
    # The report names the files, so tags of this machine do not matter.
    assert env.wheel_rank("x-1-cp312-cp312-win_amd64.whl") is not None


@pytest.mark.parametrize(
    "bad",
    [
        item("x", url="https://user:secret@h.invalid/x.whl", archive_info={}),
        item(
            "x",
            url="https://files.pythonhosted.org/x-1-py3-none-any.whl",
            archive_info={},
        ),
        item("x", url="git+https://h.invalid/x", vcs_info={"vcs": "git"}),
        item("x", url="file:///home/me/x", dir_info={}),
        {"metadata": {}},
    ],
)
def test_pip_report_entries_we_cannot_verify_are_gaps(tmp_path, bad):
    from pipsentry.pip_report import extract_pip_report

    result, _ = extract_pip_report(report(tmp_path, bad))
    assert len(result.warnings) == 1
    assert "secret" not in result.warnings[0] and "/home/me" not in result.warnings[0]


def test_the_project_itself_in_a_pip_report_is_not_a_dependency(tmp_path):
    from pipsentry.pip_report import extract_pip_report

    own = item("app", ["a"], True, url="file:///work/app", dir_info={"editable": True})
    result, _ = extract_pip_report(report(tmp_path, own, item("a")))
    assert not result.warnings and {t.name for t in result.declarations} == {"a"}


def test_unknown_pip_report_version(tmp_path):
    from pipsentry.pip_report import extract_pip_report

    result, _ = extract_pip_report(report(tmp_path, item("a"), version="2"))
    assert result.warnings and not result.declarations


# End to end


def test_scan_reports_the_tree(tmp_path, monkeypatch, capsys):
    from pipsentry.cli import main

    class Client(Registry):
        def __init__(self, **_):
            super().__init__({"a": {"1": ["b"]}, "b": {"1": ["ghost"]}})

        def get(self, name, version=None):
            if name not in self.projects:
                return None
            return {
                "info": {
                    "name": name,
                    "version": "1",
                    "home_page": "https://x.example",
                },
                "releases": {"1": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}]},
                "vulnerabilities": [],
            }

    monkeypatch.setattr("pipsentry.cli.PyPIClient", Client)
    path = tmp_path / "requirements.txt"
    path.write_text("# x\na\n")
    assert main(["scan", str(path), "--json", "--no-download"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["packages"]["ghost"]["path"] == ["a", "b", "ghost"]
    assert data["packages"]["ghost"]["verdict"] == "BLOCK"
    assert data["packages"]["b"]["declared_at"].endswith("requirements.txt:2")
    assert data["dependencies"] == {"method": "resolved", "direct": 1, "total": 3}
    assert main(["scan", str(path), "--json", "--no-download", "--no-deps"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["packages"]) == {"a"} and data["verdict"] == "INCOMPLETE"
    assert main(["scan", str(path), "--no-download"]) == 1
    assert "needed by a → b" in capsys.readouterr().out


def test_constraints_reach_transitive_packages(tmp_path):
    (tmp_path / "c.txt").write_text("b<2\n")
    (tmp_path / "requirements.txt").write_text("-c c.txt\na\n")
    result = extract_requirements(tmp_path / "requirements.txt")
    registry = Registry({"a": {"1": ["b"]}, "b": {"1": [], "2": []}})
    tree = resolve(
        list(result.declarations),
        result.constraints,
        registry,
        LINUX,
        registry.sdist_metadata,
    )
    assert versions(tree) == {"b": "==1"}
