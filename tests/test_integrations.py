"""The pre-commit hook and the pull-request check used by the GitHub Action."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

from pipsentry.hooks import main as hook
from pipsentry.models import Target
from pipsentry.tree import Tree


@pytest.fixture
def pr_check():
    path = Path(__file__).resolve().parents[1] / "scripts/check_added.py"
    spec = importlib.util.spec_from_file_location("check_added", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # These tests are about what changed. test_tree covers resolving.
    module.expand = lambda result, *_, **__: Tree(list(result.declarations))
    return module


def _commit(repo: Path, message: str) -> str:
    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True
        ).stdout

    git("add", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-qm",
        message,
    )
    return git("rev-parse", "HEAD").decode().strip()


def test_git_inventory_resolves_nested_files_and_rejects_escape(
    tmp_path, monkeypatch, pr_check
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "requirements.txt").write_text("-r nested.txt\n")
    (tmp_path / "nested.txt").write_text("requests\n")
    base = _commit(tmp_path, "base")
    (tmp_path / "nested.txt").write_text("requests\nPyYAML\n")
    _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    assert pr_check.inventory(base) == ({Target("requests")}, [])
    assert pr_check.inventory("HEAD") == ({Target("requests"), Target("pyyaml")}, [])
    seen = []
    monkeypatch.setattr(
        pr_check,
        "inspect_packages",
        lambda packages, client, **_: (seen.append(packages) or {}, []),
    )
    assert pr_check.main([base, "HEAD"]) == 0
    assert seen == [{"pyyaml": Target("pyyaml")}]
    assert pr_check.main(["nonexistent-ref", "HEAD"]) == 1
    (tmp_path / "nested.txt").write_text("-r /etc/passwd\n")
    _commit(tmp_path, "escape")
    _, [(message, _)] = pr_check.inventory("HEAD")
    assert "escapes" in message


def test_hook_scans_actual_files_and_retains_failure(monkeypatch):
    calls = []

    def scan(args):
        calls.append(args)
        return int(args[1].endswith("pyproject.toml"))

    monkeypatch.setattr("pipsentry.hooks.scan", scan)
    assert hook(["pyproject.toml", "nested/requirements-dev.txt"]) == 1
    assert calls == [
        ["scan", "pyproject.toml", "--fail-on-high"],
        ["scan", "nested/requirements-dev.txt", "--fail-on-high"],
    ]
    assert hook([]) == 0


def test_hook_passes_options_through(monkeypatch):
    calls = []
    monkeypatch.setattr("pipsentry.hooks.scan", lambda args: calls.append(args) or 0)
    assert hook(["--no-download", "requirements.txt"]) == 0
    assert calls == [["scan", "requirements.txt", "--fail-on-high", "--no-download"]]


def test_pr_is_not_failed_by_base_branch_warnings(tmp_path, monkeypatch, pr_check):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "requirements.txt").write_text(
        "--index-url https://example.invalid\nrequests\n"
    )
    base = _commit(tmp_path, "base")
    (tmp_path / "requirements.txt").write_text(
        "# moved down a line\n--index-url https://example.invalid\nrequests\n"
    )
    head = _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        pr_check, "inspect_packages", lambda packages, client, **_: ({}, [])
    )
    _, [(message, _)] = pr_check.inventory(head)
    assert message.startswith("requirements.txt:2: unsupported pip option")
    assert "example.invalid" not in message
    assert pr_check.main([base, head]) == 0


@pytest.mark.parametrize("change", ["replace", "duplicate"])
def test_pr_still_flags_new_private_warnings(
    tmp_path, monkeypatch, pr_check, capsys, change
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    path = tmp_path / "requirements.txt"
    option = "--index-url https://user:demo-password@example.invalid/simple\n"
    path.write_text(option)
    base = _commit(tmp_path, "base")
    path.write_text(
        option * 2 if change == "duplicate" else option.replace("demo", "changed")
    )
    head = _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    assert pr_check.main([base, head]) == 1
    warning = capsys.readouterr().err
    assert warning.count("unsupported pip option") == 1
    assert "requirements.txt:" in warning
    assert "password" not in warning and "example.invalid" not in warning


def test_large_unrelated_text_file_does_not_fail_inventory(
    tmp_path, monkeypatch, pr_check
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "requirements.txt").write_text("-r common.in\n")
    (tmp_path / "common.in").write_text("requests\n")
    (tmp_path / "dataset.txt").write_text("x" * 4096)
    head = _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(pr_check, "MAX_MANIFEST", 1024)
    assert pr_check.inventory(head) == ({Target("requests")}, [])


@pytest.mark.parametrize("filename", ["requirements.txt", "uv.lock", "pyproject.toml"])
def test_pr_checks_version_only_change(tmp_path, monkeypatch, pr_check, filename):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    template = {
        "requirements.txt": "example==VERSION\n",
        "uv.lock": '[[package]]\nname="example"\nversion="VERSION"\nsource={registry="https://pypi.org/simple"}\n',
        "pyproject.toml": '[project]\ndependencies=["example==VERSION"]\n',
    }[filename]
    path = tmp_path / filename
    path.write_text(template.replace("VERSION", "1.0"))
    base = _commit(tmp_path, "base")
    path.write_text(template.replace("VERSION", "2.0"))
    head = _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    seen = []
    monkeypatch.setattr(
        pr_check,
        "inspect_packages",
        lambda targets, client: (seen.extend(targets.values()) or {}, []),
    )
    assert pr_check.main([base, head]) == 0
    assert seen == [Target("example", "==2.0")]


@pytest.mark.parametrize("options", [["--fail-on", "medium"], ["--fail-on=medium"]])
def test_hook_preserves_threshold_and_protects_path_arguments(monkeypatch, options):
    calls = []
    monkeypatch.setattr("pipsentry.hooks.scan", lambda args: calls.append(args) or 0)
    assert hook([*options, "-nested/requirements.txt", "uv.lock"]) == 0
    assert calls == [
        ["scan", "./-nested/requirements.txt", *options],
        ["scan", "uv.lock", *options],
    ]


@pytest.mark.parametrize("stream", [b"", b"xyz blob 2\nhi\n", b"abc blob 2\nh\n"])
def test_pr_batch_checks_headers_and_lengths(pr_check, tmp_path, monkeypatch, stream):
    monkeypatch.setattr(pr_check, "git", lambda *a, **kw: stream)
    with pytest.raises(ValueError):
        pr_check._copy_blobs([(tmp_path / "abc", "abc", 2)])


def test_pr_checks_hash_only_changes_and_batches_git_reads(
    tmp_path, monkeypatch, pr_check
):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    path = tmp_path / "requirements.txt"
    template = "example==1 --hash=sha256:"
    path.write_text(template + "a" * 64)
    (tmp_path / "requirements-dev.txt").write_text("requests\n")
    base = _commit(tmp_path, "base")
    path.write_text(template + "b" * 64)
    head = _commit(tmp_path, "head")
    monkeypatch.chdir(tmp_path)
    seen, calls = [], []
    git = pr_check.git

    def count(*args, **kwargs):
        calls.append(args)
        return git(*args, **kwargs)

    monkeypatch.setattr(pr_check, "git", count)
    monkeypatch.setattr(
        pr_check,
        "inspect_packages",
        lambda targets, client: (seen.extend(targets.values()) or {}, []),
    )
    assert pr_check.main([base, head]) == 0
    assert seen == [Target("example", "==1", frozenset(["b" * 64]))]
    assert calls.count(("cat-file", "--batch")) == 2


def test_pr_also_checks_what_a_changed_package_brings_in(pr_check, monkeypatch):
    from pipsentry.extract import ExtractionResult

    old, new = Target("old"), Target("new")
    before = [old, Target("shared", "==1", via=("old",))]
    # "new" also forces another version of something "old" already needed.
    after = [
        old,
        new,
        Target("shared", "==2", via=("old",)),
        Target("fresh", "==1", via=("new",)),
        Target("deeper", "==1", via=("new", "fresh")),
    ]
    monkeypatch.setattr(
        pr_check,
        "expand",
        lambda result, *_, **__: Tree(after if new in result.declarations else before),
    )
    found = pr_check.tree_of(
        {old}, {old, new}, ExtractionResult(), ExtractionResult(), None
    )
    assert [(t.name, t.specifier) for t in found.targets] == [
        ("new", ""),
        ("shared", "==2"),
        ("fresh", "==1"),
        ("deeper", "==1"),
    ]


@pytest.mark.parametrize(
    "failed,shown", [(False, ["new gap"]), (True, ["gap", "new gap"])]
)
def test_pr_reports_new_gaps_and_every_failed_resolution(
    pr_check, monkeypatch, failed, shown
):
    from pipsentry.extract import ExtractionResult

    old, new = Target("old"), Target("new")

    def expand(result, *_, **__):
        both = new in result.declarations
        problems = ["gap", "new gap"] if both else ["gap"]
        return Tree(list(result.declarations), problems, failed=failed)

    monkeypatch.setattr(pr_check, "expand", expand)
    details = ExtractionResult(), ExtractionResult()
    assert pr_check.tree_of({old}, {old, new}, *details, None).problems == shown
