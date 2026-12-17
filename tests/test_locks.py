"""Lockfile recognition, public indexes, conditional pins and hash checking."""

import pytest

from pipsentry.extract import extract_lock
from pipsentry.models import Target

DIGEST = "a" * 64


@pytest.mark.parametrize(
    ("name", "table", "fields"),
    [
        (
            "uv.lock",
            "package",
            'source = { registry = "https://pypi.org/simple" }\nsdist = {hash="sha256:'
            + DIGEST
            + '"}',
        ),
        (
            "poetry.lock",
            "package",
            'files = [{file="a.whl",hash="sha256:' + DIGEST + '"}]',
        ),
        (
            "pylock.toml",
            "packages",
            'wheels = [{url="https://files.pythonhosted.org/a.whl",hashes={sha256="'
            + DIGEST
            + '"}}]',
        ),
        ("pylock.dev.toml", "packages", 'sdist = {hashes={sha256="' + DIGEST + '"}}'),
    ],
)
def test_exact_lock_targets_keep_lines_and_hashes(tmp_path, name, table, fields):
    path = tmp_path / name
    path.write_text(f'# sample\n[[{table}]]\nname="six"\nversion="1.17.0"\n{fields}\n')
    result = extract_lock(path)
    assert not result.warnings
    assert result.declarations == {
        Target("six", "==1.17.0", frozenset([DIGEST])): (str(path), 2)
    }


def test_skip_uv_root_and_preserve_conditional_versions(tmp_path):
    path = tmp_path / "uv.lock"
    path.write_text(
        '[[package]]\nname="private-root"\nsource={editable="."}\n'
        + "".join(
            f'[[package]]\nname="example"\nversion="{v}"\nsource={{registry="https://pypi.org/simple"}}\n'
            for v in ("1", "2")
        )
    )
    result = extract_lock(path)
    assert not result.warnings
    assert set(result.declarations) == {
        Target("example", "==1"),
        Target("example", "==2"),
    }


@pytest.mark.parametrize(
    ("name", "field"),
    [
        ("uv.lock", 'source={registry="https://secret@internal.invalid/simple"}'),
        ("poetry.lock", 'source={type="git",url="https://internal.invalid"}'),
        ("pylock.toml", 'directory={path="/private"}'),
        ("pylock.toml", 'index="https://pypi.org.invalid/simple"'),
        ("pylock.toml", 'wheels=[{url="file:///private/secret"}]'),
        ("pylock.toml", 'wheels=[{hashes={sha256="bad"}}]'),
        ("pylock.toml", 'wheels=["malformed"]'),
    ],
)
def test_private_or_unusable_lock_entry_is_never_queried(tmp_path, name, field):
    path = tmp_path / name
    table = "packages" if name.endswith(".toml") else "package"
    path.write_text(f'[[{table}]]\nname="internal-module"\nversion="1.2"\n{field}\n')
    result = extract_lock(path)
    assert result.packages == set()
    [warning] = result.warnings
    assert "verify manually" in warning
    assert "internal" not in warning and "secret" not in warning


@pytest.mark.parametrize(
    "content", ["packages = []", "packages = 'invalid'", "not valid TOML"]
)
def test_invalid_lock_cannot_be_reported_clean(tmp_path, content):
    path = tmp_path / "pylock.toml"
    path.write_text(content)
    assert extract_lock(path).warnings


@pytest.mark.parametrize(
    ("name", "table", "member"),
    [
        ("uv.lock", "package", 'version="0.1"\nsource={editable="packages/member"}'),
        ("uv.lock", "package", 'version="0.1"\nsource={virtual="apps/tool"}'),
        ("uv.lock", "package", 'version="0.1"\nsource={directory="libs/shared"}'),
        (
            "pylock.toml",
            "packages",
            'directory={path="packages/member", editable=true}',
        ),
        (
            "poetry.lock",
            "package",
            'version="0.1"\nfiles=[]\ndevelop=true\n[package.source]\ntype="directory"\nurl="packages/member"',
        ),
    ],
)
def test_workspace_members_inside_the_project_are_skipped(
    tmp_path, name, table, member
):
    path = tmp_path / name
    path.write_text(
        f'[[{table}]]\nname="member"\n{member}\n\n'
        f'[[{table}]]\nname="six"\nversion="1.17.0"\n'
        + ('source={registry="https://pypi.org/simple"}\n' if name == "uv.lock" else "")
    )
    result = extract_lock(path)
    assert not result.warnings
    assert set(result.declarations) == {Target("six", "==1.17.0")}


@pytest.mark.parametrize(
    "source",
    [
        'source={editable="../outside"}',
        'source={directory="/srv/private"}',
        'source={path="dist/vendored-1.0-py3-none-any.whl"}',
        'source={git="https://example.invalid/repo?rev=main"}',
        'source={editable="packages/member", virtual="x"}',
    ],
)
def test_other_local_sources_still_need_review(tmp_path, source):
    path = tmp_path / "uv.lock"
    path.write_text(f'[[package]]\nname="member"\nversion="0.1"\n{source}\n')
    result = extract_lock(path)
    assert not result.declarations
    assert "verify manually" in result.warnings[0]
