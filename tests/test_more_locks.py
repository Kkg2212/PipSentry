"""Pipfile.lock and pdm.lock, plus markers and groups in every lock format."""

import json

import pytest

from pipsentry.extract import extract_manifest

SHA = "a" * 64


def lock(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    return extract_manifest(path, tmp_path)


def pipfile(**changes):
    data = {
        "_meta": {
            "sources": [
                {"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}
            ]
        },
        "default": {
            "requests": {
                "version": "==2.32.3",
                "hashes": ["sha256:" + SHA],
                "extras": ["socks"],
                "markers": "python_version >= '3.8'",
                "index": "pypi",
            }
        },
        "develop": {"pytest": {"version": "==8.0.0", "hashes": ["sha256:" + SHA]}},
    }
    data.update(changes)
    return json.dumps(data, indent=4)


def test_pipfile_lock(tmp_path):
    result = lock(tmp_path, "Pipfile.lock", pipfile())
    assert not result.warnings
    found = {t.name: t for t in result.declarations}
    assert found["requests"].specifier == "==2.32.3"
    assert found["requests"].extras == {"socks"}
    assert found["requests"].marker == 'python_version >= "3.8"'
    assert found["requests"].hashes == {SHA}
    assert found["pytest"].group == "group:develop"
    assert result.declarations[found["requests"]][1] > 1


@pytest.mark.parametrize(
    "entry",
    [
        {"git": "https://token@example.invalid/r", "ref": "x"},
        {"path": "../x", "editable": True},
        {"version": "==1", "index": "private"},
        {"version": "==1", "hashes": ["md5:abc"]},
        {"version": "*"},
        "==1",
    ],
)
def test_unsupported_pipfile_entries_need_review(tmp_path, entry):
    result = lock(tmp_path, "Pipfile.lock", pipfile(default={"internal": entry}))
    assert "internal" not in {t.name for t in result.declarations}
    assert len(result.warnings) == 1
    assert "token" not in result.warnings[0] and "internal" not in result.warnings[0]


def test_pipfile_lock_with_private_default_source(tmp_path):
    sources = {"sources": [{"name": "corp", "url": "https://u:secret@corp.invalid"}]}
    result = lock(tmp_path, "Pipfile.lock", pipfile(_meta=sources))
    assert result.warnings and "secret" not in str(result.warnings)
    assert not any(t.public for t in result.declarations)


@pytest.mark.parametrize("text", ["[]", "{", '{"default": 1}', "[" * 100_000])
def test_malformed_pipfile_lock(tmp_path, text):
    result = lock(tmp_path, "Pipfile.lock", text)
    assert result.warnings and not result.declarations


def test_pdm_lock(tmp_path):
    result = lock(
        tmp_path,
        "pdm.lock",
        '[metadata]\ngroups=["default","test"]\n'
        '[[package]]\nname="requests"\nversion="2.32.3"\nextras=["socks"]\n'
        'groups=["default"]\nmarker="python_version >= \\"3.8\\""\n'
        'dependencies=["idna<4", "requests==2.32.3"]\n'
        f'files=[{{file="requests-2.32.3-py3-none-any.whl", hash="sha256:{SHA}"}}]\n'
        '[[package]]\nname="pytest"\nversion="8.0.0"\ngroups=["test"]\nfiles=[]\n'
        '[[package]]\nname="member"\nversion="0"\npath="./libs/member"\neditable=true\n',
    )
    assert not result.warnings
    found = {t.name: t for t in result.declarations}
    assert set(found) == {"requests", "pytest"}
    assert found["requests"].extras == {"socks"}
    assert found["requests"].marker == 'python_version >= "3.8"'
    assert found["requests"].hashes == {SHA}
    assert found["pytest"].group == "group:test"


@pytest.mark.parametrize(
    "field", ['git="https://t@example.invalid"', 'path="../out"', 'url="https://x"']
)
def test_pdm_other_sources_need_review(tmp_path, field):
    result = lock(
        tmp_path, "pdm.lock", f'[[package]]\nname="x"\nversion="1"\n{field}\n'
    )
    assert not result.declarations and "verify manually" in result.warnings[0]


def test_poetry_and_pylock_markers_and_groups(tmp_path):
    result = lock(
        tmp_path,
        "poetry.lock",
        '[[package]]\nname="a"\nversion="1"\ngroups=["dev"]\nfiles=[]\n'
        "markers=\"sys_platform == 'win32'\"\n"
        '[[package]]\nname="b"\nversion="1"\ngroups=["main","dev"]\nfiles=[]\n',
    )
    found = {t.name: t for t in result.declarations}
    assert found["a"].group == "group:dev"
    assert found["a"].marker == 'sys_platform == "win32"'
    assert found["b"].group == ""
    result = lock(
        tmp_path,
        "pylock.toml",
        '[[packages]]\nname="a"\nversion="1"\nmarker="sys_platform == \'win32\'"\n',
    )
    [target] = result.declarations
    assert target.marker == 'sys_platform == "win32"'
