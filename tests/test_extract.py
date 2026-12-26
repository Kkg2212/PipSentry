"""Reading requirements files, pyproject.toml and import statements."""

import re
from pathlib import Path

import pytest

from pipsentry.extract import (
    _safe_option_name,
    extract_imports,
    extract_pyproject,
    extract_requirements,
    extract_source,
    is_manifest,
    map_imports_to_packages,
)


def test_safe_option_names():
    examples = {
        "--index-url https://example.invalid": "--index-url",
        "--extra-index-url=https://example.invalid": "--extra-index-url",
        "--find-links\t./wheels": "--find-links",
        "-ihttps://example.invalid": "-i",
        "-f ./wheels": "-f",
        "--index-url-backup=private": "",
        "--unknown=private": "",
        "": "",
    }
    actual = {line: _safe_option_name(line) for line in examples}
    assert actual == examples


@pytest.mark.parametrize(
    "content", ["[project]\ndynamic=7\n", '[project]\ndynamic="dependencies"\n']
)
def test_invalid_dynamic_is_warning(tmp_path, content):
    path = tmp_path / "pyproject.toml"
    path.write_text(content)
    assert extract_pyproject(path).warnings


def test_non_utf8_toml_is_warning(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_bytes(b"\xff")
    assert extract_pyproject(path).warnings


def test_source_scan_prunes_environment_and_handles_src_layout(tmp_path):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("import should_not_scan\n")
    package = tmp_path / "src" / "local_package"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("import yaml\nimport local_package\n")
    assert extract_source(tmp_path).packages == {"PyYAML"}


def test_requirements_continuation_hashes_and_tabs(tmp_path):
    from pipsentry.extract import extract_requirements

    path = tmp_path / "requirements.txt"
    path.write_text(
        "requests==2.32.3 \\\n\t--hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nPyYAML\t# comment\n"
    )
    result = extract_requirements(path)
    assert result.packages == {"requests", "PyYAML"}
    assert not result.warnings


def test_requirements_with_byte_order_mark_keep_first_line(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"\xef\xbb\xbfrequests==2.0\r\nsix\r\n")
    result = extract_requirements(path)
    assert result.packages == {"requests", "six"}
    assert result.warnings == []


def test_pyproject_with_byte_order_mark(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_bytes(b'\xef\xbb\xbf[project]\nname = "x"\ndependencies = ["rich"]\n')
    assert extract_pyproject(path).packages == {"rich"}


def test_line_continuation_keeps_later_line_numbers(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "numpy==1.0 \\\n    --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\nsix\nnot ==== valid\n"
    )
    result = extract_requirements(path)
    assert result.origins["numpy"][1] == 1
    assert result.origins["six"][1] == 4
    assert result.warnings[0].startswith(f"{path}:5:")


def test_trailing_backslash_lines_do_not_crash(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("\\\nsix \\\n")
    assert extract_requirements(path).packages == {"six"}


def test_spellings_of_one_project_are_scanned_once(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "Django>=4\ndjango\nDJANGO[argon2]\nzope.interface\nzope-interface\n"
    )
    result = extract_requirements(path)
    assert result.packages == {"Django", "zope.interface"}
    assert result.origins["Django"][1] == 1


def test_pyproject_line_prefers_quoted_requirement(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\nname = "sixer"\ndependencies = [\n  "six",\n]\n')
    assert extract_pyproject(path).origins["six"][1] == 4


def test_namespace_imports_map_to_the_right_project(tmp_path):
    (tmp_path / "app.py").write_text(
        "import google.protobuf\nfrom google.cloud import storage\n"
        "import azure.identity\nimport yaml.loader\n"
    )
    result = extract_source(tmp_path)
    # "google" on PyPI is an unrelated project and must never be inspected.
    assert result.packages == {
        "protobuf",
        "google-cloud-storage",
        "azure-identity",
        "PyYAML",
    }
    assert not result.warnings
    assert result.origins["google-cloud-storage"][1] == 2
    (tmp_path / "unknown.py").write_text("import google\n")
    assert any(
        "cannot tell which PyPI project" in w for w in extract_source(tmp_path).warnings
    )


def test_requirements_include_constraints_and_invalid_lines(tmp_path):
    (tmp_path / "extra.txt").write_text("PyYAML>=6\n-r requirements.txt\n")
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(
        "requests[security]>=2; python_version >= '3.11'\n"
        "-r extra.txt\n-c constraints.txt\n--index-url https://example.org\n"
        "bad requirement ???\n"
    )
    (tmp_path / "constraints.txt").write_text("urllib3<3\n")
    result = extract_requirements(requirements)
    # urllib3 is only limited by the constraints file. Nothing here requires it.
    assert result.packages == {"requests", "PyYAML"}
    assert [(c.name, c.specifier) for c in result.constraints] == [("urllib3", "<3")]
    assert len(result.warnings) == 2


@pytest.mark.parametrize(
    "prefix",
    [
        "--index-url=",
        "-i",
        "--extra-index-url ",
        "--find-links ",
        "-r",
        "-c ",
        "--requirement=",
        "--constraint ",
        "-e ",
        "",
    ],
)
def test_private_urls_are_never_copied_into_warnings(tmp_path, prefix):
    path = tmp_path / "requirements.txt"
    path.write_text(f"{prefix}https://test:demo-secret@example.invalid/repo\n")
    result = extract_requirements(path)
    assert not result.packages
    [warning] = result.warnings
    assert "requirements.txt:1:" in warning
    assert "demo-secret" not in warning
    assert "example.invalid" not in warning


def test_invalid_pyproject_requirement_preserves_location_only(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\ndependencies = ["TOKEN=demo-secret", "requests"]\n')
    result = extract_pyproject(path)
    assert result.packages == {"requests"}
    assert result.warnings == [f"{path}:2: could not parse requirement"]


@pytest.mark.parametrize("suffix", [" = 1", "]\n"])
def test_private_toml_group_and_parse_errors(tmp_path, suffix):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[dependency-groups]\n"https://user:fake-token@example.invalid"' + suffix
    )
    [message] = extract_pyproject(path).warnings
    assert "pyproject.toml" in message and "fake-token" not in message


def test_failed_local_include_reports_the_referring_line(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("# private settings\n-r missing.txt?token=fake-token\n")
    result = extract_requirements(path)
    # Windows rejects '?' before it can report a missing file.
    [warning] = result.warnings
    assert warning in {
        f"{path.resolve()}:2: not a regular file",
        f"{path.resolve()}:2: could not read file (OSError)",
    }
    assert result.warning_digests is None


def test_pyproject_dependencies_and_optional_groups(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\ndependencies = ["requests>=2", "direct @ https://example.com/a.whl"]\n'
        '[project.optional-dependencies]\ntest = ["pytest>=8"]\n'
    )
    result = extract_pyproject(path)
    assert result.packages == {"requests", "direct", "pytest"}
    assert "direct URL" in result.warnings[0]


def test_imports_use_ast_and_ignore_relative_imports(tmp_path):
    (tmp_path / "sample.py").write_text(
        "import os, yaml\nimport requests.sessions\nfrom PIL import Image\n"
        "from . import local\nfrom ..internal import thing\n"
        "print('this file must never execute')\n"
    )
    (tmp_path / "broken.py").write_text("def broken(:\n")
    result = extract_imports(tmp_path)
    assert result.packages == {"os", "yaml", "requests", "PIL"}
    assert len(result.warnings) == 1


def test_dynamic_dependencies_are_reported(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\ndynamic = ["dependencies"]\n')
    assert "dynamic dependencies" in extract_pyproject(path).warnings[0]


def test_map_known_and_unknown_imports():
    assert map_imports_to_packages({"yaml", "PIL", "requests"}, set()) == {
        "PyYAML",
        "Pillow",
        "requests",
    }


def test_exclude_standard_library_and_local_modules():
    assert map_imports_to_packages({"os", "json", "my_app", "yaml"}, {"my_app"}) == {
        "PyYAML"
    }


def test_source_directory_maps_imports(tmp_path):
    from pipsentry.extract import extract_source

    (tmp_path / "main.py").write_text("import os\nimport yaml\nimport local\n")
    (tmp_path / "local.py").write_text("")
    assert extract_source(tmp_path).packages == {"PyYAML"}


def test_include_outside_boundary_is_not_read_or_echoed(tmp_path):
    secret = tmp_path / "outside" / "secret.txt"
    secret.parent.mkdir()
    secret.write_text("TOKEN=hunter2\n")
    project = tmp_path / "project"
    project.mkdir()
    # pip drops backslashes in options, so a Windows path needs forward slashes.
    (project / "requirements.txt").write_text(f"-r {secret.as_posix()}\n")
    result = extract_requirements(project / "requirements.txt")
    assert "escapes" in result.warnings[0]
    assert "hunter2" not in " ".join(result.warnings)


def test_include_of_non_regular_file_is_refused(tmp_path):
    (tmp_path / "folder").mkdir()
    (tmp_path / "requirements.txt").write_text("-r folder\n")
    assert (
        "not a regular file"
        in extract_requirements(tmp_path / "requirements.txt").warnings[0]
    )


def test_pyproject_build_requirements_groups_and_lines(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[build-system]\nrequires = ["setuptools>=70", "build-helper"]\n'
        '[project]\nname = "x"\ndependencies = ["requests"]\n'
        '[dependency-groups]\ntest = ["pytest"]\ndev = [{include-group = "test"}, "ruff"]\n'
    )
    result = extract_pyproject(path)
    assert result.packages == {
        "setuptools",
        "build-helper",
        "requests",
        "pytest",
        "ruff",
    }
    assert not result.warnings
    assert result.origins["requests"] == (str(path), 5)
    assert result.origins["build-helper"] == (str(path), 2)


def test_source_scan_maps_names_and_ignores_nested_local_modules(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.py").write_text(
        "import helpers\nimport _pytest\nimport jwt\nfrom dotenv import load_dotenv\n"
    )
    (app / "helpers.py").write_text("")
    result = extract_source(tmp_path)
    # jwt and dotenv on PyPI are different projects from PyJWT and python-dotenv.
    assert result.packages == {"pytest", "PyJWT", "python-dotenv"}
    assert result.origins["PyJWT"] == (str(app / "main.py"), 3)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("requirements-dev.in", True),
        ("requirements/base.txt", True),
        ("sub/pyproject.toml", True),
        ("sub/pylock.toml", True),
        ("pylock.dev.toml", True),
        ("uv.lock", True),
        ("poetry.lock", True),
        ("pdm.lock", True),
        ("Pipfile.lock", True),
        ("sub/setup.cfg", True),
        ("setup.cfg.txt", False),
        ("example.lock", False),
        ("pylockx.toml", False),
        ("docs/notes.txt", False),
        ("LICENSE.txt", False),
    ],
)
def test_manifest_names_match_the_pre_commit_pattern(path, expected):
    hooks = (Path(__file__).parents[1] / ".pre-commit-hooks.yaml").read_text()
    pattern = re.search(r"files: '(.+)'", hooks).group(1)
    assert is_manifest(Path(path)) is expected
    assert bool(re.search(pattern, path)) is expected


def test_unrelated_nested_file_cannot_hide_an_external_import(tmp_path):
    nested = tmp_path / "fixtures"
    nested.mkdir()
    (nested / "requests.py").write_text("")
    (tmp_path / "main.py").write_text("import requests\n")
    assert extract_source(tmp_path).packages == {"requests"}


def test_toml_locations_skip_comments_and_handle_escaped_markers(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\n# "six"\ndependencies=[\n"six", # "other"\n'
        '"requests; python_version >= \\"3.11\\"",\n"other"]\n'
    )
    result = extract_pyproject(path)
    assert not result.warnings
    assert {k: loc[1] for k, loc in result.origins.items()} == {
        "six": 4,
        "requests": 5,
        "other": 6,
    }


@pytest.mark.parametrize(
    "tool,section",
    [
        ("uv", '[[tool.uv.index]]\nurl="https://secret@private.invalid"'),
        ("uv", '[tool.uv.sources]\ninternal={path="../secret"}'),
        ("poetry", '[[tool.poetry.source]]\nurl="https://secret@private.invalid"'),
        ("pdm", '[[tool.pdm.source]]\nurl="https://secret@private.invalid"'),
    ],
)
def test_custom_sources_block_registry_and_keep_credentials_private(
    tmp_path, tool, section
):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\ndependencies=["internal"]\n' + section)
    result = extract_pyproject(path)
    [target] = result.declarations
    assert not target.public
    [warning] = result.warnings
    assert tool in warning and "secret" not in warning


@pytest.mark.parametrize(
    "content",
    [
        "build-system = 1",
        "dependency-groups = 1",
        "[dependency-groups]\ntest = [{include-group='unknown'}]",
        "[project]\ndynamic=['optional-dependencies']",
    ],
)
def test_unsupported_dependency_tables_raise_warnings(tmp_path, content):
    path = tmp_path / "pyproject.toml"
    path.write_text(content)
    assert extract_pyproject(path).warnings


def test_tool_configuration_alone_is_not_a_warning(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[build-system]\nrequires = ["setuptools>=61"]\n\n[tool.black]\nline-length = 88\n'
    )
    result = extract_pyproject(path)
    assert not result.warnings
    assert {t.name for t in result.declarations} == {"setuptools"}


def test_poetry_tables_translate_to_pep_440(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        """[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31"
"Django" = { version = "~4.2", extras = ["argon2"] }
numpy = [{ version = "^1.26", python = "<3.12" }, { version = "^2", python = ">=3.12" }]
attrs = ">= 22.1, < 24 || ==25.1.0"
private-lib = { version = "^0.2.3", source = "internal" }
leftpad = "*"
explicit-pypi = { version = "1.0", source = "PyPI" }

[tool.poetry.group.dev.dependencies]
pytest = "8.3.*"
zero = "^0.0"

[[tool.poetry.source]]
name = "internal"
url = "https://secret@private.invalid/simple"
priority = "explicit"
"""
    )
    result = extract_pyproject(path)
    assert not result.warnings
    found = {
        (t.name, t.specifier, t.public): line
        for t, (_, line) in result.declarations.items()
    }
    assert found == {
        ("requests", "<3,>=2.31", True): 3,
        ("Django", "<4.3,>=4.2", True): 4,
        ("numpy", "<2,>=1.26", True): 5,
        ("numpy", "<3,>=2", True): 5,
        ("attrs", "<24,>=22.1", True): 6,
        ("attrs", "==25.1.0", True): 6,
        ("private-lib", "<0.3,>=0.2.3", False): 7,
        ("leftpad", "", True): 8,
        ("explicit-pypi", "==1.0", True): 9,
        ("pytest", "==8.3.*", True): 12,
        ("zero", "<0.1,>=0.0", True): 13,
    }


@pytest.mark.parametrize(
    "dependency",
    [
        'gitdep = { git = "https://secret@private.invalid/repo.git" }',
        'local = { path = "../secret" }',
        'bad = "^not.a.version"',
        'odd = ["^1", 7]',
    ],
)
def test_unsupported_poetry_dependency_is_a_private_warning(tmp_path, dependency):
    path = tmp_path / "pyproject.toml"
    path.write_text(f'[tool.poetry.dependencies]\nrequests = "^2"\n{dependency}\n')
    result = extract_pyproject(path)
    [warning] = result.warnings
    assert "verify manually" in warning and "secret" not in warning
    assert {t.name for t in result.declarations} == {"requests"}


def test_non_explicit_poetry_source_blocks_public_lookups(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[tool.poetry.dependencies]\nrequests = "^2"\n'
        '[[tool.poetry.source]]\nname = "corp"\nurl = "https://corp.invalid/simple"\n'
    )
    result = extract_pyproject(path)
    assert not any(t.public for t in result.declarations)
    assert "poetry" in result.warnings[0]


def test_uv_pdm_and_flit_dependency_lists(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[tool.uv]\ndev-dependencies = ["pytest>=8"]\noverride-dependencies = ["idna==3.10"]\n'
        '[tool.pdm.dev-dependencies]\nlint = ["ruff"]\n'
        '[tool.flit.metadata]\nrequires = ["six"]\nrequires-extra = {doc = ["sphinx"]}\n'
    )
    result = extract_pyproject(path)
    assert not result.warnings
    assert {t.name for t in result.declarations} == {
        "pytest",
        "idna",
        "ruff",
        "six",
        "sphinx",
    }


def test_uv_sources_only_restrict_the_named_dependencies(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\ndependencies = ["requests", "internal", "member", "local-lib"]\n'
        '[tool.uv.sources]\ninternal = { git = "https://token@private.invalid/r" }\n'
        'member = { workspace = true }\nlocal-lib = { path = "libs/local", editable = true }\n'
        '[[tool.uv.index]]\nname = "torch"\nurl = "https://download.pytorch.org/whl"\nexplicit = true\n'
    )
    result = extract_pyproject(path)
    assert {t.name: t.public for t in result.declarations} == {
        "requests": True,
        "internal": False,
    }
    [warning] = result.warnings
    assert "token" not in warning


def test_dynamic_dependencies_follow_requirement_files(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\ndynamic = ["dependencies", "optional-dependencies"]\n'
        "[tool.setuptools.dynamic]\n"
        'dependencies = {file = ["requirements.txt"]}\n'
        'optional-dependencies.test = {file = "requirements-test.txt"}\n'
    )
    (tmp_path / "requirements.txt").write_text(
        "six==1.17.0\n--index-url https://x.invalid\n"
    )
    (tmp_path / "requirements-test.txt").write_text("pytest\n")
    result = extract_pyproject(path, compare_warnings=True)
    assert {t.name: t.public for t in result.declarations} == {
        "six": False,
        "pytest": True,
    }
    [warning] = result.warnings
    assert "--index-url" in warning and "x.invalid" not in warning
    assert result.warning_digests and 0 in result.warning_digests


@pytest.mark.parametrize(
    "name", ["../outside.txt", "/etc/passwd", "https://x.invalid/r.txt"]
)
def test_dynamic_requirement_files_stay_in_the_project(tmp_path, name):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\ndynamic = ["dependencies"]\n'
        f"[tool.hatch.metadata.hooks.requirements_txt]\nfiles = [{name!r}]\n"
    )
    result = extract_pyproject(path)
    assert not result.declarations
    assert result.warnings and "x.invalid" not in result.warnings[0]


def test_harmless_pip_options_are_accepted(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "--require-hashes\n--only-binary :all:\n--no-binary=pkg\n--prefer-binary\nsix\n"
        "--pre\n"
    )
    result = extract_requirements(path)
    [target] = result.declarations
    # --pre changes which release pip picks, so it is carried to selection.
    assert target.name == "six" and target.prereleases
    assert not result.warnings


def test_private_and_compiled_imports_are_not_project_names(tmp_path):
    (tmp_path / "app.py").write_text(
        "import _cffi_backend\nimport _speedups\nimport fastmath\n"
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from _typeshed import X\n"
    )
    (tmp_path / "_speedups.c").write_text("")
    (tmp_path / "fastmath.cpython-313-darwin.so").write_bytes(b"")
    result = extract_source(tmp_path)
    assert not result.warnings
    assert result.packages == {"cffi"}
