"""Reading requirements files, pyproject.toml and import statements."""

import re
from pathlib import Path

import pytest

from pipsentry.extract import (
    extract_imports,
    extract_pyproject,
    extract_requirements,
    extract_source,
    is_manifest,
    map_imports_to_packages,
)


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
    path.write_text("requests==2.32.3 \\\n\t--hash=sha256:abc\nPyYAML\t# comment\n")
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
    path.write_text("numpy==1.0 \\\n    --hash=sha256:aa\n\nsix\nnot ==== valid\n")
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
        "import google.cloud.storage\nimport azure.identity\nimport yaml.loader\n"
    )
    result = extract_source(tmp_path)
    # "google" on PyPI is an unrelated project and must never be inspected.
    assert result.packages == {
        "protobuf",
        "google-cloud-storage",
        "azure-identity",
        "PyYAML",
    }
    assert any("cannot tell which PyPI project" in w for w in result.warnings)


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
    assert result.packages == {"requests", "PyYAML", "urllib3"}
    assert len(result.warnings) == 2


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
    (project / "requirements.txt").write_text(f"-r {secret}\n")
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
        ("docs/notes.txt", False),
        ("LICENSE.txt", False),
    ],
)
def test_manifest_names_match_the_pre_commit_pattern(path, expected):
    hooks = (Path(__file__).parents[1] / ".pre-commit-hooks.yaml").read_text()
    pattern = re.search(r"files: '(.+)'", hooks).group(1)
    assert is_manifest(Path(path)) is expected
    assert bool(re.search(pattern, path)) is expected
