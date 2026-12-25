"""Archives that try to install code the scanner never reads. Nothing is executed."""

import gzip
import io
import json
import tarfile
import zipfile

import pytest

from pipsentry.static_analysis import analyzer, worker

SETUP = b'import os\nos.system("echo harmless fixture")\n'


def member(name, data=b"", kind=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    return info, io.BytesIO(data) if kind == tarfile.REGTYPE else None


def tar_bytes(*members, end=True):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, data)
    raw = buffer.getvalue()
    if not end:
        # Drop the end-of-archive blocks, so a later gzip member continues it.
        raw = raw.rstrip(b"\0")
        raw += b"\0" * (-len(raw) % 512)
    return raw


def checks(tmp_path, data, name="sample.tar.gz"):
    path = tmp_path / name
    path.write_bytes(data)
    return {f.check for f in analyzer.analyze_tar(path)}


def test_every_gzip_member_is_read_like_pip_does(tmp_path):
    first = tar_bytes(member("pkg-1.0/pkg/__init__.py", b"x = 1\n"), end=False)
    second = tar_bytes(member("pkg-1.0/setup.py", SETUP))
    padded = gzip.compress(first) + b"\0" * 16 + gzip.compress(second)
    assert "install_hook" in checks(tmp_path, padded)
    # Where the archive continues past a member, garbage there makes it
    # unreadable, as it does for pip.
    broken = gzip.compress(first) + b"junk"
    assert "incomplete" in checks(tmp_path, broken)


@pytest.mark.parametrize(
    "name", ["pkg-1.0/./setup.py", "pkg-1.0\\setup.py", "pkg-1.0/SETUP.PY", "setup.py"]
)
def test_setup_py_is_found_however_pip_would_name_it(tmp_path, name):
    assert "install_hook" in checks(
        tmp_path, gzip.compress(tar_bytes(member(name, SETUP)))
    )


@pytest.mark.parametrize(
    "members",
    [
        # setup.py becomes a non-Python file that was never parsed.
        [
            member("p/data.txt", SETUP),
            member("p/setup.py", kind=tarfile.LNKTYPE, link="p/data.txt"),
        ],
        # A link gives setup.py the content of a module read without build rules.
        [
            member("p/helper.py", SETUP),
            member("p/setup.py", kind=tarfile.SYMTYPE, link="helper.py"),
        ],
        # A module that points outside the archive.
        [member("p/pkg/mod.py", kind=tarfile.SYMTYPE, link="../../../etc/hosts")],
        [
            member("p/hook.pth", kind=tarfile.SYMTYPE, link="data.txt"),
            member("p/data.txt", b"import os"),
        ],
    ],
)
def test_links_that_change_inspected_code_are_high_risk(tmp_path, members):
    assert "linked_source" in checks(tmp_path, gzip.compress(tar_bytes(*members)))


def test_link_between_inspected_modules_is_ordinary(tmp_path):
    members = [
        member("p/pkg/real.py", b"x = 1\n"),
        member("p/pkg/alias.py", kind=tarfile.SYMTYPE, link="real.py"),
    ]
    assert checks(tmp_path, gzip.compress(tar_bytes(*members))) == set()


def test_wheel_startup_module_in_data_scheme_is_a_hook(tmp_path):
    path = tmp_path / "demo-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr("demo-1.0.data/purelib/sitecustomize.py", "import os\n")
        wheel.writestr(
            "demo-1.0.data/data/lib/python3.13/site-packages/x.pth", "import os"
        )
        # A setup.py inside a wheel is never run.
        wheel.writestr("setup.py", SETUP.decode())
    found = analyzer.analyze_wheel(path, path.name)
    hooks = {f.file for f in found if f.check == "install_hook"}
    assert hooks == {
        f"{path.name}/demo-1.0.data/purelib/sitecustomize.py",
        f"{path.name}/demo-1.0.data/data/lib/python3.13/site-packages/x.pth",
    }


@pytest.mark.parametrize(
    ("config", "script"),
    [
        ("[tool.hatch.build.hooks.custom]\n", "hatch_build.py"),
        (
            '[tool.hatch.build.targets.wheel.hooks.custom]\npath = "tools/Hook.py"\n',
            "tools/hook.py",
        ),
        ("[tool.hatch.metadata.hooks.custom]\n", "hatch_build.py"),
        ('[tool.pdm.build]\ncustom-hook = "build_hooks.py"\n', "build_hooks.py"),
        ("", "pdm_build.py"),
        ('[tool.poetry.build]\nscript = "build.py"\n', "build.py"),
        ('[tool.poetry]\nbuild = "build.py"\n', "build.py"),
    ],
)
def test_build_hooks_of_other_backends_are_build_scripts(tmp_path, config, script):
    # The script comes first, so its role must be known before it is read.
    members = [
        member(f"p-1.0/{script}", SETUP),
        member("p-1.0/pyproject.toml", config.encode()),
    ]
    found = analyzer.analyze_tar(_write(tmp_path, gzip.compress(tar_bytes(*members))))
    assert "install_hook" in {f.check for f in found}
    with zipfile.ZipFile(tmp_path / "p.zip", "w") as source:
        for info, data in members:
            source.writestr(info.name, data.getvalue())
    assert "install_hook" in {
        f.check for f in analyzer.analyze_wheel(tmp_path / "p.zip")
    }


def test_unrelated_root_script_is_not_a_build_script(tmp_path):
    data = gzip.compress(tar_bytes(member("p-1.0/build.py", SETUP)))
    assert "install_hook" not in checks(tmp_path, data)


def test_in_tree_backend_network_calls_count_but_exec_alone_does_not(tmp_path):
    config = b'[build-system]\nbuild-backend = "backend"\nbackend-path = ["_build"]\n'
    calls = gzip.compress(
        tar_bytes(
            member("p/pyproject.toml", config), member("p/_build/backend.py", SETUP)
        )
    )
    assert {"install_hook", "in_tree_backend"} <= checks(tmp_path, calls)
    runs = gzip.compress(
        tar_bytes(
            member("p/pyproject.toml", config),
            member("p/_build/backend.py", b"def build_wheel(d):\n    exec(code)\n"),
        )
    )
    assert "install_hook" not in checks(tmp_path, runs)


def _write(tmp_path, data):
    path = tmp_path / "sample.tar.gz"
    path.write_bytes(data)
    return path


def test_import_time_calls_only_count_where_the_import_reaches(tmp_path):
    code = b"import subprocess\nsubprocess.run(['echo', 'harmless fixture'])\n"
    places = ["pkg/run.py", "vendor/tool-1.2/release.py", "pkg/tests/test_cli.py"]

    def calls(init):
        members = [member("p-1.0/pkg/__init__.py", init)]
        members += [member(f"p-1.0/{place}", code) for place in places]
        archive = _write(tmp_path, gzip.compress(tar_bytes(*members)))
        found = analyzer.analyze_tar(archive)
        return {
            f.file.removeprefix("p-1.0/"): (f.severity, f.context)
            for f in found
            if f.check == "import_execution"
        }

    alone = dict.fromkeys(places, ("low", "module"))
    alone["vendor/tool-1.2/release.py"] = ("low", "bundled")
    assert calls(b"") == alone
    reached = calls(b"from .tests import test_cli\n")
    assert reached == {
        **alone,
        "pkg/tests/test_cli.py": ("medium", "import"),
    }


def test_worker_receives_no_secrets_and_imports_only_its_package(monkeypatch, tmp_path):
    seen = {}

    def run(command, **kwargs):
        seen.update(kwargs, command=command)
        raise OSError

    monkeypatch.setenv("GITHUB_TOKEN", "never passed on")
    monkeypatch.setattr(worker.subprocess, "run", run)
    worker.inspect_archive(tmp_path / "a.whl", "a.whl")
    assert "GITHUB_TOKEN" not in seen["env"]
    assert seen["command"][1:4] == ["-I", "-S", "-B"]


def test_worker_never_loads_modules_installed_beside_it(tmp_path):
    # Copy the package next to a module that shadows the standard library.
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    site = tmp_path / "site"
    shutil.copytree(Path(worker.__file__).parents[1], site / "pipsentry")
    marker = tmp_path / "loaded"
    (site / "zipfile.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    archive = tmp_path / "a.whl"
    with zipfile.ZipFile(archive, "w") as wheel:
        wheel.writestr("a.py", "x = 1")
    script = site / "pipsentry" / "static_analysis" / "worker.py"
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(script), str(archive), "a.whl"],
        capture_output=True,
        check=True,
        env=worker._environment(),
    )
    kind, value = json.loads(result.stdout.splitlines()[-1])
    assert kind == "done" and value["findings"] == []
    assert not marker.exists()


def test_strict_scan_rejects_uninspected_linked_source(tmp_path, capsys):
    import json

    from pipsentry.cli import main

    path = _write(
        tmp_path,
        gzip.compress(
            tar_bytes(
                member("p/pkg.py", b"x = 1\n"),
                member("p/data.txt", SETUP),
                member("p/setup.py", kind=tarfile.LNKTYPE, link="p/data.txt"),
            )
        ),
    )
    assert main(["scan", str(path), "--strict", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["source_checked"] and report["warnings"]
    assert main(["scan", str(path), "--strict", "--sarif"]) == 1
    invocation = json.loads(capsys.readouterr().out)["runs"][0]["invocations"][0]
    assert not invocation["executionSuccessful"]
    assert not invocation["properties"]["source_checked"]


def test_case_insensitive_startup_modules_and_hooks(tmp_path):
    path = tmp_path / "sample.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr("SITECUSTOMIZE.PY", SETUP)
        wheel.writestr("a.PTH", SETUP.replace(b"\n", b"; "))
    findings = analyzer.analyze_wheel(path, path.name)
    assert {f.file for f in findings if f.check == "startup_execution"} == {
        "sample.whl/SITECUSTOMIZE.PY",
        "sample.whl/a.PTH",
    }


@pytest.mark.parametrize("change", ["header", "after the end", "cut"])
def test_tar_data_that_python_skips_is_a_gap(tmp_path, change):
    """uv reads tar files with another library, which may go on where Python stops."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in ("a.py", "b.py"):
            member = tarfile.TarInfo(f"demo-1.0/demo/{name}")
            member.size = 6
            archive.addfile(member, io.BytesIO(b"X = 1\n"))
    data = bytearray(buffer.getvalue())
    if change == "header":
        data[1024 + 150] ^= 1  # The checksum of the second entry.
    elif change == "after the end":
        data += data[:1024]
    packed = gzip.compress(bytes(data))
    path = tmp_path / "demo-1.0.tar.gz"
    path.write_bytes(packed[:-6] if change == "cut" else packed)
    assert "incomplete" in {f.check for f in analyzer.analyze_tar(path)}
