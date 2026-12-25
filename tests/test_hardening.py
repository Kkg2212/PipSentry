"""Adversarial input handling, with harmless data and no external services."""

import json
import subprocess
import zipfile
from dataclasses import asdict

import pytest

from pipsentry.cli import main
from pipsentry.scoring import score_findings
from pipsentry.static_analysis import analyzer, worker
from pipsentry.static_analysis.facts import Examination
from pipsentry.static_analysis.patterns import analyze_pth, analyze_source


def _score(findings):
    return score_findings([asdict(f) for f in findings])


@pytest.mark.parametrize(
    "args",
    [
        ["--no-index"],
        ["--extra-index-url https://private.invalid/simple"],
        ["-f ./local", "-ihttps://user:private@internal.invalid/simple"],
    ],
)
def test_index_options_in_nested_include_prevent_public_lookups(
    tmp_path, monkeypatch, capsys, args
):
    class NoPublic:
        def get(self, *args):
            pytest.fail("private name was queried")

    monkeypatch.setattr("pipsentry.cli.PyPIClient", NoPublic)
    (tmp_path / "nested.txt").write_text("\n".join(args))
    path = tmp_path / "requirements.txt"
    path.write_text("private-project==1\n-r nested.txt\n")
    assert main(["scan", str(path), "--json"]) == 1
    output = capsys.readouterr().out
    assert "internal.invalid" not in output
    data = json.loads(output)
    assert "incomplete" in {
        f["check"] for f in data["packages"]["private-project"]["findings"]
    }


def test_direct_url_does_not_use_registry(tmp_path, monkeypatch, capsys):
    path = tmp_path / "requirements.txt"
    path.write_text("private-lib @ https://user:secret@example.invalid/a.whl\n")
    monkeypatch.setattr(
        "pipsentry.pypi_client.PyPIClient.get",
        lambda *_: pytest.fail("private registry lookup"),
    )
    assert main(["scan", str(path), "--json"]) == 1
    assert "secret" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "value,check",
    [
        ('["backend"]', "in_tree_backend"),
        ('["../outside"]', "unsafe_build_path"),
        ('["/outside"]', "unsafe_build_path"),
        ('["C:/outside"]', "unsafe_build_path"),
        ('"broken"', "incomplete"),
        ("[invalid", "incomplete"),
    ],
)
def test_local_zip_build_configuration(tmp_path, value, check):
    path = tmp_path / "example.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "demo/pyproject.toml",
            f'[build-system]\nbuild-backend="demo"\nbackend-path={value}\n',
        )
        z.writestr("demo/pkg.py", "x=1")
    findings, digest = analyzer.analyze_local(path)
    assert len(digest) == 64
    assert [f.check for f in findings] == [check]


@pytest.mark.parametrize(
    "failure",
    [
        subprocess.TimeoutExpired(["worker"], 1),
        subprocess.CalledProcessError(9, ["worker"]),
        OSError(),
    ],
)
def test_worker_failure_never_silently_passes(tmp_path, monkeypatch, failure):
    def crash(*args, **kwargs):
        raise failure

    monkeypatch.setattr(worker.subprocess, "run", crash)
    [finding] = worker.inspect_archive(tmp_path / "blob", "broken.whl")
    assert finding.check == "incomplete"


def test_worker_ignores_pythonpath_and_never_executes_source(tmp_path, monkeypatch):
    marker = tmp_path / "created"
    text = f"open({str(marker)!r}, 'w').close()"
    (tmp_path / "sitecustomize.py").write_text(text)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "sample.whl"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("sitecustomize.py", text)
    findings, _ = analyzer.analyze_local(path)
    assert [f.check for f in findings] == ["install_hook"]
    assert not marker.exists()


def test_ambiguous_source_paths_are_reported(tmp_path):
    path = tmp_path / "bad.whl"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("pkg/code.py", "x = 1")
        z.writestr("pkg/./code.py", "x = 2")
        z.writestr("../outside.py", "x = 3")
    findings = analyzer.analyze_wheel(path, "bad.whl")
    assert {f.check for f in findings} == {"duplicate_source", "unsafe_archive_path"}
    assert _score(findings)["severity"] == "high"


def test_unreadable_setup_beyond_evidence_cap_is_still_blocking(monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_EXAMPLES", 2)
    files = [(f"pkg/f{i}.py", 1, lambda: b"(") for i in range(3)]
    files += [("pkg/setup.py", 1, lambda: b"(")]
    files += [(f"pkg/m{i}.py", 1, lambda: b"1") for i in range(45)]
    found = analyzer._inspect_files(iter(files))
    assert len(found) == 3
    assert {f.check for f in found} == {"unreadable_source"}
    assert "2 more" in found[-1].reason


def test_oversized_members_are_also_capped(monkeypatch):
    monkeypatch.setattr(analyzer, "MAX_EXAMPLES", 2)
    files = (
        (
            f"pkg/f{i}.py",
            analyzer.MAX_SOURCE + 1,
            lambda limit=None: b"import os",
        )
        for i in range(1000)
    )
    found = analyzer._inspect_files(files)
    assert len([f for f in found if f.check == "incomplete"]) == 3
    assert any("998 more" in f.reason for f in found)


def test_pth_parsing_keeps_original_lines():
    found = analyze_pth(
        b"# test\nimport builtins; builtins.eval(input())\n", "demo.pth"
    )
    assert {f.line for f in found} == {2}
    assert {"install_hook", "startup_execution", "dynamic_exec"} == {
        f.check for f in found
    }
    assert _score(found)["severity"] == "high"


def test_decoded_execution_is_different_from_unrelated_operations():
    data = b"from base64 import b64decode as decode\n"
    assert (
        _score(analyze_source(data + b"exec(decode(b'MQ=='))", "lib.py"))["severity"]
        == "high"
    )
    assert (
        _score(analyze_source(data + b"decode(b'MQ==')\neval('1')", "lib.py"))[
            "severity"
        ]
        == "low"
    )


def test_unrelated_library_operations_do_not_escalate_a_startup_hook():
    hook = analyze_pth(b"import demo", "demo.pth")
    library = analyze_source(
        b"import base64\neval('1')\nbase64.b64decode(b'MQ==')", "lib.py"
    )
    score = _score(hook + library)
    assert score["score"] == 40
    assert len(score["contributions"]) == 3
    hook = analyze_source(
        b"import base64\neval(source)\nbase64.b64decode(b'MQ==')", "setup.py"
    )
    # Three weak signals in one build script are still weak (no additive scoring).
    assert _score(hook)["severity"] == "medium"


def test_bulk_environment_transfer_is_correlated_with_network_call():
    # Existing synthetic fixture is only parsed as bytes.
    from pathlib import Path

    fixture = Path(__file__).parent / "fixtures/synthetic/env_exfil/setup.py"
    findings = analyze_source(fixture.read_bytes(), "setup.py")
    assert "environment_transfer" in {f.check for f in findings}
    assert _score(findings)["severity"] == "high"
    independent = analyze_source(
        b"import os, requests\ndict(os.environ)\nrequests.get('https://example.invalid')",
        "setup.py",
    )
    assert "environment_transfer" not in {f.check for f in independent}


def test_corrupt_late_member_does_not_discard_startup_evidence():
    def truncated():
        raise EOFError

    files = [("a.pth", 10, lambda: b"import foo"), ("b.py", 10, truncated)]
    assert [f.check for f in analyzer._inspect_files(iter(files))] == [
        "install_hook",
        "incomplete",
    ]


def test_local_backend_and_ordinary_startup_stay_below_high(tmp_path):
    path = tmp_path / "demo.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("demo/pyproject.toml", '[build-system]\nbackend-path=["."]\n')
        z.writestr("demo/demo.pth", "import os; os.environ.get('KEY')")
    found, _ = analyzer.analyze_local(path)
    assert _score(found)["severity"] == "medium"
    assert (
        _score(analyze_pth(b"import os; eval(os.environ['X'])", "demo.pth"))["severity"]
        == "high"
    )


@pytest.mark.parametrize("mode", [[], ["--json"], ["--sarif"]])
def test_omit_snippets_retains_evidence_and_exit_status(tmp_path, capsys, mode):
    path = tmp_path / "sample.whl"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("demo.py", "import os\nos.getenv('PRIVATE EXAMPLE')\n")
    assert main(["scan", str(path), "--no-snippets", *mode]) == 0
    output = capsys.readouterr().out
    assert "PRIVATE EXAMPLE" not in output
    assert "env_access" in output and "demo.py" in output


def test_strict_requires_python_coverage_without_suppressing_findings(tmp_path, capsys):
    path = tmp_path / "sample.whl"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("demo.pyi", "value: int")
    for flags in ([], ["--strict"]):
        assert main(["scan", str(path), "--offline", "--json", *flags]) == int(
            bool(flags)
        )
        data = json.loads(capsys.readouterr().out)
        assert not data["source_checked"]
        assert bool(data["warnings"]) == bool(flags)
        assert data["packages"][path.name]["findings"][0]["check"] == "no_python_code"


@pytest.mark.parametrize("option", ["--offline", "--no-download"])
def test_strict_rejects_disabled_checks_before_network_access(option, monkeypatch):
    monkeypatch.setattr(
        "pipsentry.cli.PyPIClient", lambda: pytest.fail("queried registry")
    )
    with pytest.raises(SystemExit, match="2"):
        main(["check", "requests", option, "--strict"])


def test_skipped_large_wheel_is_visible_alongside_sdist(monkeypatch):
    check = analyzer.StaticAnalysisCheck(None)
    monkeypatch.setattr(check, "_inspect", lambda _: Examination([]))
    files = [
        {"packagetype": "sdist", "filename": "p-1.tar.gz", "size": 10},
        {
            "packagetype": "bdist_wheel",
            "filename": "p-1.whl",
            "size": analyzer.MAX_ARCHIVE + 1,
        },
    ]
    assert [f.check for f in check.run("p", files)] == ["skipped_wheel"]
