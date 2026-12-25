"""Every JSON report follows docs/report.schema.json, and identifiers are stable."""

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import make_wheel

from pipsentry.cli import main
from pipsentry.schema import SCHEMA_VERSION, finding_id, remediation
from pipsentry.scoring import SIGNALS

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "docs/report.schema.json").read_text()
)
RUNS = "import subprocess\nsubprocess.run(['demo'])\n"


@pytest.fixture
def world(tmp_path, monkeypatch, pypi):
    monkeypatch.chdir(tmp_path)
    fake = pypi(
        {
            "demo": {
                "1.0": make_wheel("demo", "1.0", {"demo/__init__.py": ""}),
                "1.1": make_wheel("demo", "1.1", {"demo/__init__.py": RUNS}),
            }
        }
    )
    [(name, content)] = fake.projects["demo"]["1.1"].items()
    Path(name).write_bytes(content)
    Path("a.txt").write_text("demo\n")
    Path("b.txt").write_text("demo==1.1\n")
    Path("site-packages").mkdir()
    return fake


@pytest.mark.parametrize(
    "arguments",
    [
        ["check", "demo"],
        ["check", "demo", "--offline"],
        ["check", "demo", "--no-download"],
        ["check", "missing-project"],
        ["scan", "a.txt"],
        ["scan", "demo-1.1-py3-none-any.whl"],
        ["compare", "demo", "1.0", "1.1"],
        ["env", "site-packages", "--offline"],
        ["audit", "."],
        ["diff", "a.txt", "b.txt"],
    ],
)
def test_reports_match_the_schema(world, capsys, arguments):
    main([*arguments, "--json"])
    report = json.loads(capsys.readouterr().out)
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    jsonschema.validate(report, SCHEMA)
    assert report["schema_version"] == SCHEMA_VERSION == SCHEMA["version"]


def test_identifiers_survive_a_new_release_and_moved_lines():
    def ident(file, line, snippet="os.system('x')", check="import_execution"):
        item = {
            "check": check,
            "reason": "r",
            "file": file,
            "line": line,
            "snippet": snippet,
        }
        return finding_id("demo", item)

    first = ident("demo-1.0/src/demo/a.py", 3)
    assert ident("demo-1.1/src/demo/a.py", 90, "os.system( 'x')") != first
    assert ident("demo-1.1/src/demo/a.py", 90, "  os.system('x') ") == first
    assert ident("demo-1.1-py3-none-any.whl/demo/a.py", 3) == first
    assert ident("demo-1.0/src/demo/b.py", 3) != first
    assert ident("demo-1.0/src/demo/a.py", 3, check="install_hook") != first


def test_terminal_json_sarif_and_html_agree(world, capsys):
    main(["check", "demo", "--json", "--html", "out.html"])
    report = json.loads(capsys.readouterr().out)["packages"]["demo"]
    main(["check", "demo", "--sarif"])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    main(["check", "demo"])
    terminal = capsys.readouterr().out
    page = Path("out.html").read_text()
    shown = {
        r["partialFingerprints"]["pipsentry/v1"]: r["level"] for r in run["results"]
    }
    levels = {"high": "error", "medium": "warning", "low": "note"}
    assert shown == {f["id"]: levels[f["severity"]] for f in report["findings"]}
    [hit] = [f for f in report["findings"] if f["check"] == "import_execution"]
    assert hit["line"] == 2 and hit["file"].endswith("demo/__init__.py")
    assert hit["id"] in page and hit["remediation"] in page
    assert "[import_execution]" in terminal
    assert all(rule["help"]["text"] for rule in run["tool"]["driver"]["rules"])


def test_every_serious_check_has_advice():
    context = remediation("stale")
    quiet = {
        c
        for c, s in SIGNALS.items()
        if s.severity != "low" and remediation(c) == context
    }
    assert quiet <= {"unsafe_build_path", "duplicate_source"}
