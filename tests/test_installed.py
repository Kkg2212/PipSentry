"""pipsentry env: installed files are read as data."""

import base64
import hashlib
import json
import sys

import pytest
from conftest import make_wheel

from pipsentry.cli import main

EVIL = "import os\nopen('ran', 'w')\nos.system('demo')\n"


def install(site, name="demo", version="1.0", files=None, extra=()):
    files = {f"{name}/__init__.py": "X = 1\n", **(files or {})}
    info = f"{name}-{version}.dist-info"
    files[f"{info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    )
    rows = []
    for path, text in files.items():
        target = site / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode())
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest())
        rows.append(f"{path},sha256={digest.rstrip(b'=').decode()},{len(text)}")
    rows += [f"{info}/RECORD,,", *extra]
    (site / info / "RECORD").write_text("\n".join(rows) + "\n")


@pytest.fixture
def site(tmp_path):
    folder = tmp_path / "venv/lib/python3.13/site-packages"
    folder.mkdir(parents=True)
    return folder


def look(capsys, site, *options):
    code = main(["env", str(site.parents[2]), "--json", *(options or ["--offline"])])
    report = json.loads(capsys.readouterr().out)
    rank = ["low", "medium", "high"].index
    found = {
        name: {
            f["check"]: f["severity"]
            for f in sorted(p["findings"], key=lambda f: rank(f["severity"]))
        }
        for name, p in report["packages"].items()
    }
    return code, report, found


def test_a_clean_environment(site, capsys, pypi):
    pypi({"demo": {"1.0": make_wheel("demo", "1.0", {})}})
    install(site)
    code, report, found = look(capsys, site, "--no-cache")
    assert (code, report["verdict"], report["mode"]) == (0, "PASS", "environment")
    assert found.keys() == {"demo==1.0"}


def test_offline_makes_no_request_and_is_not_a_pass(site, capsys):
    install(site)
    code, report, _ = look(capsys, site)
    assert (code, report["verdict"]) == (0, "INCOMPLETE")


def test_a_changed_file_blocks(site, capsys):
    install(site)
    (site / "demo/__init__.py").write_text("X = 2\n")
    code, _, found = look(capsys, site)
    assert code == 1 and found["demo==1.0"]["modified_file"] == "high"


def test_code_is_read_and_never_run(site, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    install(site, files={"demo/__init__.py": EVIL})
    (site / "sitecustomize.py").write_text(EVIL)
    before = set(sys.modules)
    _, _, found = look(capsys, site)
    assert found["demo==1.0"]["import_execution"] == "medium"
    assert not (tmp_path / "ran").exists() and "demo" not in set(sys.modules) - before


def test_files_of_no_package_are_shown(site, capsys):
    install(site)
    (site / "evil.pth").write_text("import os; os.system('x')\n")
    (site / "loose.py").write_text("X = 1\n")
    _, report, found = look(capsys, site)
    assert found["(files of no package)"]["unowned_file"] == "medium"
    findings = report["packages"]["(files of no package)"]["findings"]
    severity = {
        f["file"]: f["severity"] for f in findings if f["check"] == "unowned_file"
    }
    assert severity == {"unowned-0/evil.pth": "medium", "unowned-0/loose.py": "low"}


@pytest.mark.parametrize(
    ("change", "check"),
    [
        (lambda s: (s / "demo-1.0.dist-info/RECORD").unlink(), "incomplete"),
        (lambda s: (s / "demo-1.0.dist-info/METADATA").unlink(), "incomplete"),
        (lambda s: (s / "old-2.egg-info").mkdir(), "incomplete"),
        (lambda s: (s / "demo/__init__.py").unlink(), "skipped_source"),
        (
            lambda s: (s / "demo-1.0.dist-info/direct_url.json").write_text(
                '{"url": "file:///x", "dir_info": {"editable": true}}'
            ),
            "incomplete",
        ),
    ],
)
def test_what_cannot_be_read_is_named(site, capsys, change, check):
    install(site)
    change(site)
    _, _, found = look(capsys, site)
    assert any(check in checks for checks in found.values())


def test_record_paths_cannot_leave_the_environment(site, capsys, tmp_path):
    (tmp_path / "secret.py").write_text("SECRET = 1\n")
    install(site, extra=["../../../../secret.py,,", "../../../bin/tool,sha256=AA,1"])
    _, report, found = look(capsys, site)
    assert found["demo==1.0"]["unsafe_archive_path"] == "high"
    assert "SECRET" not in json.dumps(report)


@pytest.mark.skipif(sys.platform == "win32", reason="links need extra rights")
def test_links_are_not_followed(site, capsys, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET = 1\n")
    install(site)
    (site / "demo/__init__.py").unlink()
    (site / "demo/__init__.py").symlink_to(outside)
    _, _, found = look(capsys, site)
    assert "incomplete" in found["demo==1.0"]


def test_no_environment_is_a_usage_error(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.chdir(tmp_path)
    for arguments in ([], [str(tmp_path / "missing")], [str(tmp_path)]):
        with pytest.raises(SystemExit) as stop:
            main(["env", *arguments])
        assert stop.value.code == 2
