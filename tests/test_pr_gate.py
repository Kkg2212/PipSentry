"""The pull request gate against a whole fake PyPI."""

import hashlib
import runpy
import subprocess
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from conftest import make_wheel

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_added.py"
RUNS = "import subprocess\nsubprocess.run(['demo'])\n"
WHEEL = make_wheel("demo", "1.1", {"demo/__init__.py": RUNS})


@pytest.fixture
def gate(tmp_path, monkeypatch, pypi, capsys):
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q"], check=True)
    gate = runpy.run_path(str(SCRIPT))
    old = make_wheel("demo", "1.0", {"demo/__init__.py": ""})
    fake = pypi({"demo": {"1.0": old, "1.1": WHEEL}})

    def commit(**files):
        for name, text in files.items():
            Path(name.replace("_", ".")).write_text(text)
        who = ["-c", "user.name=F", "-c", "user.email=f@example.invalid"]
        subprocess.run(["git", "add", "-A"], check=True)
        subprocess.run(["git", *who, "commit", "-qm", "x"], check=True)
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], check=True, capture_output=True
        )
        return head.stdout.decode().strip()

    def run(before, after):
        base = commit(**before)
        code = gate["main"]([base, commit(**after)])
        return code, capsys.readouterr().out

    run.pypi = fake
    return run


def exception():
    [content] = WHEEL.values()
    rules = ""
    for check in ("import_execution", "new_capability"):
        rules += (
            f"[[tool.pipsentry.exceptions]]\npackage = 'demo'\nversion = '1.1'\n"
            f"check = '{check}'\nsha256 = ['{hashlib.sha256(content).hexdigest()}']\n"
            f"reason = 'read it'\nexpires = {date.today() + timedelta(days=9)}\n"
        )
    return rules


OLD, NEW = {"requirements_txt": "demo==1.0\n"}, {"requirements_txt": "demo==1.1\n"}


def test_an_upgrade_shows_what_is_new(gate):
    code, output = gate(OLD, NEW)
    assert code == 1
    assert "[new_capability] New since 1.0: import_execution" in output


def test_a_new_package_is_not_compared(gate):
    code, output = gate({"requirements_txt": ""}, NEW)
    assert code == 1 and "new_capability" not in output


def test_a_harmless_downgrade_passes(gate):
    assert gate(NEW, OLD)[0] == 0


def test_only_the_base_branch_can_hold_an_exception(gate):
    assert gate(OLD, {**NEW, "pyproject_toml": exception()})[0] == 1


def test_an_exception_on_the_base_branch_counts(gate):
    assert gate({**OLD, "pyproject_toml": exception()}, NEW)[0] == 0


def test_a_broken_base_policy_fails(gate):
    broken = "[tool.pipsentry]\nnope = 1\n"
    code, output = gate({**OLD, "pyproject_toml": broken}, NEW)
    assert code == 1 and "demo" not in output


def test_a_new_release_waits_for_the_cooldown(gate):
    # An hour ago in UTC. Midnight of the local date lies ahead of UTC east of it.
    an_hour_ago = datetime.now(UTC) - timedelta(hours=1)
    gate.pypi.uploaded["1.0"] = an_hour_ago.strftime("%Y-%m-%dT%H:%M:%SZ")
    code, output = gate({"requirements_txt": ""}, OLD)
    assert code == 1 and "[recent_release]" in output
