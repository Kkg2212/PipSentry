"""One failure policy and exit-code table for every entry point."""

import json
import threading
import time

import pytest
from conftest import simple_index

from pipsentry import policy
from pipsentry.cli import inspect_packages, main
from pipsentry.models import Target
from pipsentry.policy import Verdict, gate_fails
from pipsentry.scoring import score_findings


def report(*checks):
    items = [
        {"check": c, "reason": "r", "file": None, "line": None, "snippet": None}
        for c in checks
    ]
    return {"findings": items, "risk": score_findings(items)}


@pytest.mark.parametrize(
    "checks,verdict",
    [
        ((), Verdict.PASS),
        (("stale",), Verdict.PASS),
        (("typosquat",), Verdict.REVIEW),
        (("missing",), Verdict.BLOCK),
        (("incomplete",), Verdict.INCOMPLETE),
        # Evidence of an attack matters more than a gap beside it.
        (("missing", "incomplete"), Verdict.BLOCK),
        (("typosquat", "incomplete"), Verdict.INCOMPLETE),
        (("hash_mismatch",), Verdict.BLOCK),
        # Tolerated gaps are named but do not fail the default gate.
        (("oversized_data",), Verdict.PASS),
    ],
)
def test_verdicts(checks, verdict):
    assert policy.verdict(report(*checks)) is verdict


@pytest.mark.parametrize(
    "verdict,block,review",
    [
        (Verdict.PASS, False, False),
        (Verdict.REVIEW, False, True),
        (Verdict.BLOCK, True, True),
        (Verdict.INCOMPLETE, True, True),
    ],
)
def test_gate(verdict, block, review):
    assert gate_fails([verdict], "block") is block
    assert gate_fails([verdict], "review") is review


def test_scan_problems_always_fail():
    assert gate_fails([Verdict.PASS], "block", warnings=["could not read a line"])


def test_exit_codes_are_documented():
    from pathlib import Path

    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    for code, meaning in policy.EXIT_CODES.items():
        assert f"| `{code}` | {meaning} |" in readme


@pytest.mark.parametrize(
    "flags,code", [([], 1), (["--fail-on", "review"], 1), (["--fail-on", "block"], 1)]
)
def test_blocked_package_fails_by_default(monkeypatch, capsys, flags, code):
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda *a, **_: ({"bad": report("missing")}, []),
    )
    assert main(["check", "bad", "--json", "--no-deps", *flags]) == code
    data = json.loads(capsys.readouterr().out)
    assert data["packages"]["bad"]["verdict"] == "BLOCK"
    assert data["verdict"] == "BLOCK"


def test_review_passes_the_default_gate_but_is_named(monkeypatch, capsys):
    monkeypatch.setattr(
        "pipsentry.cli.inspect_packages",
        lambda *a, **_: ({"odd": report("typosquat")}, []),
    )
    assert main(["check", "odd", "--no-deps"]) == 0
    assert "REVIEW" in capsys.readouterr().out
    assert main(["check", "odd", "--no-deps", "--fail-on", "review"]) == 1


def test_offline_result_is_never_called_a_pass(capsys):
    assert main(["check", "requests", "--offline", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "INCOMPLETE"


def test_exit_codes_agree_between_surfaces(tmp_path, monkeypatch, capsys):
    from pipsentry.hooks import main as hook

    (tmp_path / "requirements.txt").write_text("???\n")
    path = str(tmp_path / "requirements.txt")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", path, "--offline"]) == policy.EXIT_FAILED
    assert main(["audit", str(tmp_path)]) == policy.EXIT_FAILED
    assert hook(["--offline", path]) == policy.EXIT_FAILED
    assert main(["audit", str(tmp_path / "missing")]) == policy.EXIT_USAGE


# Concurrency and data age


class Registry:
    """Answers out of order and records how many requests overlap."""

    def osv(self, name, version):
        return []

    def __init__(self):
        self.active = self.peak = 0
        self.lock = threading.Lock()

    def get(self, name, version=None):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        time.sleep(0.02 if name < "p10" else 0.005)
        with self.lock:
            self.active -= 1
        if name == "p13":
            from pipsentry.pypi_client import PyPIError

            raise PyPIError("offline")
        return {
            "info": {"name": name, "version": "1", "home_page": "https://x.example"},
            "releases": {},
            "urls": [],
            "vulnerabilities": [],
        }

    def index(self, name):
        return simple_index(name, {"1": [{}]})

    def fetched_at(self, name, version=None):
        return 1_700_000_000.0


def test_lookups_are_parallel_bounded_and_deterministic():
    targets = {f"p{i}": Target(f"p{i}") for i in range(30)}
    runs = []
    for _ in range(2):
        registry = Registry()
        runs.append(inspect_packages(targets, registry, download=False))
        assert 1 < registry.peak <= policy.MAX_WORKERS
    assert json.dumps(runs[0]) == json.dumps(runs[1])
    assert list(runs[0][0]) == sorted(targets)


def test_reports_say_how_old_the_registry_data_is():
    reports, _ = inspect_packages({"p1"}, Registry(), download=False)
    assert reports["p1"]["freshness"]["metadata"] == "2023-11-14T22:13:20Z"


# Command name


def test_sentry_alias_warns_and_still_works(capsys):
    from pipsentry.cli import deprecated_main

    assert deprecated_main(["check", "requests", "--offline"]) == 0
    assert "use 'pipsentry'" in capsys.readouterr().err


def test_documentation_only_uses_the_pipsentry_command():
    import re
    from pathlib import Path

    root = Path(__file__).parents[1]
    for path in [root / "README.md", *root.glob("docs/*.md"), root / "SECURITY.md"]:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"(?m)^\s*(\$ )?sentry |`sentry[ `]", text), path.name
