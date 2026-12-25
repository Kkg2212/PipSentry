"""[tool.pipsentry], its exceptions, and pipsentry approve."""

import json
from datetime import date, timedelta

import pytest
from conftest import make_wheel

from pipsentry.cli import main
from pipsentry.settings import PolicyError, load_settings, parse_settings

RUNS = "import subprocess\nsubprocess.run(['demo'])\n"
RULE = {
    "package": '"Demo"',
    "version": '"1.0"',
    "check": '"import_execution"',
    "sha256": None,
    "reason": '"read it"',
    "expires": (date.today() + timedelta(days=30)).isoformat(),
}


def policy(**fields):
    rule = {**RULE, "sha256": f'["{"a" * 64}"]', **fields}
    lines = [f"{k} = {v}" for k, v in rule.items() if v is not None]
    return "[[tool.pipsentry.exceptions]]\n" + "\n".join(lines) + "\n"


@pytest.fixture
def project(tmp_path, monkeypatch, pypi):
    monkeypatch.chdir(tmp_path)
    fake = pypi(
        {"demo": {"1.0": make_wheel("demo", "1.0", {"demo/__init__.py": RUNS})}}
    )
    fake.folder = tmp_path
    return fake


def digest(capsys):
    main(["check", "demo", "--json"])
    report = json.loads(capsys.readouterr().out)["packages"]["demo"]
    return report["files"][0]["sha256"]


def check(capsys, *options):
    code = main(["check", "demo", "--json", "--fail-on", "review", *options])
    return code, json.loads(capsys.readouterr().out)["packages"]["demo"]


@pytest.mark.parametrize(
    "text",
    [
        "x = = 1",
        "[tool.pipsentry]\nunknown = 1",
        "[tool.pipsentry]\ncooldown-days = true",
        "[tool.pipsentry]\ncooldown-days = -1",
        "[tool.pipsentry]\nfail-on = 'never'",
        "[tool.pipsentry]\nexceptions = 1",
        policy(package='"../x"'),
        policy(version='"latest"'),
        policy(check='"no_such_check"'),
        policy(check='"incomplete"'),
        policy(check='"hash_mismatch"'),
        policy(check='"known_malware"'),
        policy(check='"native_code"'),
        policy(sha256="[]"),
        policy(sha256='["abc"]'),
        policy(sha256=None),
        policy(reason='" "'),
        policy(reason=None),
        policy(expires=None),
        policy(expires='"2030-01-01"'),
        policy(extra="1"),
    ],
)
def test_a_policy_that_is_not_exact_is_refused(text):
    with pytest.raises(PolicyError):
        parse_settings(text.encode())


def test_settings_give_defaults_that_options_override(project, capsys):
    settings = parse_settings(
        b"[tool.pipsentry]\ncooldown-days = 3\nfail-on = 'review'"
    )
    assert (settings.cooldown_days, settings.fail_on) == (3, "review")
    assert main(["check", "demo"]) == 0
    (project.folder / "pyproject.toml").write_text(
        "[tool.pipsentry]\nfail-on = 'review'\n"
    )
    assert main(["check", "demo"]) == 1
    assert main(["check", "demo", "--fail-on", "block"]) == 0


def test_an_exact_exception_accepts_the_finding(project, capsys):
    sha256 = digest(capsys)
    assert check(capsys)[0] == 1
    path = project.folder / "pyproject.toml"
    path.write_text(policy(sha256=f'["{sha256}"]'))
    code, report = check(capsys)
    assert (code, report["verdict"]) == (0, "PASS")
    [item] = [f for f in report["findings"] if f["check"] == "import_execution"]
    assert item["accepted"]["reason"] == "read it" and item["severity"] == "medium"
    for fields in (
        {},  # Another file.
        {"sha256": f'["{sha256}"]', "version": '"1.1"'},
        {"sha256": f'["{sha256}"]', "package": '"other"'},
        {"sha256": f'["{sha256}"]', "check": '"dynamic_target"'},
    ):
        path.write_text(policy(**fields))
        assert check(capsys)[1]["verdict"] == "REVIEW"


def test_an_expired_exception_stops_working_and_says_so(project, capsys):
    text = policy(sha256=f'["{digest(capsys)}"]', expires="2020-01-01")
    (project.folder / "pyproject.toml").write_text(text)
    code, report = check(capsys)
    assert (code, report["verdict"]) == (1, "REVIEW")
    assert "exception_expired" in {f["check"] for f in report["findings"]}


def test_a_broken_policy_stops_the_command(project, capsys):
    (project.folder / "pyproject.toml").write_text(policy(reason=None))
    with pytest.raises(SystemExit) as stop:
        main(["check", "demo"])
    assert stop.value.code == 2 and "exception 1" in capsys.readouterr().err


def test_a_scanned_project_cannot_approve_itself(project, capsys):
    folder = project.folder / "downloaded"
    folder.mkdir()
    rule = policy(sha256=f'["{digest(capsys)}"]')
    (folder / "pyproject.toml").write_text(
        "[project]\ndependencies = ['demo']\n" + rule
    )
    assert main(["scan", str(folder / "pyproject.toml"), "--fail-on", "review"]) == 1
    assert load_settings().exceptions == ()


# approve


def test_approve_refuses_what_did_not_pass(project, capsys):
    assert main(["approve", "demo", "-o", "locked.txt"]) == 1
    assert "Not approved: demo" in capsys.readouterr().err
    assert not (project.folder / "locked.txt").exists()


def test_approve_records_the_decision_and_writes_hashes(project, capsys):
    path = project.folder / "pyproject.toml"
    path.write_text("[project]\nname = 'mine'\n")
    sha256 = digest(capsys)
    until = RULE["expires"]
    options = ["--reason", 'I read "it"', "--expires", until, "-o", "locked.txt"]
    assert main(["approve", "demo", *options]) == 0
    written = (project.folder / "locked.txt").read_text()
    assert f"demo==1.0 \\\n    --hash=sha256:{sha256}\n" in written
    [rule] = load_settings().exceptions
    assert (rule.package, rule.check, rule.reason) == (
        "demo",
        "import_execution",
        'I read "it"',
    )
    assert path.read_text().startswith("[project]\nname = 'mine'\n")
    capsys.readouterr()
    assert check(capsys)[1]["verdict"] == "PASS"
    # The result is a file that PipSentry itself accepts, hashes included.
    assert main(["scan", "locked.txt", "--fail-on", "review"]) == 0


@pytest.mark.parametrize(
    "arguments",
    [
        ["approve"],
        ["approve", "demo", "-r", "x.txt"],
        ["approve", "demo", "--reason", "fine by me"],
        ["approve", "demo", "--reason", "-", "--expires", RULE["expires"]],
        ["approve", "demo", "--reason", "fine by me", "--expires", "2020-01-01"],
        ["approve", "-r", "missing.txt"],
    ],
)
def test_approve_usage_errors(project, arguments, capsys):
    with pytest.raises(SystemExit) as stop:
        main(arguments)
    assert stop.value.code == 2


def test_approve_never_accepts_a_gap(project, capsys):
    project.projects["demo"]["1.0"] = make_wheel(
        "demo", "1.0", {"demo/__init__.py": "x = = 1\n"}
    )
    options = ["--reason", "fine by me", "--expires", RULE["expires"]]
    assert main(["approve", "demo", *options]) == 1
    assert not (project.folder / "pyproject.toml").exists()
