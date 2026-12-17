"""Scoring, the terminal report and SARIF output."""

from pipsentry.report import render_terminal, sarif_report
from pipsentry.scoring import score_findings


def finding(kind):
    return {
        "check": kind,
        "reason": "example",
        "file": None,
        "line": None,
        "snippet": None,
    }


def test_empty_scan_says_nothing_was_found(capsys):
    render_terminal({}, [])
    assert "No dependencies found." in capsys.readouterr().out


def test_score_is_capped_and_repeated_signal_counts_once():
    assert score_findings([finding("typosquat"), finding("typosquat")])["score"] == 45
    assert score_findings([finding("typosquat"), finding("missing")])["score"] == 100
    assert score_findings([finding("incomplete")])["score"] == 0


def test_sarif_points_at_declaring_manifest_line(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "requirements.txt").write_text("pkg\n")
    item = finding("install_hook")
    item.update(file="pkg-1.0/setup.py", line=2)
    result = sarif_report(
        {"pkg": {"findings": [item], "risk": score_findings([item])}},
        [],
        {"pkg": (str(tmp_path / "requirements.txt"), 1)},
    )
    run = result["runs"][0]
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert result["version"] == "2.1.0"
    # GitHub code scanning needs a repository-relative path to a real file.
    assert location["artifactLocation"]["uri"] == "requirements.txt"
    assert location["region"]["startLine"] == 1
    assert "pkg-1.0/setup.py:2" in run["results"][0]["message"]["text"]
    assert run["tool"]["driver"]["rules"][0]["id"] == "install_hook"


def test_terminal_escapes_control_sequences(capsys):
    from pipsentry.report import render_terminal

    items = [finding("static")]
    items[0]["snippet"] = "\x1b[2J"
    render_terminal({"example": {"findings": items, "risk": score_findings(items)}}, [])
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\\u001b" in output


def test_sarif_marks_incomplete_invocation():
    report = sarif_report({}, ["network unavailable"])
    invocation = report["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    # Scan errors are tool notifications, not code-scanning alerts.
    assert report["runs"][0]["results"] == []
    assert invocation["toolExecutionNotifications"][0]["message"]["text"] == (
        "network unavailable"
    )


def test_terminal_escapes_bidi_controls(capsys):
    from pipsentry.report import render_terminal

    items = [finding("dynamic_exec")]
    items[0]["snippet"] = "access = 'user\u202e \u2066// admin'"
    render_terminal({"example": {"findings": items, "risk": score_findings(items)}}, [])
    output = capsys.readouterr().out
    assert "\u202e" not in output and "\\u202e" in output


def test_terminal_shows_a_few_examples_per_signal(capsys):
    from pipsentry.report import render_terminal

    items = [
        {
            "check": "env_access",
            "reason": "r",
            "file": "a.py",
            "line": n,
            "snippet": None,
        }
        for n in range(1, 8)
    ]
    render_terminal({"pkg": {"findings": items, "risk": score_findings(items)}}, [])
    output = capsys.readouterr().out
    assert output.count("[env_access] r") == 3
    assert "4 more [env_access] findings" in output


def test_sarif_levels_follow_package_severity():
    reports = {
        name: {
            "findings": [{"check": "stale", "reason": "x", "file": None, "line": None}],
            "risk": {"score": score, "severity": severity},
        }
        for name, score, severity in (
            ("a", 5, "low"),
            ("b", 45, "medium"),
            ("c", 90, "high"),
        )
    }
    results = sarif_report(reports, [])["runs"][0]["results"]
    assert {r["properties"]["package"]: r["level"] for r in results} == {
        "a": "note",
        "b": "warning",
        "c": "error",
    }
