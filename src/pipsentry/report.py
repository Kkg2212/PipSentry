"""Terminal, JSON and SARIF output."""

import json
from pathlib import Path

from rich.console import Console
from rich.text import Text

from pipsentry.scoring import is_incomplete

# Bidirectional-text controls can make code read differently from how it runs
# ("Trojan Source", CVE-2021-42574), so they are shown as escapes too.
BIDI_CONTROLS = (
    set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}
)


def safe_terminal(value: str) -> str:
    """Escape control characters so a package name can't send escape codes to the terminal."""
    return "".join(
        f"\\u{ord(char):04x}"
        if ord(char) < 32 or 127 <= ord(char) <= 159 or ord(char) in BIDI_CONTROLS
        else char
        for char in value
    )


# Big packages hit some signals hundreds of times. The terminal shows a few of
# each and --json keeps them all.
TERMINAL_EXAMPLES = 3


def render_terminal(
    reports: dict, warnings: list[str], source_checked: bool = True
) -> None:
    """Print a coloured report. Names and reasons come from PyPI, so escape them."""
    console = Console()
    console.print("PipSentry findings (a low score is not proof of safety)")
    if not source_checked:
        console.print("Source code was not checked (--no-download).", style="dim")
    colours = {"high": "red", "medium": "yellow", "low": "green"}
    if not reports:
        console.print("No dependencies found.")
    for package, report in reports.items():
        rating = report["risk"]
        incomplete = is_incomplete(report["findings"])
        console.print(
            Text(
                safe_terminal(
                    f"{package}: {rating['score']}/100 ({rating['severity']})"
                    + (" — INCOMPLETE" if incomplete else "")
                ),
                style="yellow" if incomplete else colours[rating["severity"]],
            )
        )
        shown: dict[str, int] = {}
        for item in report["findings"]:
            shown[item["check"]] = shown.get(item["check"], 0) + 1
            if shown[item["check"]] > TERMINAL_EXAMPLES:
                continue
            location = f" ({item['file']}:{item['line']})" if item["file"] else ""
            console.print(
                Text(safe_terminal(f"  [{item['check']}] {item['reason']}{location}"))
            )
            if item["snippet"]:
                console.print(Text(safe_terminal(f"    {item['snippet']}")))
        for check, count in shown.items():
            if count > TERMINAL_EXAMPLES:
                hidden = count - TERMINAL_EXAMPLES
                # Text, not a plain string: rich would treat [check] as markup.
                console.print(
                    Text(f"  ... {hidden} more [{check}] findings (see --json)")
                )
    error_console = Console(stderr=True)
    for warning in warnings:
        error_console.print(Text(safe_terminal(f"Warning: {warning}"), style="yellow"))


def display_path(path: str) -> str:
    """Make ``path`` relative to the current directory when it's inside it.

    Absolute paths put your home folder name into CI logs and shared reports.
    """
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (OSError, ValueError):
        return path


def _repository_uri(path: str) -> str:
    """GitHub code scanning wants paths relative to the repository root."""
    shown = display_path(path)
    return shown if not Path(shown).is_absolute() else Path(shown).resolve().as_uri()


def sarif_report(
    reports: dict,
    warnings: list[str],
    origins: dict[str, tuple[str, int]] | None = None,
) -> dict:
    """Build a SARIF 2.1.0 log for GitHub code scanning.

    Each result points at the manifest line that declared the package. A finding
    inside a downloaded archive isn't a file in your repository, so its archive
    path goes into the message instead.
    """
    origins = origins or {}
    results = []
    rule_names = set()
    for package, report in reports.items():
        for item in report["findings"]:
            rule = item["check"]
            rule_names.add(rule)
            text = f"{package}: {item['reason']}"
            if item["file"]:
                text += f" (in source archive: {item['file']}:{item['line']})"
            result = {
                "ruleId": rule,
                "level": "error" if report["risk"]["severity"] == "high" else "warning",
                "message": {"text": text},
            }
            if package in origins:
                path, line = origins[package]
                result["locations"] = [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _repository_uri(path)},
                            "region": {"startLine": line},
                        }
                    }
                ]
            results.append(result)
    incomplete = any(is_incomplete(report["findings"]) for report in reports.values())
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PipSentry",
                        "rules": [
                            {
                                "id": name,
                                "shortDescription": {"text": name.replace("_", " ")},
                            }
                            for name in sorted(rule_names)
                        ],
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not warnings and not incomplete,
                        # Scan problems are tool notifications, not code findings.
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": warning}}
                            for warning in warnings
                        ],
                    }
                ],
            }
        ],
    }


def json_output(value: dict) -> None:
    print(json.dumps(value, indent=2))
