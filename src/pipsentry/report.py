"""Terminal, JSON and SARIF output."""

import json
import os
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from pipsentry import __version__
from pipsentry.schema import SCHEMA_VERSION, remediation
from pipsentry.scoring import is_incomplete, rate

# Keep terminal controls, bidi overrides and undecodable filenames visible.
_ESCAPES = {
    code: f"\\u{code:04x}"
    for code in (
        *range(32),
        *range(127, 160),
        0x061C,
        0x200E,
        0x200F,
        *range(0x2028, 0x202F),
        *range(0x2066, 0x206A),
    )
}


def safe_terminal(value: str) -> str:
    """Escape untrusted text before adding our own terminal colors."""
    return value.translate(_ESCAPES).encode("utf-8", "backslashreplace").decode()


def _print(text: str, color: int = 0, *, error: bool = False) -> None:
    stream = sys.stderr if error else sys.stdout
    text = safe_terminal(text)
    if (
        color
        and "NO_COLOR" not in os.environ
        and (stream.isatty() or os.getenv("FORCE_COLOR"))
    ):
        text = f"\033[{color}m{text}\033[0m"
    try:
        print(text, file=stream)
    except UnicodeEncodeError:
        # Redirected Windows output may use a legacy code page.
        print(
            text.encode(stream.encoding, "backslashreplace").decode(stream.encoding),
            file=stream,
        )


_AUDIT_LABELS = {
    "automatic_execution": "Files that may run automatically",
    "credential_folder": "Credential storage folders",
    "dynamic_exec": "Dynamic code execution",
    "env_access": "Environment variable access",
    "excluded": "Folders and files left out",
    "link": "Links to files in this folder",
    "import_execution": "Code execution on import",
    "incomplete": "Incomplete checks",
    "in_tree_backend": "Local build backends",
    "install_hook": "Installation hooks",
    "native_code": "Possible native executables or libraries",
    "no_python_code": "Archives without Python code",
    "private_key": "Private key headers",
    "sensitive_file": "Files that may contain credentials",
    "startup_folder": "Startup folders",
    "typosquat": "Possible package name typos",
    "unpinned": "Unpinned dependencies",
    "world_writable": "Paths writable by other users",
}


def _audit_label(item: dict) -> str:
    # Free-form reasons can include filenames, line numbers and package names.
    check = item["check"]
    if check == "incomplete":
        reason = item["reason"]
        if reason.startswith("Link "):
            return "Links skipped"
        if reason.startswith("Entry limit reached."):
            return "Entry limit reached, remaining files skipped"
        if reason.endswith(": linked requirements file is not inspected"):
            return "Skipped linked requirements files"
    return _AUDIT_LABELS.get(check, check.replace("_", " ").capitalize())


def render_audit(report: dict, *, details: bool = False) -> None:
    """Show high-risk locations and count other findings by severity and check."""
    s = report["summary"]
    _print("PipSentry • Local audit of " + report["scope"])
    _print(
        f"Files {s['files']} • Folders {s['directories']} • Python {s['python']} • "
        f"Scripts {s['scripts']} • Archives {s['archives']} • Dependencies {s['dependencies']}"
    )
    _print(
        f"High {s['high']} • Medium {s['medium']} • Low {s['low']} • "
        f"Coverage gaps {s['gaps']} • Omitted {s['omitted']} • "
        f"Excluded {s['excluded']}"
    )
    groups = {"medium": Counter(), "low": Counter()}
    if s["high"] or (details and report["findings"]):
        print()
    for item in report["findings"]:
        level = item["severity"]
        if details or level == "high":
            location = item["path"] + (f":{item['line']}" if item["line"] else "")
            _print(f"[{level.upper()}] {location}  {item['check']} — {item['reason']}")
        else:
            groups[level][_audit_label(item)] += 1

    for level, counts in groups.items():
        if counts:
            print(f"\n{level.capitalize()} findings by type")
            for label, count in sorted(
                counts.items(), key=lambda pair: (-pair[1], pair[0])
            ):
                _print(f"  {count:>5} × {label}")
    if any(groups.values()):
        print("\nUse --details or --json for all recorded paths and reasons.")
    print("Offline static checks only. No live advisories or native-code analysis.")


TERMINAL_EXAMPLES = 3
COMPARE_SCOPE = (
    "Only what is new since the old version. "
    'Use "pipsentry check" for advisories, release age and existing behaviour.'
)


def render_terminal(
    reports: dict,
    warnings: list[str],
    source_checked: bool = True,
    *,
    mode: str = "full",
) -> None:
    """Show a few examples per signal. JSON retains all collected evidence."""
    print("PipSentry findings (a low score is not proof of safety)")
    if mode == "offline":
        print("Offline name checks only. Registry and source were not checked.")
    elif mode == "archive":
        print("Local archive only. Registry and advisories were not checked.")
    elif mode == "compare":
        print(COMPARE_SCOPE)
    elif mode == "metadata" or (reports and not source_checked):
        print(
            "Source code was not checked (--no-download)."
            if mode == "metadata"
            else "Source coverage is incomplete."
        )
    if not reports and not warnings:
        print("No dependencies found.")
    colors = {"high": 31, "medium": 33, "low": 32}
    for package, report in reports.items():
        rating = report["risk"]
        incomplete = is_incomplete(report["findings"])
        summary = f"{package}: "
        if report.get("verdict"):
            summary += f"{report['verdict']}  "
        summary += f"{rating['score']}/100 ({rating['severity']})"
        if report.get("version"):
            summary += f"  version {report['version']}"
        if incomplete and "verdict" not in report:
            summary += "  INCOMPLETE"
        _print(summary, 33 if incomplete else colors[rating["severity"]])
        if report.get("path"):
            _print(f"  needed by {' → '.join(report['path'][:-1])}")
        if report.get("sha256"):
            _print(f"  SHA-256  {report['sha256']}")
        if report.get("freshness", {}).get("metadata"):
            _print(f"  Registry data from {report['freshness']['metadata']}")
        if mode == "compare" and not report["findings"]:
            _print(f"  Nothing new since {report['from']}")
        shown: dict[str, int] = {}
        for item in report["findings"]:
            check = item["check"]
            shown[check] = shown.get(check, 0) + 1
            if shown[check] > TERMINAL_EXAMPLES:
                continue
            location = item["file"] or ""
            if location and item["line"]:
                location += f":{item['line']}"
            _print(
                f"  [{check}] {item['reason']}" + (f" ({location})" if location else "")
            )
            if accepted := item.get("accepted"):
                _print(
                    f"    Accepted until {accepted['expires']}: {accepted['reason']}"
                )
            if item["snippet"]:
                _print(f"    {item['snippet']}")
        for check, count in shown.items():
            if count > TERMINAL_EXAMPLES:
                _print(
                    f"  ... {count - TERMINAL_EXAMPLES} more [{check}] findings (see --json)"
                )
    for warning in warnings:
        _print(f"Warning: {warning}", 33, error=True)


def display_path(path: str) -> str:
    """Make ``path`` relative to the current directory when it's inside it.

    Absolute paths put your home folder name into CI logs and shared reports.
    """
    try:
        return Path(path).resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (OSError, ValueError):
        return path


# Code scanning shows errors first and notes last.
_LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def _repository_uri(path: str) -> str:
    """GitHub code scanning wants paths relative to the repository root."""
    shown = display_path(path)
    return (
        quote(shown, errors="surrogatepass")
        if not Path(shown).is_absolute()
        else Path(shown).resolve().as_uri()
    )


def sarif_report(
    reports: dict,
    warnings: list[str],
    origins: dict[str, tuple[str, int]] | None = None,
    *,
    source_checked: bool = True,
    mode: str = "full",
) -> dict:
    """Build a SARIF 2.1.0 log for GitHub code scanning.

    Each result points at the manifest line that declared the package. A finding
    inside a downloaded archive isn't a file in your repository, so its archive
    path goes into the message instead.
    """
    origins = origins or {}
    results = []
    rule_names = set()
    locations = {}
    for package, report in reports.items():
        for item in report["findings"]:
            rule = item["check"]
            rule_names.add(rule)
            text = f"{package}: {item['reason']}"
            if item["file"]:
                line = f":{item['line']}" if item["line"] else ""
                text += f" (in source archive: {item['file']}{line})"
            result = {
                "ruleId": rule,
                "level": _LEVELS[rate(item).severity],
                "message": {"text": text},
                "properties": {
                    "package": package,
                    "score": report["risk"]["score"],
                    "verdict": report.get("verdict"),
                    "confidence": rate(item).confidence,
                    "trace": list(item.get("trace", ())),
                    **({"version": report["version"]} if "version" in report else {}),
                },
            }
            if "id" in item:
                result["partialFingerprints"] = {"pipsentry/v1": item["id"]}
            if accepted := item.get("accepted"):
                result["suppressions"] = [
                    {"kind": "external", "justification": accepted["reason"]}
                ]
            if package in origins:
                path, line = origins[package]
                if path not in locations:
                    locations[path] = _repository_uri(path)
                result["locations"] = [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": locations[path]},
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
                        "version": __version__,
                        "rules": [
                            {
                                "id": name,
                                "shortDescription": {"text": name.replace("_", " ")},
                                "help": {"text": remediation(name)},
                            }
                            for name in sorted(rule_names)
                        ],
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not warnings and not incomplete,
                        "properties": {
                            "source_checked": source_checked,
                            "mode": mode,
                            "schema_version": SCHEMA_VERSION,
                        },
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
    json.dump(value, sys.stdout, indent=2)
    print()
