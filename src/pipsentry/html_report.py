"""Self-contained local audit report. All finding data stays in escaped text nodes."""

import base64
import hashlib
import os
import sys
from html import escape
from pathlib import Path

from pipsentry import __version__
from pipsentry.report import COMPARE_SCOPE, safe_terminal
from pipsentry.scoring import INCOMPLETE_SIGNALS, PARTIAL_SIGNALS

_SCRIPT = """const search = document.querySelector('#search');
const level = document.querySelector('#level');
const count = document.querySelector('#count');
const rows = Array.from(document.querySelectorAll('tbody tr'));
function filter() {
  const query = search.value.trim().toLowerCase();
  let visible = 0;
  for (const row of rows) {
    row.hidden = (level.value && !row.classList.contains(level.value))
      || !row.textContent.toLowerCase().includes(query);
    if (!row.hidden) visible++;
  }
  count.textContent = visible + ' of ' + rows.length + ' findings';
}
search.addEventListener('input', filter);
level.addEventListener('change', filter);
filter();"""
_STYLE = """
* {box-sizing:border-box}
body {margin:0;background:#f5f7fa;color:#172d40;font:16px/1.5 system-ui,sans-serif}
main {max-width:1100px;margin:auto;padding:4vw}
header {color:#006555;font-weight:700;letter-spacing:.08em;font-size:14px}
h1 {font-size:clamp(24px,4vw,40px);margin:10px 0;line-height:1.2}
h1,td {overflow-wrap:anywhere}
p,output {color:#455b6d}
section,nav {display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:24px 0}
section div {background:white;border:1px solid #d7e0e8;border-radius:10px;flex:1;
 min-width:110px;padding:12px 18px}
b {display:block;font-size:26px}
input,select {font:inherit;background:white;color:inherit;border:1px solid #748596;
 border-radius:7px;padding:10px;max-width:100%}
input {flex:1;min-width:0}
table {border-collapse:collapse;table-layout:fixed;background:white;width:100%}
th,td {text-align:left;vertical-align:top;padding:14px;border-bottom:1px solid #d7e0e8}
th {background:#20384b;color:white}
th:first-child {width:15%}
th:nth-child(2) {width:36%}
code {font-size:14px;white-space:pre-wrap}
.high strong,.high b {color:#ac2034}
.medium strong,.medium b {color:#905000}
.low strong,.low b {color:#146294}
@media(max-width:650px) {
 thead {display:none}
 tr:not([hidden]),td {display:block}
 tr {padding:8px;border-bottom:1px solid #d7e0e8}
 td {border:0;padding:4px}
 input {flex-basis:100%}
}
@media print {nav {display:none} tr {break-inside:avoid}}
"""


def _text(value: str) -> str:
    return escape(safe_terminal(value))


def save(path: Path, report: dict) -> bool:
    """Write the report and say how that went."""
    try:
        write_html(path, report)
    except (OSError, ValueError):
        print(
            "Could not create report. Choose a new writable local .html file.",
            file=sys.stderr,
        )
        return False
    print("HTML report saved.", file=sys.stderr)
    return True


def _view(report: dict) -> dict:
    """Heading, totals and rows, from an audit or a package report."""
    if "packages" not in report:
        summary = report["summary"]
        return {
            "kind": "LOCAL AUDIT",
            "title": report["scope"],
            "intro": f"{summary['files']} files in {summary['directories']} folders · "
            f"{summary['python']} Python files · {summary['scripts']} scripts · "
            f"{summary['archives']} archives · {summary['dependencies']} dependencies",
            "note": "Review high findings first. Check any coverage gaps before relying "
            "on this report. Offline checks exclude live advisories, native "
            "instructions and Git history.",
            "totals": [
                (key, label, summary[key])
                for key, label in (
                    ("high", "High"),
                    ("medium", "Medium"),
                    ("low", "Low"),
                    ("gaps", "Coverage gaps"),
                    ("omitted", "Omitted"),
                )
            ],
            "rows": [("", item, item["coverage_gap"]) for item in report["findings"]],
        }
    verdicts = [p["verdict"] for p in report["packages"].values()]
    order = {"high": 0, "medium": 1, "low": 2}
    rows = [
        (f"{name} {package.get('version') or ''}".strip(), item, gap)
        for name, package in report["packages"].items()
        for item in package["findings"]
        for gap in [item["check"] in INCOMPLETE_SIGNALS | PARTIAL_SIGNALS]
    ]
    rows.sort(key=lambda row: order[row[1]["severity"]])
    note = (
        "A PASS means that no check found a reason to stop. It is not proof of safety."
    )
    if report["mode"] == "compare":
        note = f"{COMPARE_SCOPE} {note}"
    if report["warnings"]:
        note = "Problems: " + " ".join(report["warnings"]) + " " + note
    return {
        "kind": report["mode"].upper(),
        "title": f"{report['verdict']}: {len(verdicts)} package(s)",
        "intro": f"Name lists from {report['data']['popular_names']}. "
        f"Report format {report['schema_version']}.",
        "note": note,
        "totals": [
            (color, label.capitalize(), verdicts.count(label))
            for color, label in (
                ("high", "BLOCK"),
                ("medium", "INCOMPLETE"),
                ("medium", "REVIEW"),
                ("low", "PASS"),
            )
        ],
        "rows": rows,
    }


def write_html(path: Path, report: dict) -> None:
    """Exclusive creation avoids overwriting files or following a final link."""
    if (
        path.suffix.lower() != ".html"
        or str(path).startswith(("//", "\\\\"))
        or ":" in str(path)[len(path.drive) :]
    ):
        raise ValueError
    digest = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode()
    view = _view(report)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(
        os.open(path, flags, 0o600), "w", encoding="utf-8", newline="\n"
    ) as out:
        out.write(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PipSentry {view["kind"].lower()}</title><style>{_STYLE}</style></head>
<body><main><header>PIPSENTRY &nbsp; / &nbsp; {_text(view["kind"])} &nbsp; {__version__}</header>
<h1>{_text(view["title"])}</h1>
<p>{_text(view["intro"])}</p>
<section aria-label="Totals">""")
        for key, label, count in view["totals"]:
            out.write(f'<div class="{key}"><b>{count}</b>{label}</div>')
        out.write(f"</section><p>{_text(view['note'])}</p>")
        out.write("""
<nav aria-label="Filter findings">
<input type="search" id="search" aria-label="Search findings" placeholder="Search paths, checks and reasons">
<select id="level" aria-label="Severity or coverage">
<option value="">All findings</option><option value="high">High</option>
<option value="medium">Medium</option><option value="low">Low</option>
<option value="gap">Coverage gaps</option></select><output id="count"></output></nav>
<table><thead><tr><th>Severity</th><th>Location</th><th>Check and reason</th></tr></thead><tbody>""")
        for package, item, is_gap in view["rows"]:
            level = _text(item["severity"])
            gap = " gap" if is_gap else ""
            place = item.get("file") or item.get("path") or ""
            if place and item.get("line"):
                place += f":{item['line']}"
            location = "<br>".join(_text(part) for part in (package, place) if part)
            details = "".join(
                f"<br><code>{_text(part)}</code>"
                for part in (item.get("snippet"), " → ".join(item["trace"]))
                if part
            )
            if accepted := item.get("accepted"):
                details += f"<br>Accepted until {_text(accepted['expires'])}: "
                details += _text(accepted["reason"])
            out.write(f"""<tr class="{level}{gap}"><td><strong>{level.capitalize()}</strong>{" · Gap" if gap else ""}</td>
<td><code>{location}</code></td><td><code>{_text(item["check"])}</code> {_text(item["id"])}<br>{_text(item["reason"])}{details}<br>{_text(item["remediation"])}</td></tr>""")
        out.write(f"</tbody></table></main><script>{_SCRIPT}</script></body></html>")
