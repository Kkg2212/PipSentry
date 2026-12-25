"""``pipsentry approve``: write the hashes of files that passed for pip to enforce."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import date
from pathlib import Path

from pipsentry.policy import Verdict
from pipsentry.scoring import rate
from pipsentry.settings import FINAL, MAX_POLICY, PolicyError, parse_settings


def write(path: Path, text: str) -> None:
    """Replace a file in one step, so an error cannot leave half of it."""
    path = path.resolve()
    descriptor, name = tempfile.mkstemp(dir=path.parent)
    try:
        with open(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        # A new file gets the usual permissions, an old one keeps its own.
        os.chmod(name, path.stat().st_mode & 0o777 if path.exists() else 0o644)
        os.replace(name, path)
    except BaseException:
        os.unlink(name)
        raise


def requirements(reports: dict[str, dict]) -> str:
    """Lines for ``pip install --require-hashes -r``.

    With a wheel for this environment, only its hash is written: allowing the source
    archive as well would let pip run a build whose requirements have no hashes.
    """
    lines = ["# Written by pipsentry approve. Install with pip --require-hashes."]
    for _, report in sorted(reports.items()):
        files = report["files"]
        wheels = [f for f in files if f["filename"].endswith(".whl")]
        lines.append(f"{report['name']}=={report['version']} \\")
        digests = [f["sha256"] for f in (wheels or files)]
        lines += [f"    --hash=sha256:{d} \\" for d in digests[:-1]]
        lines.append(f"    --hash=sha256:{digests[-1]}")
    return "\n".join(lines) + "\n"


def undecided(reports: dict[str, dict], names: list[str]) -> list[dict]:
    """The findings in ``names`` that a person must accept, one per check."""
    found = {}
    for name in names:
        report = reports[name]
        for item in report["findings"]:
            if rate(item).severity == "low" or item.get("accepted"):
                continue
            key = report["name"], item["check"]
            found.setdefault(
                key,
                {
                    "package": report["name"],
                    "version": report["version"],
                    "check": item["check"],
                    "sha256": sorted({f["sha256"] for f in report["files"]}),
                },
            )
    return list(found.values())


def record(path: Path, rules: list[dict], reason: str, expires: date) -> None:
    """Append exceptions to the policy file, if the result is still valid."""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if len(text) > MAX_POLICY:
        raise PolicyError("too large")
    for rule in rules:
        if rule["check"] in FINAL:
            raise PolicyError(f"{rule['check']} cannot be excepted")
        entry = {**rule, "reason": reason}
        text = text.rstrip("\n") + "\n" if text else text
        text += "\n[[tool.pipsentry.exceptions]]\n"
        for key, value in entry.items():
            if isinstance(value, list):
                shown = "[" + ", ".join(json.dumps(v) for v in value) + "]"
            else:
                shown = json.dumps(value)
            text += f"{key} = {shown}\n"
        text += f"expires = {expires.isoformat()}\n"
    parse_settings(text.encode())
    write(path, text)


def blocked(reports: dict[str, dict]) -> tuple[list[str], list[str]]:
    """(cannot be approved, need a reason)."""
    never, review = [], []
    for name, report in sorted(reports.items()):
        result = report["verdict"]
        if result == Verdict.REVIEW:
            review.append(name)
        elif result != Verdict.PASS or not report.get("files"):
            never.append(name)
    return never, review


def valid_reason(text: str) -> bool:
    return bool(re.search(r"\w{3}", text)) and text.isprintable()
