"""``[tool.pipsentry]``: defaults and reviewed exceptions, kept with the project.

    [tool.pipsentry]
    cooldown-days = 14
    fail-on = "review"

    [[tool.pipsentry.exceptions]]
    package = "example"
    version = "1.2.3"
    check = "import_execution"
    sha256 = ["<digest of each file that was reviewed>"]
    reason = "Starts its bundled helper, read on 2026-01-10"
    expires = 2026-07-01

An exception covers one check in one release, for exactly the listed files, until its
date. Gaps, hash mismatches and reported malware cannot be excepted.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from pipsentry.policy import THRESHOLDS
from pipsentry.scoring import INCOMPLETE_SIGNALS, PARTIAL_SIGNALS, SIGNALS

MAX_POLICY = 2 * 1024 * 1024
FINAL = (
    INCOMPLETE_SIGNALS
    | PARTIAL_SIGNALS
    | {
        *("known_malware", "quarantined", "attestation_invalid", "missing"),
        *("missing_release", "exception_expired"),
    }
)
_KEYS = {"cooldown-days", "fail-on", "target", "exceptions"}
_FIELDS = {"package", "version", "check", "sha256", "reason", "expires"}


class PolicyError(ValueError):
    """The policy cannot be used. Never guess what it was meant to allow."""


@dataclass(frozen=True, slots=True)
class PolicyException:
    package: str
    version: Version
    check: str
    sha256: frozenset[str]
    reason: str
    expires: date


@dataclass(frozen=True)
class Settings:
    cooldown_days: int | None = None
    fail_on: str | None = None
    target: str | None = None
    exceptions: tuple[PolicyException, ...] = ()
    today: date = field(default_factory=lambda: datetime.now(UTC).date())

    def apply(
        self, package: str, version: str | None, files: list[dict], items: list[dict]
    ) -> list[dict]:
        """Mark accepted findings, and add a note for each expired exception.

        ``files`` are the files that would be installed. All must have been reviewed.
        """
        if version is None:
            return []
        present = {f.get("sha256") for f in files}
        notes = []
        for rule in self.exceptions:
            if (
                rule.package != canonicalize_name(package)
                or rule.version != Version(version)
                or not present
                or not present <= rule.sha256
            ):
                continue
            matching = [f for f in items if f["check"] == rule.check]
            if self.today > rule.expires:
                if matching:
                    notes.append(
                        {
                            "check": "exception_expired",
                            "reason": f"The exception for {rule.check} expired on "
                            f"{rule.expires}.",
                        }
                    )
                continue
            for item in matching:
                item["accepted"] = {
                    "reason": rule.reason,
                    "expires": rule.expires.isoformat(),
                }
        return notes


def _exception(number: int, data: object) -> PolicyException:
    def problem(text: str) -> PolicyError:
        return PolicyError(f"exception {number}: {text}")

    if not isinstance(data, dict):
        raise problem("must be a table")
    if data.keys() != _FIELDS:
        wrong = sorted(map(str, data.keys() ^ _FIELDS))
        raise problem(f"missing or unknown: {', '.join(wrong)}")
    texts = {k: data[k] for k in ("package", "version", "check", "reason")}
    if not all(isinstance(v, str) and v.strip() for v in texts.values()):
        raise problem("package, version, check and reason must be text")
    digests = data["sha256"]
    if (
        not isinstance(digests, list)
        or not digests
        or not all(
            isinstance(d, str) and re.fullmatch("[a-fA-F0-9]{64}", d) for d in digests
        )
    ):
        raise problem("sha256 must list the SHA-256 of each reviewed file")
    expires = data["expires"]
    if isinstance(expires, datetime) or not isinstance(expires, date):
        raise problem("expires must be a date such as 2026-07-01")
    if texts["check"] not in SIGNALS:
        raise problem("unknown check")
    if texts["check"] in FINAL:
        raise problem(f"{texts['check']} cannot be excepted")
    try:
        name = canonicalize_name(texts["package"], validate=True)
        version = Version(texts["version"])
    except (InvalidName, InvalidVersion):
        raise problem("invalid package name or version") from None
    return PolicyException(
        name,
        version,
        texts["check"],
        frozenset(d.lower() for d in digests),
        texts["reason"].strip(),
        expires,
    )


def parse_settings(content: bytes) -> Settings:
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (ValueError, RecursionError):
        raise PolicyError("not valid TOML") from None
    tool = data.get("tool")
    table = tool.get("pipsentry", {}) if isinstance(tool, dict) else {}
    if not isinstance(table, dict) or not table.keys() <= _KEYS:
        raise PolicyError(f"[tool.pipsentry] accepts only {', '.join(sorted(_KEYS))}")
    days, fail_on = table.get("cooldown-days"), table.get("fail-on")
    if days is not None and (type(days) is not int or not 0 <= days <= 9999):
        raise PolicyError("cooldown-days must be a number of days")
    if fail_on is not None and fail_on not in THRESHOLDS:
        raise PolicyError("fail-on must be review or block")
    target = table.get("target")
    if target is not None and not isinstance(target, str):
        raise PolicyError("target must be text")
    rules = table.get("exceptions", [])
    if not isinstance(rules, list):
        raise PolicyError("exceptions must be an array of tables")
    return Settings(
        days,
        fail_on,
        target,
        tuple(_exception(n, rule) for n, rule in enumerate(rules, 1)),
    )


def load_settings(path: Path | None = None) -> Settings:
    """The policy in ``path``, or in ./pyproject.toml if there is one.

    Only the folder PipSentry runs in counts. A scanned project must not be able to
    approve itself.
    """
    source = path or Path("pyproject.toml")
    if path is None and not source.is_file():
        return Settings()
    try:
        with source.open("rb") as handle:
            content = handle.read(MAX_POLICY + 1)
    except OSError:
        raise PolicyError("cannot be read") from None
    if len(content) > MAX_POLICY:
        raise PolicyError("too large")
    return parse_settings(content)
