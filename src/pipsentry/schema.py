"""The one report format behind terminal, JSON, SARIF and HTML output.

docs/report.schema.json describes it. SCHEMA_VERSION follows semantic versioning: a new
optional field raises the minor number, anything that can break a reader the major one.
"""

from __future__ import annotations

import hashlib
import re

from pipsentry import __version__
from pipsentry.data_sources import data_versions
from pipsentry.scoring import rate

SCHEMA_VERSION = "1.0"

_READ_CHAIN = (
    "Do not install it. Read the code at this location and the calls that lead there. "
    "If it is malicious, report the project at https://pypi.org/project/NAME/ and "
    "rotate any credentials on machines that ran it."
)
_READ = "Read the code at this location and decide whether the package needs it."
_GAP = (
    "This part was not checked. Look at it yourself, or choose a release or file that "
    "can be checked."
)
_CONTEXT = "No action needed on its own. It helps to judge the other findings."
# What to do about each check. Checks not listed here are context.
_REMEDIATION: dict[str, str] = {
    **dict.fromkeys(
        (
            *("reverse_shell", "environment_transfer", "credential_transfer"),
            *("remote_execution", "dropped_execution", "decoded_execution"),
            *("persistence", "startup_execution", "host_transfer", "exfil_endpoint"),
            *("hidden_endpoint", "unsafe_pickle", "disguised_native"),
        ),
        _READ_CHAIN,
    ),
    **dict.fromkeys(
        (
            *("import_execution", "install_hook", "dynamic_target", "new_capability"),
            *("new_startup_file", "bytecode_only", "unchecked_bytecode"),
            *("unowned_file", "automatic_execution", "new_native_code"),
        ),
        _READ,
    ),
    **dict.fromkeys(
        (
            *("incomplete", "unreadable_source", "skipped_source", "skipped_wheel"),
            *("oversized_data", "native_code", "linked_source", "no_python_code"),
        ),
        _GAP,
    ),
    "encrypted_code": (
        "The code cannot be read, so it cannot be checked. Ask the publisher for the "
        "source, or choose another package."
    ),
    "wheels_compared": "Use --all-wheels to read every wheel in full.",
    "unverified_provenance": "Install pipsentry[attestations] to verify signatures.",
    "hash_mismatch": "Do not install it. The file is not the one that was expected.",
    "modified_file": "Reinstall the package, and find out what changed the file.",
    "attestation_invalid": "Do not install it. Report it to security@pypi.org.",
    "quarantined": "Remove it, and check the machines that installed it.",
    "known_malware": "Remove it, and rotate credentials on machines that installed it.",
    "known_vulnerability": "Upgrade to the fixed release if one is named.",
    "yanked": "Choose a release that the publisher did not withdraw.",
    "missing": "Check the spelling. Anyone could register this name.",
    "missing_release": "Check the version, the platform and Requires-Python.",
    "typosquat": "Check that this is the project you mean, then approve it.",
    "shadowed_command": "Do not install it unless it is meant to replace the command.",
    "recent_release": "Wait for the cooldown, or read the changes and approve it.",
    "lost_provenance": "Ask the maintainers why this release was published differently.",
    "publisher_changed": "Confirm the move with the maintainers.",
    "project_status": "Plan to replace it, since it gets no more updates.",
    "exception_expired": "Review the finding again and renew or remove the exception.",
    "unpinned": "Pin an exact version and its hash.",
    "private_key": "Move the key out of the project and replace it if it was shared.",
    "sensitive_file": "Make sure this file is not committed or published.",
    "world_writable": "Remove write permission for other users.",
    "unsafe_archive_path": "Do not install it. Its files would land outside the package.",
}


def remediation(check: str) -> str:
    return _REMEDIATION.get(check, _CONTEXT)


def _place(path: str) -> str:
    """A path without the archive's own name, so it is the same for every version."""
    from pipsentry.static_analysis.analyzer import archive_relative

    path = path.replace("\\", "/")
    head = path.partition("/")[0]
    if re.search(r"\d", head) and re.search(r"-\d|\.whl$|\.zip$|\.gz$", head):
        path = archive_relative(path)
    return path.removeprefix("src/")


def finding_id(scope: str, item: dict) -> str:
    """The same for one finding across runs, releases and moved lines."""
    evidence = item.get("snippet")
    if not evidence:
        # Reasons can hold counts, ages and versions.
        evidence = re.sub(r"\d+", "#", item["reason"])
    parts = (
        scope,
        item["check"],
        _place(item.get("file") or item.get("path") or ""),
        " ".join(evidence.split()),
    )
    return (
        "PS-"
        + hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:12]
    )


def describe(scope: str, items: list[dict]) -> list[dict]:
    """Add identity, rating and advice to findings. Repeats get a number."""
    seen: dict[str, int] = {}
    for item in items:
        ident = finding_id(scope, item)
        seen[ident] = seen.get(ident, 0) + 1
        signal = rate(item)
        item["id"] = ident if seen[ident] == 1 else f"{ident}-{seen[ident]}"
        item["severity"] = signal.severity
        item["confidence"] = signal.confidence
        item["remediation"] = remediation(item["check"])
        item["trace"] = list(item.get("trace", ()))
    return items


def document(mode: str, **body) -> dict:
    """The outer part that every report shares."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "PipSentry", "version": __version__},
        "data": {name: entry["updated"] for name, entry in data_versions().items()},
        "mode": mode,
        **body,
    }
