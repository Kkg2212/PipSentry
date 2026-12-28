"""How serious a package's findings are.

The most serious finding decides. Weak signals never add up to a stronger one: ten
reasons to be slightly curious are not proof of an attack.

HIGH needs a chain of behaviour, such as credentials that reach the network, or a hard
fact, such as a hash that does not match. MEDIUM is one thing a person should look at.
LOW is context. Coverage and data age are reported on their own (see artifacts.Coverage
and the ``freshness`` field), never mixed into the severity.
"""

from __future__ import annotations

from typing import NamedTuple

LOW, MEDIUM, HIGH = "low", "medium", "high"
SEVERITIES = (LOW, MEDIUM, HIGH)
CONFIDENCES = (LOW, MEDIUM, HIGH)


class Signal(NamedTuple):
    severity: str
    confidence: str
    # Where to look first: a rank inside the severity band, not a sum.
    points: int


def _low(points: int, confidence: str = MEDIUM) -> Signal:
    return Signal(LOW, confidence, points)


# Severity when the finding itself does not say, how sure the check is, and priority.
SIGNALS = {
    # Hard facts from the registry or the files
    "hash_mismatch": Signal(HIGH, HIGH, 100),
    "missing": Signal(HIGH, HIGH, 70),
    "missing_release": Signal(HIGH, HIGH, 70),
    "known_vulnerability": Signal(HIGH, HIGH, 70),
    "yanked": Signal(HIGH, HIGH, 60),
    "unsafe_archive_path": Signal(HIGH, HIGH, 70),
    "unsafe_build_path": Signal(HIGH, HIGH, 70),
    "duplicate_source": Signal(HIGH, HIGH, 60),
    # A tar link replaces a source file with content that wasn't inspected.
    "linked_source": Signal(HIGH, HIGH, 60),
    # An installed command takes the name of pip, git, python and so on.
    "shadowed_command": Signal(HIGH, HIGH, 70),
    "quarantined": Signal(HIGH, HIGH, 100),
    "known_malware": Signal(HIGH, HIGH, 100),
    "attestation_invalid": Signal(HIGH, HIGH, 95),
    # Behaviour chains
    "reverse_shell": Signal(HIGH, HIGH, 95),
    "environment_transfer": Signal(HIGH, HIGH, 90),
    "credential_transfer": Signal(HIGH, HIGH, 90),
    "remote_execution": Signal(HIGH, HIGH, 85),
    "dropped_execution": Signal(HIGH, HIGH, 85),
    "decoded_execution": Signal(HIGH, HIGH, 80),
    "persistence": Signal(HIGH, HIGH, 80),
    # A pickle in the package runs a command or code when it is loaded.
    "unsafe_pickle": Signal(HIGH, HIGH, 80),
    # A program named like Python source, which only ctypes can load.
    "disguised_native": Signal(HIGH, HIGH, 80),
    "exfil_endpoint": Signal(MEDIUM, HIGH, 55),
    "hidden_endpoint": Signal(MEDIUM, MEDIUM, 55),
    "host_transfer": Signal(HIGH, MEDIUM, 75),
    # .pth, .start and sitecustomize code runs in every Python process.
    "startup_execution": Signal(HIGH, MEDIUM, 65),
    # One thing to look at
    "typosquat": Signal(MEDIUM, MEDIUM, 45),
    "import_execution": Signal(MEDIUM, MEDIUM, 40),
    "install_hook": Signal(MEDIUM, MEDIUM, 40),
    "dynamic_target": Signal(MEDIUM, MEDIUM, 40),
    # PyArmor decrypts and runs code that nobody can read before installing it.
    "encrypted_code": Signal(MEDIUM, MEDIUM, 45),
    # Compared with another release
    "new_capability": Signal(MEDIUM, MEDIUM, 45),
    "new_startup_file": Signal(MEDIUM, HIGH, 45),
    "new_native_code": Signal(MEDIUM, HIGH, 35),
    "new_command": _low(10, HIGH),
    "new_dependency": _low(10, HIGH),
    # Installed files
    "modified_file": Signal(HIGH, HIGH, 80),
    "unowned_file": Signal(MEDIUM, HIGH, 40),
    "publisher_changed": Signal(MEDIUM, MEDIUM, 45),
    "lost_provenance": Signal(MEDIUM, MEDIUM, 40),
    "recent_release": Signal(MEDIUM, HIGH, 35),
    # Python would run bytecode that has no source, or that it never checks.
    "bytecode_only": Signal(MEDIUM, HIGH, 40),
    "unchecked_bytecode": Signal(MEDIUM, HIGH, 40),
    # Context
    "exception_expired": _low(10, HIGH),
    "project_status": _low(10, HIGH),
    "release_gap": _low(20),
    "repo_mismatch": _low(20),
    "shell_download": _low(20),
    "credential_access": _low(20),
    "new_package": _low(15, HIGH),
    # A local build backend is a review point even without suspicious calls.
    "in_tree_backend": _low(10, HIGH),
    "build_command": _low(10),
    "dynamic_exec": _low(10),
    "encoded_payload": _low(10),
    "env_access": _low(5),
    "obfuscation": _low(5, LOW),
    "unknown_age": _low(5),
    "few_releases": _low(5),
    "stale": _low(5),
    "missing_links": _low(5),
    # The project name was guessed from an import, so a miss proves nothing.
    "unresolved_import": _low(0, LOW),
    # Coverage. These say what was not checked and carry no severity.
    "incomplete": _low(0, HIGH),
    "unreadable_source": _low(0, HIGH),
    # A stray file Python can't parse; shown, but not a gap worth failing on.
    "skipped_source": _low(0, HIGH),
    "skipped_wheel": _low(0, HIGH),
    # A big module that holds only literal data. Named, but not a failure.
    "oversized_data": _low(0, HIGH),
    # Other platforms' wheels were compared, not read in full.
    "wheels_compared": _low(0, HIGH),
    # Compiled code is named, never analysed.
    "native_code": _low(0, HIGH),
    # Provenance exists, but its signature was only checked by PyPI.
    "unverified_provenance": _low(0, HIGH),
    # Nothing to parse: stubs, meta-packages, compiled-only wheels.
    "no_python_code": _low(0, HIGH),
}
_UNKNOWN = _low(0, LOW)
# Points that a finding gets when its context changes the usual severity.
_BAND = {LOW: (0, 25), MEDIUM: (30, 55), HIGH: (60, 100)}
INCOMPLETE_SIGNALS = {"incomplete", "unreadable_source", "hash_mismatch"}
PARTIAL_SIGNALS = {
    "skipped_source",
    "skipped_wheel",
    "no_python_code",
    "linked_source",
    "oversized_data",
    "native_code",
    "wheels_compared",
    "unverified_provenance",
}


def rate(finding: dict) -> Signal:
    """The severity, confidence and priority of one finding."""
    signal = SIGNALS.get(finding["check"], _UNKNOWN)
    severity = finding.get("severity") or signal.severity
    if severity == signal.severity:
        return signal
    lowest, highest = _BAND[severity]
    return Signal(severity, signal.confidence, min(max(signal.points, lowest), highest))


def score_findings(findings: list[dict]) -> dict:
    """The most serious finding decides. ``score`` ranks packages and is not a sum."""
    best: dict[str, Signal] = {}
    for finding in findings:
        if finding.get("accepted"):
            continue  # Reviewed. See settings.py.
        signal = rate(finding)
        check = finding["check"]
        if check not in best or signal.points > best[check].points:
            best[check] = signal
    ordered = sorted(best.items(), key=lambda item: (-item[1].points, item[0]))
    top = ordered[0][1] if ordered else _low(0, HIGH)
    return {
        "score": top.points,
        "severity": top.severity,
        "confidence": top.confidence,
        "contributions": [
            {"signal": check, **signal._asdict()} for check, signal in ordered
        ],
    }


def is_incomplete(findings: list[dict]) -> bool:
    """True if some check couldn't finish, in which case a low score means little."""
    return any(finding["check"] in INCOMPLETE_SIGNALS for finding in findings)
