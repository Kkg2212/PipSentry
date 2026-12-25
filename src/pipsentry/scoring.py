"""Turn findings into a 0-100 review priority."""

# Points per signal. A signal counts once per package however often it fires,
# so botocore's hundreds of env lookups don't add up to a high score.
WEIGHTS = {
    # Registry and name signals
    "missing": 70,
    "missing_release": 70,
    # The project name was guessed from an import, so a miss proves nothing.
    "unresolved_import": 0,
    "known_vulnerability": 70,
    "hash_mismatch": 100,
    "yanked": 60,
    "typosquat": 45,
    "release_gap": 20,
    "repo_mismatch": 20,
    "new_package": 15,
    "unknown_age": 5,
    "few_releases": 5,
    "stale": 5,
    "missing_links": 5,
    # Static source signals
    "install_hook": 40,
    # Network or process calls in module code that runs as soon as it's imported.
    "import_execution": 40,
    "environment_transfer": 70,
    "decoded_execution": 60,
    # Downloaded code executed, or a download-and-run shell command at install.
    "remote_execution": 70,
    # An installed command takes the name of pip, git, python and so on.
    "shadowed_command": 70,
    # Python would run bytecode that has no source, or that it never checks.
    "bytecode_only": 40,
    "unchecked_bytecode": 40,
    "shell_download": 20,
    "unsafe_archive_path": 70,
    "duplicate_source": 60,
    # A tar link replaces a source file with content that wasn't inspected.
    "linked_source": 60,
    # A local build backend is a review point even without suspicious calls.
    "in_tree_backend": 10,
    "unsafe_build_path": 70,
    "startup_execution": 60,
    "credential_access": 30,
    "dynamic_exec": 10,
    "encoded_payload": 10,
    "env_access": 5,
    "obfuscation": 5,
    # A check couldn't finish. No points, but the CLI exits 1 for these.
    "incomplete": 0,
    "unreadable_source": 0,
    # A stray file Python can't parse; shown, but not a gap worth failing on.
    "skipped_source": 0,
    "skipped_wheel": 0,
    # A big module that holds only literal data. Named, but not a failure.
    "oversized_data": 0,
    # Other platforms' wheels were compared, not read in full.
    "wheels_compared": 0,
    # Compiled code is named, never analysed.
    "native_code": 0,
    # Nothing to parse: stubs, meta-packages, compiled-only wheels.
    "no_python_code": 0,
}
INCOMPLETE_SIGNALS = {"incomplete", "unreadable_source", "hash_mismatch"}
PARTIAL_SIGNALS = {
    "skipped_source",
    "skipped_wheel",
    "no_python_code",
    "linked_source",
    "oversized_data",
    "native_code",
    "wheels_compared",
}


def score_findings(findings: list[dict]) -> dict:
    """Add up the points for each distinct signal, capped at 100."""
    types = sorted({finding["check"] for finding in findings})
    # Generic library operations elsewhere in a distribution do not make a
    # startup hook itself more suspicious. Preserve the evidence and explain
    # which low-specificity signals were discounted.
    hooks = {
        f.get("file")
        for f in findings
        if f["check"] == "install_hook" and f.get("file")
    }
    related = {f["check"] for f in findings if f.get("file") in hooks}
    reasons = []
    for kind in types:
        contribution = {"signal": kind, "points": WEIGHTS.get(kind, 0)}
        if (
            hooks
            and kind in {"env_access", "dynamic_exec", "encoded_payload"}
            and kind not in related
        ):
            contribution["points"] = 0
            contribution["reason"] = "Observed only outside install or startup files"
        reasons.append(contribution)
    score = min(100, sum(reason["points"] for reason in reasons))
    severity = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"score": score, "severity": severity, "contributions": reasons}


def is_incomplete(findings: list[dict]) -> bool:
    """True if some check couldn't finish, in which case a low score means little."""
    return any(finding["check"] in INCOMPLETE_SIGNALS for finding in findings)
