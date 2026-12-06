"""Turn findings into a 0-100 score. The README explains each weight."""

# Points per signal. A signal counts once per package however often it fires,
# so botocore's hundreds of env lookups don't add up to a high score.
WEIGHTS = {
    # Registry and name signals
    "missing": 70,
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
    # Nothing to parse: stubs, meta-packages, compiled-only wheels.
    "no_python_code": 0,
}
INCOMPLETE_SIGNALS = {"incomplete", "unreadable_source"}


def score_findings(findings: list[dict]) -> dict:
    """Add up the points for each distinct signal, capped at 100."""
    types = sorted({finding["check"] for finding in findings})
    reasons = [{"signal": kind, "points": WEIGHTS.get(kind, 0)} for kind in types]
    score = min(100, sum(reason["points"] for reason in reasons))
    severity = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"score": score, "severity": severity, "contributions": reasons}


def is_incomplete(findings: list[dict]) -> bool:
    """True if some check couldn't finish, in which case a low score means little."""
    return any(finding["check"] in INCOMPLETE_SIGNALS for finding in findings)
