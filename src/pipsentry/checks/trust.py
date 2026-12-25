"""Release age, project status and provenance, as PyPI publishes them.

Provenance shows where a file was built. It never lowers a severity: a stolen account or
a poisoned build produces valid provenance too. Losing it, or a new publisher, is worth
a review.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

from packaging.version import Version

from pipsentry.checks.advisories import fixed_by
from pipsentry.models import Finding
from pipsentry.selection import ReleaseFile, release_files

COOLDOWN_DAYS = 7
_FUTURE = timedelta(hours=1)  # Tolerated clock difference.


def project_status(status: str) -> list[Finding]:
    """PEP 792 project status markers."""
    if status == "active":
        return []
    if status == "quarantined":
        return [
            Finding(
                "quarantined",
                "PyPI put this project in quarantine. It is considered unsafe.",
            )
        ]
    known = {
        "archived": "The owners archived this project and expect no more updates.",
        "deprecated": "The owners call this project obsolete.",
    }
    reason = known.get(status, "PyPI gives this project a status PipSentry lacks.")
    return [Finding("project_status", reason)]


def _time(text: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def previous_release(files: list[ReleaseFile], version: Version) -> Version | None:
    """The newest final release before ``version`` that was not withdrawn."""
    older = {
        f.version
        for f in files
        if f.version < version and not f.version.is_prerelease and not f["yanked"]
    }
    return max(older, default=None)


def cooldown(
    client,
    name: str,
    version: Version,
    files: list[ReleaseFile],
    considered: list[ReleaseFile],
    *,
    days: int,
    now: datetime,
) -> list[Finding]:
    """A release this new may not have been looked at by anyone yet.

    ``considered`` are the files that could be installed here. The newest one counts,
    because a file can be added to an old release.
    """
    if days <= 0 or not considered:
        return []
    times = [_time(f["upload_time"]) for f in considered]
    if None in times:
        return [
            Finding(
                "incomplete",
                "PyPI gave no upload time, so the release age is unknown.",
            )
        ]
    newest = max(times)
    if newest > now + _FUTURE:
        return [Finding("incomplete", "The upload time lies in the future.")]
    age = now - newest
    if age >= timedelta(days=days):
        return []
    hours = max(0, int(age.total_seconds() // 3600))
    shown = f"{hours} hours" if hours < 48 else f"{hours // 24} days"
    reason = (
        f"Uploaded {shown} ago, inside the {days}-day cooldown. Most malicious "
        "releases are found within days."
    )
    previous = previous_release(files, version)
    if previous is not None:
        # The one exception: waiting would keep a known problem installed.
        fixed = fixed_by(client.osv(name, str(previous)), name, version, previous)
        if fixed:
            return [
                Finding(
                    "recent_release",
                    f"{reason} Exception: it fixes {'; '.join(fixed[:3])} "
                    f"in {previous}.",
                    severity="low",
                )
            ]
    return [Finding("recent_release", reason)]


def publishers(provenance: dict) -> list[dict[str, str]]:
    """Who built the file: kind, identity and workflow of each attestation bundle."""
    found = []
    for bundle in provenance.get("attestation_bundles") or []:
        publisher = bundle["publisher"]
        identity = next(
            (
                publisher[key]
                for key in ("repository", "email", "project_id")
                if isinstance(publisher.get(key), str)
            ),
            "",
        )
        workflow = publisher.get("workflow") or publisher.get("workflow_filepath")
        found.append(
            {
                "kind": str(publisher.get("kind", ""))[:100],
                "identity": identity[:300],
                "workflow": str(workflow or "")[:300],
            }
        )
    if not found:
        raise ValueError("no attestations")
    return found


def covers(provenance: dict, filename: str, sha256: str) -> bool:
    """Whether every attestation names exactly this file and digest."""
    for bundle in provenance["attestation_bundles"]:
        for attestation in bundle["attestations"]:
            raw = base64.b64decode(attestation["envelope"]["statement"], validate=True)
            subjects = json.loads(raw)["subject"]
            if [(s["name"], s["digest"]["sha256"]) for s in subjects] != [
                (filename, sha256)
            ]:
                return False
    return True


class ProvenanceCheck:
    def __init__(self, client, verify=None):
        self.client = client
        if verify is None:
            from pipsentry.attestations import verify
        self.verify = verify

    def run(
        self,
        name: str,
        version: Version,
        files: list[ReleaseFile],
        considered: list[ReleaseFile],
    ) -> tuple[list[Finding], dict]:
        """Findings, and what the report says about provenance."""
        release = release_files(files, version)
        signed = [f for f in considered if f["provenance"]]
        previous = previous_release(files, version)
        before = [
            f
            for f in (release_files(files, previous) if previous else [])
            if f["provenance"]
        ]
        if not signed:
            report = {"status": "none", "publishers": [], "verified": False}
            if any(f["provenance"] for f in release):
                report["status"] = "partial"
                return [
                    Finding(
                        "lost_provenance",
                        "Other files of this release have provenance, but the ones for "
                        "this environment do not.",
                    )
                ], report
            if before:
                return [
                    Finding(
                        "lost_provenance",
                        f"{previous} was published with provenance and this release "
                        "was not. It was built or uploaded in another way.",
                    )
                ], report
            return [], report
        findings: list[Finding] = []
        report = {
            "status": "attested" if len(signed) == len(considered) else "partial",
            "publishers": [],
            "verified": True,
        }
        for file in signed:
            findings += self._file(name, version, file, report)
        if report["status"] == "partial":
            missing = next(f["filename"] for f in considered if not f["provenance"])
            findings.append(
                Finding(
                    "lost_provenance",
                    f"{missing} has no provenance, unlike other files of this release.",
                )
            )
        if before and report["publishers"]:
            old = self._publishers(name, previous, before[0])
            now = {self._who(p) for p in report["publishers"]}
            if old and now.isdisjoint(self._who(p) for p in old):
                findings.append(
                    Finding(
                        "publisher_changed",
                        f"Published from {report['publishers'][0]['identity']}, but "
                        f"{previous} came from {old[0]['identity']}.",
                    )
                )
        return findings, report

    @staticmethod
    def _who(publisher: dict[str, str]) -> tuple[str, str]:
        return publisher["kind"].lower(), publisher["identity"].lower()

    def _publishers(self, name, version, file) -> list[dict[str, str]]:
        data = self.client.provenance(name, str(version), file["filename"])
        try:
            return publishers(data) if data else []
        except (ValueError, TypeError, AttributeError, KeyError):
            return []

    def _file(self, name, version, file, report) -> list[Finding]:
        filename = file["filename"]
        data = self.client.provenance(name, str(version), filename)
        try:
            who = publishers(data)
            matches = covers(data, filename, file["sha256"])
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            report["verified"] = False
            return [
                Finding("incomplete", f"The provenance of {filename} is unreadable.")
            ]
        report["publishers"] += [p for p in who if p not in report["publishers"]]
        if not matches:
            report["verified"] = False
            return [
                Finding(
                    "attestation_invalid",
                    f"The provenance of {filename} is for a different file.",
                )
            ]
        outcome, reason = self.verify(data, filename, file["sha256"])
        if outcome == "verified":
            return []
        report["verified"] = False
        if outcome == "invalid":
            return [
                Finding(
                    "attestation_invalid",
                    f"The attestation of {filename} failed verification: {reason}",
                )
            ]
        return [Finding("unverified_provenance", f"{filename}: {reason}")]
