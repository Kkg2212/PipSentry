"""Release age, project status, provenance and advisories."""

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import simple_index
from packaging.version import Version

from pipsentry import attestations
from pipsentry.checks.advisories import advisories, affects, cvss3, merge
from pipsentry.checks.trust import (
    ProvenanceCheck,
    cooldown,
    covers,
    project_status,
    publishers,
)
from pipsentry.cli import inspect_packages
from pipsentry.models import Target
from pipsentry.policy import verdict
from pipsentry.pypi_client import PyPIClient, PyPIError
from pipsentry.scoring import score_findings
from pipsentry.selection import parse_files

NOW = datetime(2026, 6, 30, tzinfo=UTC)
SHA = "a" * 64
SIGNED = json.loads(
    (
        Path(__file__).parent / "fixtures/provenance/sampleproject-4.0.0.tar.gz.json"
    ).read_text()
)
SIGNED_SHA = "0ace7980f82c5815ede4cd7bf9f6693684cec2ae47b9b7ade9add533b8627c6b"


def record(ident, *events, aliases=(), severity=None, **fields):
    spans = [{"type": "ECOSYSTEM", "events": list(events)}]
    package = {"name": "demo", "ecosystem": "PyPI"}
    return {
        "id": ident,
        "aliases": list(aliases),
        "affected": [{"package": package, "ranges": spans}],
        **({"database_specific": {"severity": severity}} if severity else {}),
        **fields,
    }


def release(version="1.0", vulnerabilities=()):
    return {
        "info": {"name": "demo", "version": version},
        "vulnerabilities": list(vulnerabilities),
    }


class Client:
    def __init__(self, osv=(), provenance=None):
        self.records, self.signed, self.asked = list(osv), provenance or {}, []

    def osv(self, name, version):
        self.asked.append(version)
        return [r for r in self.records if affects(r, name, Version(version))]

    def provenance(self, name, version, filename):
        return self.signed.get(filename)


# Advisories


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        # Examples published by FIRST and NVD.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None),
        ("CVSS:3.1/AV:N", None),
        ("nonsense", None),
    ],
)
def test_cvss3_base_scores(vector, score):
    assert cvss3(vector) == score


@pytest.mark.parametrize(
    ("events", "version", "hit"),
    [
        ([{"introduced": "0"}, {"fixed": "2"}], "1", True),
        ([{"introduced": "0"}, {"fixed": "2"}], "2", False),
        ([{"introduced": "0"}, {"last_affected": "2"}], "2", True),
        ([{"introduced": "0"}, {"last_affected": "2"}], "2.1", False),
        ([{"introduced": "0"}, {"fixed": "1"}, {"introduced": "3"}], "2", False),
        ([{"introduced": "3"}, {"introduced": "0"}, {"fixed": "1"}], "3.1", True),
        ([{"introduced": "0"}], "99", True),
        ([], "1", False),
    ],
)
def test_affected_ranges(events, version, hit):
    assert affects(record("X-1", *events), "Demo", Version(version)) is hit


def test_records_about_one_problem_are_merged_with_a_verified_fix():
    since = {"introduced": "0"}
    osv = [
        record(
            "GHSA-1", since, {"fixed": "1.1"}, aliases=["CVE-1"], severity="MODERATE"
        ),
        record("PYSEC-1", since, {"fixed": "1.2"}, aliases=["CVE-1"]),
        record("GHSA-9", since, withdrawn="2026-01-01T00:00:00Z", severity="CRITICAL"),
    ]
    data = release(vulnerabilities=[{"id": "PYSEC-1", "aliases": ["CVE-1"]}])
    available = [Version(v) for v in ("0.9", "1.0", "1.1", "1.2", "1.3")]
    [found] = advisories(data, osv, available)
    assert found.severity == "medium"
    assert "GHSA-1, CVE-1, PYSEC-1" in found.reason and "moderate" in found.reason
    # One record still lists 1.1 as affected, so it is not a verified fix.
    assert "Fixed in 1.2" in found.reason
    [found] = advisories(data, osv, [Version("1.0"), Version("1.1")])
    assert "Reported fixes in 1.1, 1.2" in found.reason


@pytest.mark.parametrize(
    ("fields", "severity"),
    [
        ({"severity": "CRITICAL"}, "high"),
        ({"severity": "HIGH"}, "high"),
        ({"severity": "LOW"}, "medium"),
        ({}, "high"),  # Not rated.
    ],
)
def test_the_real_severity_is_used(fields, severity):
    [found] = advisories(release(), [record("GHSA-1", {"introduced": "0"}, **fields)])
    assert found.severity == severity


def test_a_malware_report_blocks():
    found = advisories(release(), [record("MAL-2026-1", {"introduced": "0"})])
    assert [f.check for f in found] == ["known_malware"]


def test_malformed_records_are_gaps():
    assert merge([{"id": "bad\ntext"}], [])[1] is True
    assert merge([], [{"id": "A-1", "withdrawn": True}]) == ([], True)


# Cooldown


def files_of(**uploads):
    index = simple_index(
        "demo",
        {
            v.replace("_", ".").strip("v"): [{"upload_time_iso_8601": when}]
            for v, when in uploads.items()
        },
    )
    return parse_files("demo", index["files"])


def aged(version, files, client=None, days=7):
    chosen = [f for f in files if f.version == Version(version)]
    client = client or Client()
    found = cooldown(
        client, "demo", Version(version), files, chosen, days=days, now=NOW
    )
    return [
        (
            f.check,
            score_findings([{"check": f.check, "severity": f.severity}])["severity"],
            f.reason,
        )
        for f in found
    ]


def ago(**delta):
    return (NOW - timedelta(**delta)).isoformat()


def test_new_releases_wait():
    files = files_of(v1=ago(days=400), v2=ago(hours=30), v3=ago(days=7, hours=1))
    [(check, severity, reason)] = aged("2", files)
    assert (check, severity) == ("recent_release", "medium") and "30 hours" in reason
    assert aged("1", files) == aged("3", files) == []
    assert aged("2", files, days=0) == []
    assert aged("3", files, days=30)[0][0] == "recent_release"


def test_a_file_added_to_an_old_release_counts():
    old = files_of(v1=ago(days=400))
    late = files_of(v1=ago(days=1))
    assert aged("1", old + late)[0][0] == "recent_release"


@pytest.mark.parametrize("when", [None, "yesterday", ago(days=-1)])
def test_an_unusable_upload_time_is_a_gap(when):
    assert aged("1", files_of(v1=when))[0][0] == "incomplete"


def test_security_fixes_are_a_stated_exception():
    files = files_of(v1=ago(days=400), v2=ago(days=1))
    problem = record("GHSA-1", {"introduced": "0"}, {"fixed": "2"})
    [(_, severity, reason)] = aged("2", files, Client([problem]))
    assert severity == "low" and "Exception: it fixes GHSA-1 in 1" in reason
    # Not if the new release still has the problem.
    unfixed = record("GHSA-1", {"introduced": "0"})
    assert aged("2", files, Client([unfixed]))[0][1] == "medium"


# Project status


def test_project_status():
    assert project_status("active") == []
    assert project_status("quarantined")[0].check == "quarantined"
    for status in ("archived", "deprecated", "new-status\n"):
        [found] = project_status(status)
        assert found.check == "project_status" and "\n" not in found.reason


# Provenance


def bundle(repository, filename, sha256=SHA, kind="GitHub"):
    statement = {"subject": [{"name": filename, "digest": {"sha256": sha256}}]}
    raw = base64.b64encode(json.dumps(statement).encode()).decode()
    return {
        "attestation_bundles": [
            {
                "publisher": {
                    "kind": kind,
                    "repository": repository,
                    "workflow": "release.yml",
                },
                "attestations": [{"envelope": {"statement": raw}}],
            }
        ]
    }


def provenance(signed, outcome=("verified", ""), versions=("1", "2")):
    """Check version 2. ``signed`` maps a version to its publisher."""
    names = {v: f"demo-{v}.tar.gz" for v in versions}
    index = simple_index("demo", {v: [{}] for v in versions})
    for file in index["files"]:
        file["provenance"] = any(names[v] == file["filename"] for v in signed)
    files = parse_files("demo", index["files"])
    client = Client(
        provenance={
            names[v]: value if isinstance(value, dict) else bundle(value, names[v])
            for v, value in signed.items()
        }
    )
    chosen = [f for f in files if f.version == Version("2")]
    check = ProvenanceCheck(client, lambda *_: outcome)
    found, report = check.run("demo", Version("2"), files, chosen)
    return [f.check for f in found], report


def test_provenance_that_stays_the_same_is_quiet():
    checks, report = provenance({"1": "Org/demo", "2": "org/demo"})
    assert checks == []
    assert report["status"] == "attested" and report["verified"] is True
    assert report["publishers"][0]["workflow"] == "release.yml"


def test_changes_in_provenance_need_review():
    assert provenance({"1": "org/demo"})[0] == ["lost_provenance"]
    assert provenance({"1": "org/demo", "2": "evil/demo"})[0] == ["publisher_changed"]
    assert provenance({"2": "org/demo"})[0] == []
    assert provenance({})[1]["status"] == "none"


def test_provenance_for_another_file_blocks():
    other = bundle("org/demo", "demo-2.tar.gz", "b" * 64)
    assert provenance({"2": other})[0] == ["attestation_invalid"]
    wrong_name = bundle("org/demo", "demo-1.tar.gz")
    assert provenance({"2": wrong_name})[0] == ["attestation_invalid"]


@pytest.mark.parametrize(
    "data",
    [{}, {"attestation_bundles": [1]}, {"attestation_bundles": [{"publisher": {}}]}],
)
def test_unreadable_provenance_is_a_gap(data):
    assert provenance({"2": data})[0] == ["incomplete"]


def test_verification_outcomes():
    signed = {"2": "org/demo"}
    checks, report = provenance(signed, ("invalid", "no match"))
    assert checks == ["attestation_invalid"] and report["verified"] is False
    checks, report = provenance(signed, ("unavailable", attestations.MISSING))
    assert checks == ["unverified_provenance"] and report["verified"] is False


def test_provenance_never_lowers_a_severity():
    good = {"check": "unverified_provenance"}
    bad = {"check": "typosquat"}
    assert score_findings([good, bad])["severity"] == "medium"


def test_a_real_provenance_object_is_understood():
    assert publishers(SIGNED) == [
        {"kind": "GitHub", "identity": "pypa/sampleproject", "workflow": "release.yml"}
    ]
    assert covers(SIGNED, "sampleproject-4.0.0.tar.gz", SIGNED_SHA)
    assert not covers(SIGNED, "sampleproject-4.0.0.tar.gz", SHA)


def test_a_real_signature_verifies(monkeypatch):
    """Uses the trust root bundled with Sigstore, so it needs no network."""
    module = pytest.importorskip("pypi_attestations")
    original = module.Attestation.verify

    def offline(self, identity, dist, **_):
        return original(self, identity, dist, offline=True)

    monkeypatch.setattr(module.Attestation, "verify", offline)
    name = "sampleproject-4.0.0.tar.gz"
    assert attestations.verify(SIGNED, name, SIGNED_SHA) == ("verified", "")
    assert attestations.verify(SIGNED, name, SHA)[0] == "invalid"
    forged = json.loads(json.dumps(SIGNED))
    forged["attestation_bundles"][0]["publisher"]["repository"] = "evil/sampleproject"
    assert attestations.verify(forged, name, SIGNED_SHA)[0] == "invalid"
    assert attestations.verify({}, name, SIGNED_SHA)[0] == "unavailable"


# In a report


class Registry(Client):
    status, failing = "active", ()

    def get(self, name, version=None):
        return {
            **release("2"),
            "info": {"name": name, "version": "2", "home_page": "https://x.example"},
            "releases": {
                v: [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}] for v in "12"
            },
            "urls": [],
        }

    def index(self, name):
        return {**simple_index(name, {"1": [{}], "2": [{}]}), "status": self.status}

    def osv(self, name, version):
        if "osv" in self.failing:
            raise PyPIError("OSV returned HTTP status 500")
        return super().osv(name, version)


def report(client):
    reports, errors = inspect_packages({"demo": Target("demo")}, client, download=False)
    assert not errors
    found = reports["demo"]
    return str(verdict(found)), {f["check"] for f in found["findings"]}


def test_reports_combine_the_trust_checks():
    assert report(Registry()) == ("PASS", {"few_releases", "stale"})
    malware = Registry([record("MAL-1", {"introduced": "0"})])
    assert report(malware)[0] == "BLOCK"
    quarantined = Registry()
    quarantined.status = "quarantined"
    assert report(quarantined) == ("BLOCK", {"quarantined"})


def test_an_advisory_source_that_fails_is_a_gap():
    broken = Registry()
    broken.failing = ("osv",)
    result, checks = report(broken)
    assert result == "INCOMPLETE" and "few_releases" in checks


# The OSV endpoint


class Osv:
    def __init__(self, *pages):
        self.pages, self.sent = list(pages), []

    def fetch(self, url, *, data, **_):
        assert url == "https://api.osv.dev/v1/query"
        self.sent.append(json.loads(data))
        status, body = self.pages.pop(0)

        class Reply:
            pass

        Reply.status, Reply.body = status, json.dumps(body).encode()
        return Reply


def test_osv_answers_are_paged_reduced_and_cached(tmp_path):
    full = {**record("GHSA-1", {"introduced": "0"}), "details": "free text"}
    hosts = Osv(
        (200, {"vulns": [full], "next_page_token": "t"}), (200, {"vulns": [full]})
    )
    client = PyPIClient(tmp_path, transport=hosts)
    found = client.osv("Demo", "1.0")
    assert len(found) == 2 and "details" not in found[0]
    assert hosts.sent[0]["package"] == {"name": "demo", "ecosystem": "PyPI"}
    assert hosts.sent[1]["page_token"] == "t"
    assert client.osv("demo", "1.0") == found and not hosts.pages


@pytest.mark.parametrize("page", [(500, {}), (200, [1]), (200, {"vulns": [1]})])
def test_osv_failures_are_errors(tmp_path, page):
    with pytest.raises(PyPIError):
        PyPIClient(tmp_path, transport=Osv(page)).osv("demo", "1")
