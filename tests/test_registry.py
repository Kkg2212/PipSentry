"""Checks based on PyPI metadata: existence, age, history and repository links."""

import json
from datetime import datetime, timezone
from pathlib import Path

from pipsentry.checks.registry import (
    ExistenceCheck,
    MetadataCheck,
    claimed_popular_repo,
)


class Client:
    def __init__(self, data):
        self.data = data

    def get(self, package):
        return self.data


POPULAR = {"requests", "django", "psycopg2", "numpy"}


FIXTURES = Path(__file__).parent / "fixtures"


def test_missing_and_new_package():
    assert ExistenceCheck(Client(None)).run("missing")[0].check == "missing"
    data = {
        "info": {},
        "releases": {"1": [{"upload_time_iso_8601": "2025-01-01T00:00:00Z"}]},
    }
    now = datetime(2025, 1, 10, tzinfo=timezone.utc)
    assert ExistenceCheck(Client(data), now).run("example")[0].check == "new_package"
    assert {f.check for f in MetadataCheck(Client(data), now).run("example")} == {
        "few_releases",
        "missing_links",
    }


def test_release_gap_uses_releases_not_multiple_wheels():
    class Client:
        def get(self, name):
            return {
                "info": {},
                "releases": {
                    "1": [{"upload_time_iso_8601": "2020-01-01T00:00:00Z"}],
                    "2": [
                        {"upload_time_iso_8601": "2025-01-01T00:00:00Z"},
                        {"upload_time_iso_8601": "2025-01-01T00:02:00Z"},
                    ],
                },
            }

    found = MetadataCheck(Client(), datetime(2025, 1, 2, tzinfo=timezone.utc)).run(
        "fixture"
    )
    assert "release_gap" in {f.check for f in found}


def test_flags_typosquat_that_claims_a_famous_repository():
    assert (
        claimed_popular_repo("reqeusts", ["https://github.com/psf/requests"], POPULAR)
        == "requests"
    )


def test_flags_gitlab_and_dot_git_urls_after_skipping_others():
    urls = [
        "https://docs.example.org/",
        "https://gitlab.com/numpy/numpy.git",
    ]
    assert claimed_popular_repo("fast-arrays", urls, POPULAR) == "numpy"


def test_metadata_check_reports_repo_mismatch():
    class Client:
        def get(self, name):
            return {
                "info": {"project_urls": {"Source": "https://github.com/psf/requests"}},
                "releases": {},
            }

    check = MetadataCheck(Client(), datetime(2026, 1, 1, tzinfo=timezone.utc), POPULAR)
    assert "repo_mismatch" in {f.check for f in check.run("reqeusts")}


def test_own_repository_is_not_a_mismatch():
    assert (
        claimed_popular_repo("Django", ["https://github.com/django/django"], POPULAR)
        is None
    )
    assert (
        claimed_popular_repo(
            "requests", ["https://github.com/psf/requests.git"], POPULAR
        )
        is None
    )


def test_unknown_repository_is_not_judged():
    urls = ["https://github.com/someone/totally-different"]
    assert claimed_popular_repo("my-tool", urls, POPULAR) is None


def test_known_variant_shares_the_parent_repository():
    urls = ["https://github.com/psycopg/psycopg2"]
    assert claimed_popular_repo("psycopg2-binary", urls, POPULAR) is None


def test_non_code_hosts_short_paths_and_bad_urls_are_ignored():
    urls = [
        "https://example.org/psf/requests",
        "https://github.com/requests",
        "http://[::1",
    ]
    assert claimed_popular_repo("reqeusts", urls, POPULAR) is None


def test_popular_packages_sharing_a_sibling_repository_are_exempt():
    popular = {"hatch", "hatchling"}
    urls = ["https://github.com/pypa/hatch"]
    assert claimed_popular_repo("hatchling", urls, popular) is None


def test_recorded_pypi_response_for_six():
    """A real, trimmed PyPI response (recorded 2026-12-05); see fixtures/README.md."""
    data = json.loads((FIXTURES / "pypi-six-recorded.json").read_text())

    class Recorded:
        def get(self, name):
            return data

    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    assert ExistenceCheck(Recorded(), now).run("six") == []
    # six 1.17.0 was uploaded 2024-12-04: mature, linked, not stale yet.
    assert MetadataCheck(Recorded(), now).run("six") == []
    later = datetime(2027, 6, 1, tzinfo=timezone.utc)
    assert {f.check for f in MetadataCheck(Recorded(), later).run("six")} == {"stale"}
