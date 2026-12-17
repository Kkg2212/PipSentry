"""Checks that only need PyPI metadata."""

from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse

from packaging.utils import canonicalize_name

from pipsentry.checks.typos import popular_packages
from pipsentry.models import Finding
from pipsentry.pypi_client import PyPIClient


def claimed_popular_repo(
    package: str, urls: list[str], popular: set[str]
) -> str | None:
    """Return the popular project whose GitHub/GitLab repo ``package`` points to.

    This is "starjacking": a fake package lists, say, github.com/psf/requests as
    its source, and PyPI shows that repo's star count next to it. We only judge
    repos named after a popular package. For anything else there's no way to
    tell a fake from a real project.
    """
    own = canonicalize_name(package)
    # Popular projects are exempt, like in the typo check. hatchling lives in the
    # hatch repo and pyarrow in apache/arrow, and neither is a fake.
    if own in popular:
        return None
    for url in urls:
        try:
            parsed = urlparse(url)
            host = parsed.hostname
        except ValueError:
            continue
        segments = [part for part in parsed.path.split("/") if part]
        if host not in ("github.com", "gitlab.com") or len(segments) < 2:
            continue
        repo = canonicalize_name(segments[1].removesuffix(".git"))
        if repo == own or repo not in popular:
            continue
        # psycopg2-binary legitimately lives in the psycopg2 repository.
        if own.startswith(repo + "-") or repo.startswith(own + "-"):
            continue
        return repo
    return None


@dataclass(slots=True)
class ReleaseHistory:
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    latest_start: datetime | None = None
    prior_start: datetime | None = None


def release_history(data: dict) -> ReleaseHistory:
    """Find age, last activity and the last two release starts in one pass."""
    history = ReleaseHistory()
    for files in data.get("releases", {}).values():
        if not files:
            continue
        history.count += 1
        start = None
        for item in files:
            try:
                date = datetime.fromisoformat(item["upload_time_iso_8601"])
                if date.tzinfo is None:
                    date = date.replace(tzinfo=UTC)
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            if start is None or date < start:
                start = date
            if history.last is None or date > history.last:
                history.last = date
        if start is None:
            continue
        if history.first is None or start < history.first:
            history.first = start
        if history.latest_start is None or start > history.latest_start:
            history.prior_start, history.latest_start = history.latest_start, start
        elif history.prior_start is None or start > history.prior_start:
            history.prior_start = start
    return history


class ExistenceCheck:
    """Is the package on PyPI at all, and how old is it?"""

    def __init__(self, client: PyPIClient, now: datetime | None = None):
        self.client = client
        self.now = now or datetime.now(UTC)

    def run(self, package: str, history: ReleaseHistory | None = None) -> list[Finding]:
        """A missing name is the slopsquatting case: nobody has registered it yet."""
        data = self.client.get(package)
        if data is None:
            return [
                Finding(
                    "missing",
                    f"{package} does not exist on PyPI; verify the name before installing.",
                )
            ]
        first = (history or release_history(data)).first
        if first and 0 <= (self.now - first).days < 30:
            return [
                Finding(
                    "new_package",
                    f"First observed release was {(self.now - first).days} days ago.",
                )
            ]
        if first is None:
            return [
                Finding(
                    "unknown_age",
                    "No release upload dates are available; package age is unknown.",
                )
            ]
        return []


class MetadataCheck:
    """Release history and project links."""

    def __init__(
        self,
        client: PyPIClient,
        now: datetime | None = None,
        popular: set[str] | None = None,
    ):
        self.client = client
        self.now = now or datetime.now(UTC)
        self.popular = popular_packages() if popular is None else popular

    def run(self, package: str, history: ReleaseHistory | None = None) -> list[Finding]:
        """Returns nothing for a missing package; ExistenceCheck reports that."""
        data = self.client.get(package)
        if data is None:
            return []
        findings = []
        history = history or release_history(data)
        releases = history.count
        if releases < 3:
            findings.append(
                Finding(
                    "few_releases", f"Only {releases} releases with files are visible."
                )
            )
        if history.last and (self.now - history.last).days > 730:
            findings.append(
                Finding(
                    "stale",
                    f"Last upload was {(self.now - history.last).days} days ago.",
                )
            )
        if (
            history.prior_start
            and history.latest_start
            and (history.latest_start - history.prior_start).days > 730
            and 0 <= (self.now - history.latest_start).days < 90
        ):
            findings.append(
                Finding(
                    "release_gap",
                    "A recent upload followed over two years without uploads.",
                )
            )
        info = data["info"]
        urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
        valid_urls = []
        for url in urls:
            try:
                if (
                    isinstance(url, str)
                    and (parsed := urlparse(url)).scheme in ("http", "https")
                    and parsed.hostname
                ):
                    valid_urls.append(url)
            except ValueError:
                continue
        if not valid_urls:
            findings.append(
                Finding("missing_links", "No homepage or project link is listed.")
            )
        borrowed = claimed_popular_repo(package, valid_urls, self.popular)
        if borrowed:
            findings.append(
                Finding(
                    "repo_mismatch",
                    f"Lists the repository of popular package {borrowed}, "
                    "which is a different project; possible starjacking.",
                )
            )
        # No maintainer-count check: the JSON API doesn't list maintainer
        # accounts, and the author field is free text anyone can fill in.
        return findings
