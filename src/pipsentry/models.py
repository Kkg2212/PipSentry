"""The Finding record, and the interface every check implements."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Finding:
    """Something worth a look. Evidence, not proof that a package is malicious."""

    check: str
    reason: str
    file: str | None = None
    line: int | None = None
    snippet: str | None = None


class Check(Protocol):
    """Anything with a ``run(package)`` method can be added to the scan."""

    def run(self, package: str) -> list[Finding]: ...
