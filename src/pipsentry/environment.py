"""The Python environment a scan is for: this one, or another given with --target."""

from __future__ import annotations

import re
from dataclasses import dataclass

from packaging import tags
from packaging.markers import default_environment
from packaging.utils import InvalidWheelFilename, parse_wheel_filename

_TARGET = re.compile(r"(3)\.(\d{1,2})-([a-z0-9]+(?:[-_][a-z0-9]+)*)", re.IGNORECASE)
# The oldest glibc and musl that current wheels are built for, and the range pip tries.
_GLIBC_ALIASES = {17: "manylinux2014", 12: "manylinux2010", 5: "manylinux1"}
EXAMPLES = "3.12-linux-x86_64, 3.12-manylinux_2_28_aarch64, 3.13-win_amd64 or "
EXAMPLES += "3.13-macosx_14_0_arm64"


class TargetError(ValueError):
    """--target is not in a form we understand."""


def _linux(kind: str, minor: int, machine: str) -> list[str]:
    major = 2 if kind == "manylinux" else 1
    platforms = []
    for older in range(minor, 4 if kind == "manylinux" else -1, -1):
        platforms.append(f"{kind}_{major}_{older}_{machine}")
        if kind == "manylinux" and older in _GLIBC_ALIASES:
            platforms.append(f"{_GLIBC_ALIASES[older]}_{machine}")
    return [*platforms, f"linux_{machine}"]


def _platforms(text: str) -> tuple[list[str], dict[str, str]]:
    """Wheel platform tags from best to worst, and the markers they imply."""
    text = text.lower().replace("-", "_")
    linux = {"os_name": "posix", "sys_platform": "linux", "platform_system": "Linux"}
    if match := re.fullmatch(
        r"linux_(x86_64|aarch64|armv7l|ppc64le|s390x|riscv64)", text
    ):
        # glibc 2.28 is RHEL 8 and Debian 10, the oldest still widely deployed.
        return _linux("manylinux", 28, match[1]), linux | {"platform_machine": match[1]}
    if match := re.fullmatch(r"(manylinux_2|musllinux_1)_(\d{1,2})_(\w+)", text):
        kind = match[1].partition("_")[0]
        return _linux(kind, int(match[2]), match[3]), linux | {
            "platform_machine": match[3]
        }
    if text in ("win_amd64", "win_arm64", "win32"):
        machine = {"win_amd64": "AMD64", "win_arm64": "ARM64", "win32": "x86"}[text]
        return [text], {
            "os_name": "nt",
            "sys_platform": "win32",
            "platform_system": "Windows",
            "platform_machine": machine,
        }
    if match := re.fullmatch(r"macosx_(\d{2})_(\d{1,2})_(arm64|x86_64)", text):
        version = int(match[1]), int(match[2])
        return list(tags.mac_platforms(version, match[3])), {
            "os_name": "posix",
            "sys_platform": "darwin",
            "platform_system": "Darwin",
            "platform_machine": match[3],
        }
    raise TargetError


@dataclass(frozen=True)
class Environment:
    """Marker values and supported wheel tags, best first."""

    name: str
    python: str  # full version, compared with Requires-Python
    markers: dict[str, str]
    # None accepts every wheel.
    _ranks: dict[tags.Tag, int] | None

    @classmethod
    def current(cls) -> Environment:
        markers = dict(default_environment())
        # A development build such as 3.16.0a1+ is not a valid version by itself.
        python = markers["python_full_version"].rstrip("+")
        supported = list(tags.sys_tags())
        name = f"{markers['python_version']}-{supported[0].platform}"
        return cls(name, python, markers, {t: i for i, t in enumerate(supported)})

    @classmethod
    def parse(cls, text: str) -> Environment:
        """``PYTHON-PLATFORM``, for example ``3.12-manylinux_2_28_x86_64``."""
        match = _TARGET.fullmatch(text)
        if not match:
            raise TargetError(f"--target must look like {EXAMPLES}")
        version = int(match[1]), int(match[2])
        try:
            platforms, markers = _platforms(match[3])
        except TargetError:
            raise TargetError(f"Unknown platform. Try {EXAMPLES}") from None
        python = f"{version[0]}.{version[1]}"
        interpreter = f"cp{version[0]}{version[1]}"
        supported = [
            *tags.cpython_tags(version, platforms=platforms),
            *tags.compatible_tags(version, interpreter, platforms),
        ]
        markers = {
            **markers,
            "implementation_name": "cpython",
            "platform_python_implementation": "CPython",
            "platform_release": "",
            "platform_version": "",
            "python_version": python,
            # The newest patch release: a target names only the minor version.
            "python_full_version": f"{python}.99",
            "implementation_version": f"{python}.99",
            "extra": "",
        }
        ranks: dict[tags.Tag, int] = {}
        for tag in supported:
            ranks.setdefault(tag, len(ranks))
        return cls(f"{python}-{match[3].lower()}", f"{python}.99", markers, ranks)

    @classmethod
    def from_report(cls, markers: dict[str, str]) -> Environment:
        """The environment of a pip report. pip has already matched the wheel tags."""
        python = markers["python_full_version"].rstrip("+")
        platform = f"{markers.get('sys_platform', '')}-"
        platform += markers.get("platform_machine", "")
        name = f"{markers.get('python_version', python)}-{platform.strip('-')}"
        name = re.sub(r"[^\w.-]", "?", name).rstrip("-")
        return cls(name, python, {**markers, "extra": ""}, None)

    def wheel_rank(self, filename: str) -> int | None:
        """Position of the wheel's best tag, or None if pip would not install it."""
        try:
            *_, found = parse_wheel_filename(filename)
        except (InvalidWheelFilename, ValueError):
            return None
        if self._ranks is None:
            return 0
        return min((self._ranks[t] for t in found if t in self._ranks), default=None)
