"""Read .gitignore rules and the Git index as data.

Running ``git`` inside a folder under review is not safe: its configuration can name
commands to run. This implements the documented pattern format instead.
"""

from __future__ import annotations

import hashlib
import re
import struct
from functools import lru_cache

MAX_RULES = 5000


@lru_cache(maxsize=4096)
def _compile(pattern: str) -> re.Pattern[str]:
    """One pattern without its leading ``!`` or trailing ``/``, as a full match."""
    # A slash anywhere but the end ties the pattern to its .gitignore's folder.
    anchored = "/" in pattern
    pattern = pattern.removeprefix("/")
    out = [] if anchored else ["(?:.*/)?"]
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern[i:] == "**" and i and pattern[i - 1] == "/":
            out.append(".+")
            break
        if char == "*":
            while i < len(pattern) and pattern[i] == "*":
                i += 1
            out.append("[^/]*+" if i == len(pattern) else "[^/]*")
            continue
        if char == "?":
            out.append("[^/]")
        elif char == "[" and (end := pattern.find("]", i + 2)) != -1:
            body = pattern[i + 1 : end]
            negated = body[0] in "!^"
            body = re.sub(r"([\\\[\]&~|^])", r"\\\1", body[1:] if negated else body)
            out.append(f"(?!/)[{'^' if negated else ''}{body}]")
            i = end
        elif char == "\\" and i + 1 < len(pattern):
            i += 1
            out.append(re.escape(pattern[i]))
        else:
            out.append(re.escape(char))
        i += 1
    return re.compile("".join(out), re.DOTALL)


class IgnoreRules:
    """Rules from every .gitignore read so far. The last match in a folder wins."""

    def __init__(self) -> None:
        self._rules: dict[str, list[tuple[str, bool, bool]]] = {}
        self._count = 0

    def add(self, folder: str, text: str) -> None:
        rules = self._rules.setdefault(folder, [])
        for line in text.splitlines():
            # Trailing spaces are dropped unless a backslash protects them.
            stripped = line.rstrip(" ")
            if stripped.endswith("\\") and len(line) > len(stripped):
                stripped += " "
            if not stripped or stripped.startswith("#"):
                continue
            negated = stripped.startswith("!")
            pattern = stripped[1:] if negated else stripped
            only_folders = pattern.endswith("/")
            pattern = pattern.rstrip("/")
            if not pattern or len(pattern) > 1024:
                continue
            self._count += 1
            # Fewer rules means more files are audited, never fewer.
            if self._count <= MAX_RULES and pattern.count("*") <= 8:
                rules.append((pattern, negated, only_folders))

    def ignored(self, path: str, is_folder: bool) -> bool:
        """Is this path itself ignored? Callers check parent folders first."""
        folder = path
        while folder:
            folder = folder.rpartition("/")[0]
            relative = path[len(folder) + 1 :] if folder else path
            for pattern, negated, only_folders in reversed(self._rules.get(folder, [])):
                if only_folders and not is_folder:
                    continue
                try:
                    matched = _compile(pattern).fullmatch(relative)
                except re.error:
                    continue
                if matched:
                    return not negated
        return False


def tracked_files(data: bytes) -> set[str] | None:
    """Paths in a Git index (versions 2 to 4), or None if it cannot be read.

    A committed file is part of the project even when a rule would ignore it.
    """
    try:
        signature, version, count = struct.unpack_from(">4sII", data)
        if signature != b"DIRC" or version not in (2, 3, 4) or count > 1_000_000:
            return None
        # The checksum also tells SHA-1 repositories from SHA-256 ones.
        if hashlib.sha256(data[:-32]).digest() == data[-32:]:
            width = 32
        elif (
            hashlib.sha1(data[:-20], usedforsecurity=False).digest() == data[-20:]
            or data[-20:] == bytes(20)  # index.skipHash
        ):
            width = 20
        else:
            return None
        names: set[str] = set()
        previous = b""
        offset = 12
        for _ in range(count):
            flags = struct.unpack_from(">H", data, offset + 40 + width)[0]
            start = offset + 42 + width + (2 if version > 2 and flags & 0x4000 else 0)
            if version == 4:
                # Each name says how many bytes of the previous one to drop.
                strip = data[start] & 0x7F
                while data[start] & 0x80:
                    start += 1
                    strip = ((strip + 1) << 7) | (data[start] & 0x7F)
                start += 1
                end = data.index(b"\0", start)
                if strip > len(previous):
                    return None
                name = previous[: len(previous) - strip] + data[start:end]
                offset = end + 1
            else:
                end = data.index(b"\0", start)
                name = data[start:end]
                offset += (end - offset + 8) & ~7
            names.add(name.decode("utf-8", "surrogateescape"))
            previous = name
        return names
    except (struct.error, ValueError, IndexError):
        return None
