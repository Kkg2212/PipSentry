"""The parts of pip's requirements file format that decide what gets installed.

Follows pip/_internal/req/req_file.py: encoding, line joining, comments and options.
A difference here means pip installs something this scanner never saw.
"""

import codecs
import re
import shlex
from collections.abc import Iterator

_COMMENT = re.compile(r"(^|\s+)#.*$")
_CODING = re.compile(rb"coding[:=]\s*([-\w.]+)")
# UTF-32 LE starts with the UTF-16 LE mark, so it has to be tried first.
_MARKS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
)
# Option name -> takes a value. pip accepts any unambiguous prefix of a long name.
_LONG = {
    "--index-url": True,
    "--pypi-url": True,
    "--extra-index-url": True,
    "--no-index": False,
    "--constraint": True,
    "--requirement": True,
    "--editable": True,
    "--find-links": True,
    "--no-binary": True,
    "--only-binary": True,
    "--prefer-binary": False,
    "--require-hashes": False,
    "--no-require-hashes": False,
    "--pre": False,
    "--all-releases": True,
    "--only-final": True,
    "--trusted-host": True,
    "--use-feature": True,
    "--hash": True,
    "--config-settings": True,
    "--config-setting": True,
}
_SHORT = {
    "-i": "--index-url",
    "-c": "--constraint",
    "-r": "--requirement",
    "-e": "--editable",
    "-f": "--find-links",
    "-C": "--config-settings",
}


class OptionError(ValueError):
    """An option pip would reject, or one this scanner doesn't know."""


def decode(data: bytes) -> str:
    """Decode like pip: a byte order mark, then a PEP 263 comment, then UTF-8.

    pip finally falls back to the locale. That depends on the machine, so it is an
    error here and the file is reported instead of guessed at.
    """
    for mark, encoding in _MARKS:
        if data.startswith(mark):
            return data[len(mark) :].decode(encoding)
    for line in data.split(b"\n")[:2]:
        if line[:1] == b"#" and (match := _CODING.search(line)):
            try:
                return data.decode(match[1].decode("ascii"))
            except LookupError:
                raise ValueError("unknown file encoding") from None
    return data.decode("utf-8")


def logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Join continued lines, drop comments, and keep the first line's number.

    A comment is never continued, so ``# note \\`` doesn't swallow the next line.
    """
    pending: list[str] = []
    start = 0
    for number, line in enumerate(text.splitlines(), 1):
        comment = _COMMENT.match(line)
        if line.endswith("\\") and not comment:
            if not pending:
                start = number
            pending.append(line.strip("\\"))
            continue
        if comment:
            line = " " + line  # Keep it recognisable once joined.
        if pending:
            number, line = start, "".join([*pending, line])
            pending = []
        if line := _COMMENT.sub("", line).strip():
            yield number, line
    if pending and (line := _COMMENT.sub("", "".join(pending)).strip()):
        yield start, line


def _long_option(name: str) -> str:
    if name in _LONG:
        return name
    matches = [option for option in _LONG if option.startswith(name)]
    if len(matches) != 1 or len(name) < 3:
        raise OptionError
    return matches[0]


def split_line(line: str) -> tuple[str, list[tuple[str, str]]]:
    """Separate the requirement from its options, reading every option."""
    match = re.search(r"(?:^|\s)-", line)
    if not match:
        return line, []
    argument, rest = line[: match.start()].strip(), line[match.start() :]
    try:
        tokens = shlex.split(rest)
    except ValueError:
        raise OptionError from None
    options = []
    position = 0
    while position < len(tokens):
        token = tokens[position]
        position += 1
        if token.startswith("--"):
            name, equals, value = token.partition("=")
            name = _long_option(name)
            if not _LONG[name]:
                if equals:
                    raise OptionError
                options.append((name, ""))
                continue
            attached = bool(equals)
        elif token[:2] in _SHORT:
            name, value = _SHORT[token[:2]], token[2:]
            attached = bool(value)
        else:
            raise OptionError
        if not attached:
            if position >= len(tokens):
                options.append((name, ""))
                break
            value = tokens[position]
            position += 1
        options.append((name, value))
    return argument, options


def normalized_marker(marker: object) -> str:
    """One spelling for a marker, so quoting or spacing alone is not a change."""
    from packaging.markers import InvalidMarker, Marker

    if marker in (None, ""):
        return ""
    if not isinstance(marker, str) or len(marker) > 4096:
        raise ValueError("invalid marker")
    try:
        return str(Marker(marker))
    except (InvalidMarker, RecursionError):
        raise ValueError("invalid marker") from None
