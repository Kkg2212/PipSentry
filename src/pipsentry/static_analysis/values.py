"""What the flow analysis knows about a value, and arithmetic on known constants.

Only a fixed list of side-effect-free operations on built-in constants is ever
computed, with limits checked before the work is done. Code from the scanned package
is never called.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import codecs
import lzma
import operator
import posixpath
import re
import zlib
from collections.abc import Callable, Iterable

MAX_TEXT = 1024 * 1024
MAX_SYMBOL = 2000
MAX_ALTERNATIVES = 6
MAX_BITS = 4096
NOTHING = object()  # No constant is known. None is a constant.
Taints = dict[str, str]  # kind -> where it came from


def words(text: str) -> frozenset[str]:
    return frozenset(text.split())


class Value:
    """``const`` is an exact value, ``sym`` is text with unknown parts in ‹›,
    ``ref`` is a function, object, container or external name, and ``alts`` lists
    the possibilities after branches."""

    __slots__ = ("alts", "const", "ref", "sym", "taints")

    def __init__(
        self,
        const: object = NOTHING,
        *,
        sym: str = "",
        ref: object = None,
        taints: Taints | None = None,
        alts: tuple[Value, ...] = (),
    ):
        self.const, self.ref, self.alts = const, ref, alts
        self.sym = sym if len(sym) <= MAX_SYMBOL else ""
        self.taints = taints or {}

    @property
    def known(self) -> bool:
        return self.const is not NOTHING

    def tainted(self, taints: Taints) -> Value:
        if not taints or taints.keys() <= self.taints.keys():
            return self
        return Value(
            self.const,
            sym=self.sym,
            ref=self.ref,
            taints={**taints, **self.taints},
            alts=self.alts,
        )


class Seq:
    """A list, tuple, set or generator. ``exact`` if every element is present."""

    __slots__ = ("exact", "items")

    def __init__(self, items: Iterable[Value] = (), exact: bool = True):
        self.items, self.exact = list(items), exact


class Map:
    """A dict: values under known keys, and values whose key is unknown."""

    __slots__ = ("pairs", "rest")

    def __init__(self, pairs: dict | None = None, rest: list[Value] | None = None):
        self.pairs, self.rest = pairs or {}, rest or []

    def values(self) -> list[Value]:
        return [*self.pairs.values(), *self.rest]


def each(value: Value) -> tuple[Value, ...]:
    return value.alts or (value,)


def join(values: Iterable[Value]) -> Value:
    """One value that stands for any of these."""
    found: list[Value] = []
    taints: Taints = {}
    for value in values:
        taints = {**value.taints, **taints}
        for option in each(value):
            if len(found) < MAX_ALTERNATIVES and not any(
                option is other or _same(option, other) for other in found
            ):
                found.append(option)
    if not found:
        return Value(None)
    if len(found) == 1:
        return found[0].tainted(taints)
    return Value(alts=tuple(found), taints=taints)


def _same(a: Value, b: Value) -> bool:
    if a.known and b.known:
        return type(a.const) is type(b.const) and a.const == b.const
    return not a.known and not b.known and a.ref is b.ref and a.sym == b.sym


def text(value: Value) -> str:
    """The text of a value, with ‹…› where it is not known. "" if nothing is known."""
    if value.known and value.const is None:
        return ""  # Not a path, a name or a command.
    if value.known:
        if isinstance(value.const, bytes):
            return value.const.decode("latin-1")
        return value.const if isinstance(value.const, str) else str(value.const)
    if value.sym:
        return value.sym
    if isinstance(value.ref, str):
        return hole(value.ref)
    return next((found for v in value.alts if (found := text(v))), "")


def hole(name: str) -> str:
    return "‹" + name.replace("‹", "").replace("›", "")[:100] + "›"


HOLE = re.compile("‹[^›]*›")


class Unfoldable(Exception):
    """The result is unknown, too large, or an error at run time."""


def _size(value: object) -> int:
    return len(value) if isinstance(value, (str, bytes)) else 1


def checked(value: object) -> object:
    if isinstance(value, bytearray):
        value = bytes(value)
    if isinstance(value, bool) or value is None or isinstance(value, float):
        return value
    if isinstance(value, int) and value.bit_length() <= MAX_BITS:
        return value
    if isinstance(value, (str, bytes)) and len(value) <= MAX_TEXT:
        return value
    raise Unfoldable


_OPERATORS = {
    "Add": operator.add,
    "Sub": operator.sub,
    "BitXor": operator.xor,
    "BitAnd": operator.and_,
    "BitOr": operator.or_,
    "Mod": operator.mod,
    "FloorDiv": operator.floordiv,
    "RShift": operator.rshift,
    "LShift": operator.lshift,
    "Mult": operator.mul,
    "Pow": operator.pow,
    "Div": operator.truediv,
}
# ``%1000000d`` and ``{:>1000000}`` ask for a huge result.
_WIDE = re.compile(rb"\d{4}|\*")


def _format_ok(template: str | bytes) -> bool:
    raw = (
        template if isinstance(template, bytes) else template.encode("utf-8", "replace")
    )
    return not _WIDE.search(raw)


def binary(op: str, left: object, right: object) -> object:
    """``left op right`` for two constants."""
    if op == "Mult":
        if isinstance(left, (str, bytes)) or isinstance(right, (str, bytes)):
            count = right if isinstance(right, int) else left
            if (
                not isinstance(count, int)
                or count * max(_size(left), _size(right)) > MAX_TEXT
            ):
                raise Unfoldable
    elif op in ("Pow", "LShift"):
        if not (
            isinstance(left, int)
            and isinstance(right, int)
            and 0 <= right <= MAX_BITS
            and max(1, left.bit_length()) * (right if op == "Pow" else 1) <= MAX_BITS
        ):
            raise Unfoldable
    elif op == "Mod" and isinstance(left, (str, bytes)) and not _format_ok(left):
        raise Unfoldable
    try:
        return checked(_OPERATORS[op](left, right))
    except (ArithmeticError, KeyError, TypeError, ValueError) as exc:
        raise Unfoldable from exc


def _inflate(data: bytes, wbits: int = zlib.MAX_WBITS) -> bytes:
    engine = zlib.decompressobj(wbits)
    result = engine.decompress(data, MAX_TEXT)
    if engine.unconsumed_tail:
        raise Unfoldable
    return result


def _expand(engine, data: bytes) -> bytes:
    result = engine.decompress(data, MAX_TEXT)
    if not engine.eof:
        raise Unfoldable
    return result


def _codec(data, encoding: object = "utf-8", errors: object = "strict"):
    name = str(encoding).lower().replace("-", "").replace("_", "")
    if name in ("rot13", "rot_13") and isinstance(data, str):
        return codecs.decode(data, "rot13")
    if name in ("hex", "hexcodec"):
        return binascii.unhexlify(data)
    if name in ("base64", "base64codec"):
        return binascii.a2b_base64(data)
    if name in ("zlib", "zip", "zlibcodec"):
        return _inflate(data)
    if name in _ENCODINGS and isinstance(data, bytes):
        return data.decode(_ENCODINGS[name], "replace")
    raise Unfoldable


_ENCODINGS = {
    "utf8": "utf-8",
    "ascii": "ascii",
    "latin1": "latin-1",
    "iso88591": "latin-1",
    "utf16": "utf-16",
    "utf16le": "utf-16-le",
    "unicodeescape": "unicode_escape",
}
DECODERS: dict[str, Callable] = {
    "base64.b64decode": lambda d, alt=None, *_: base64.b64decode(d, alt),
    "base64.standard_b64decode": base64.standard_b64decode,
    "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
    "base64.b32decode": lambda d, *_: base64.b32decode(d),
    "base64.b16decode": lambda d, *_: base64.b16decode(d, casefold=True),
    "base64.b85decode": base64.b85decode,
    "base64.a85decode": lambda d, *_: base64.a85decode(d),
    "base64.decodebytes": base64.decodebytes,
    "binascii.unhexlify": lambda d, *_: binascii.unhexlify(d),
    "binascii.a2b_hex": lambda d, *_: binascii.unhexlify(d),
    "binascii.a2b_base64": lambda d, *_: binascii.a2b_base64(d),
    "bytes.fromhex": lambda d: bytes.fromhex(d),
    "bytearray.fromhex": lambda d: bytes.fromhex(d),
    "codecs.decode": _codec,
    "zlib.decompress": lambda d, *_: _inflate(d, zlib.MAX_WBITS | 32),
    "gzip.decompress": lambda d, *_: _inflate(d, zlib.MAX_WBITS | 32),
    "bz2.decompress": lambda d, *_: _expand(bz2.BZ2Decompressor(), d),
    "lzma.decompress": lambda d, *_: _expand(
        lzma.LZMADecompressor(memlimit=64 * 1024 * 1024), d
    ),
}
_PATHS = {
    "join": posixpath.join,
    "dirname": posixpath.dirname,
    "basename": posixpath.basename,
    "normpath": posixpath.normpath,
    # The package folder stands in for the current one, so these change nothing.
    "abspath": posixpath.normpath,
    "realpath": posixpath.normpath,
    "expanduser": lambda p: p,
    "expandvars": lambda p: p,
    "normcase": lambda p: p,
}
_FUNCTIONS: dict[str, Callable] = {
    "chr": chr,
    "ord": ord,
    "len": len,
    "hex": hex,
    "abs": abs,
    "bool": bool,
    "float": float,
    "int": int,
    "repr": repr,
}


def _guard_sizes(arguments: Iterable[object]) -> None:
    if sum(map(_size, arguments)) > MAX_TEXT:
        raise Unfoldable


_ERRORS = (
    ArithmeticError,
    AttributeError,
    EOFError,
    LookupError,
    MemoryError,
    OSError,
    TypeError,
    ValueError,
    lzma.LZMAError,
    zlib.error,
)


def decode(name: str, arguments: list[object]) -> object:
    """Decode a constant with one of ``DECODERS``."""
    _guard_sizes(arguments)
    try:
        return checked(DECODERS[name](*arguments[:3]))
    except _ERRORS as exc:
        raise Unfoldable from exc


def function(name: str, arguments: list[object]) -> object:
    _guard_sizes(arguments)
    try:
        if name in ("str", "bytes", "bytearray"):
            return _construct(name, arguments)
        return checked(_FUNCTIONS[name](*arguments))
    except _ERRORS as exc:
        raise Unfoldable from exc


def _construct(name: str, arguments: list[object]) -> object:
    if not arguments:
        return "" if name == "str" else b""
    first, *rest = arguments
    if name == "str":
        return checked(_codec(first, *rest) if rest else str(first))
    if isinstance(first, str):
        if rest and str(rest[0]).lower().replace("-", "") not in _ENCODINGS:
            raise Unfoldable
        return checked(first.encode("utf-8", "replace"))
    if isinstance(first, int) and first > MAX_TEXT:
        raise Unfoldable
    return checked(bytes(first))


def path_function(name: str, parts: list[str]) -> str:
    """``os.path`` functions, applied to text that may have unknown parts."""
    try:
        return _PATHS[name](*(part.replace("\\", "/") for part in parts))[:MAX_TEXT]
    except (KeyError, TypeError, ValueError) as exc:
        raise Unfoldable from exc


_METHODS = words(
    """
    decode encode replace strip lstrip rstrip lower upper title swapcase
    capitalize casefold startswith endswith removeprefix removesuffix hex zfill
    find index count isdigit isalpha
    """
)
SPLITTERS = frozenset({"split", "rsplit", "splitlines", "partition", "rpartition"})


def method(receiver: object, name: str, arguments: list[object]) -> object:
    """A harmless method of a constant ``str``, ``bytes`` or ``int``."""
    _guard_sizes([receiver, *arguments])
    if not isinstance(receiver, (str, bytes)):
        if isinstance(receiver, int) and name == "to_bytes":
            size, *order = arguments or [1]
            if isinstance(size, int) and 0 <= size <= MAX_BITS:
                try:
                    return receiver.to_bytes(size, *order)
                except _ERRORS as exc:
                    raise Unfoldable from exc
        raise Unfoldable
    if name == "decode" or name == "encode":
        if name == "decode" and isinstance(receiver, bytes):
            try:
                return checked(_codec(receiver, *(arguments or ["utf-8"])))
            except _ERRORS as exc:
                raise Unfoldable from exc
        if name == "encode" and isinstance(receiver, str):
            return checked(receiver.encode("utf-8", "replace"))
        raise Unfoldable
    if name not in _METHODS:
        raise Unfoldable
    if (
        name == "replace"
        and len(arguments) >= 2
        and (len(receiver) + 1) * max(1, _size(arguments[1])) > MAX_TEXT
    ):
        raise Unfoldable
    if name == "zfill" and not (arguments and 0 <= _whole(arguments[0]) <= MAX_BITS):
        raise Unfoldable
    try:
        return checked(getattr(receiver, name)(*arguments))
    except _ERRORS as exc:
        raise Unfoldable from exc


def _whole(value: object) -> int:
    return value if isinstance(value, int) else -1


def split(receiver: object, name: str, arguments: list[object]) -> list[object]:
    if not isinstance(receiver, (str, bytes)):
        raise Unfoldable
    try:
        found = list(getattr(receiver, name)(*arguments))
    except _ERRORS as exc:
        raise Unfoldable from exc
    if len(found) > 20_000:
        raise Unfoldable
    return found


_FIELD = re.compile(r"\{(\w*)(?:![rsa])?(?::[^{}]{0,8})?\}")


def format_text(template: str, positional: list[str], named: dict[str, str]) -> str:
    """``str.format`` with the text of each argument, or a hole."""
    if len(template) > MAX_TEXT:
        raise Unfoldable
    position = iter(range(len(positional) + 1))

    def fill(match: re.Match) -> str:
        key = match[1] or str(next(position, len(positional)))
        if key.isdigit() and int(key) < len(positional):
            return positional[int(key)]
        return named.get(key) or hole(key)

    result = _FIELD.sub(fill, template.replace("{{", "\0").replace("}}", "\1"))
    return result.replace("\0", "{").replace("\1", "}")[: MAX_TEXT + 1]
