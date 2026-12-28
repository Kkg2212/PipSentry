"""Read pickles as data. A pickle names every function it calls when it is loaded.

``pickletools.genops`` only decodes opcodes: nothing is imported or called. Models
saved by PyTorch are zip files that hold ``data.pkl``, older ones are a few pickles in
a row, and NumPy's ``.npy`` files hold a pickle after their header when they store
objects. Data pickles name classes such as ``collections.OrderedDict`` or
``torch._utils._rebuild_tensor_v2``. A pickle that names ``exec`` or ``os.system``
runs a command as soon as someone loads it, and data never needs that.
"""

from __future__ import annotations

import io
import pickletools
import zipfile
from collections.abc import Iterator

from pipsentry.models import Finding
from pipsentry.static_analysis.patterns import support_file

UNSAFE_PICKLE = "unsafe_pickle"
# Files that often hold a pickle. The content decides: a magic number must match.
PICKLE_SUFFIXES = (
    *(".pkl", ".pickle", ".pck", ".pcl", ".pt", ".pth", ".bin", ".ckpt"),
    *(".joblib", ".sav", ".npy", ".npz", ".model", ".mar"),
)
MAX_PICKLE = 32 * 1024 * 1024
MAX_OPS = 2_000_000
MAX_INNER = 64
# Legacy PyTorch files are up to five pickles in a row.
MAX_PICKLES = 5

_ANY = frozenset(
    {
        *("subprocess", "pty", "commands", "popen2", "runpy", "webbrowser"),
        *("socket", "ctypes", "code", "codeop", "importlib", "pip", "marshal"),
        *("urllib", "urllib2", "urllib.request", "http.client", "httplib"),
        *("requests", "httpx", "aiohttp", "ftplib", "smtplib", "telnetlib"),
        *("asyncio.subprocess", "multiprocessing.popen_fork", "_posixsubprocess"),
    }
)
_OS = frozenset(
    {
        *("system", "popen", "popen2", "popen3", "popen4", "startfile", "fork"),
        *("execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp"),
        *("execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv"),
        *("spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp"),
        *("kill", "remove", "unlink", "rmdir", "removedirs", "putenv", "chmod"),
    }
)
_CALLS = {
    "builtins": frozenset(
        {"eval", "exec", "execfile", "compile", "__import__", "open", "breakpoint"}
        | {"apply", "globals", "locals"}
    ),
    "os": _OS,
    "posix": _OS,
    "nt": _OS,
    "shutil": frozenset({"rmtree", "move", "copyfile", "copytree"}),
    "pickle": frozenset({"loads", "load"}),
    "_pickle": frozenset({"loads", "load"}),
    "dill": frozenset({"loads", "load"}),
    "timeit": frozenset({"timeit", "repeat"}),
    "cProfile": frozenset({"run", "runctx"}),
    "profile": frozenset({"run", "runctx"}),
    "pdb": frozenset({"run", "runeval", "runcall"}),
    "asyncio": frozenset({"create_subprocess_shell", "create_subprocess_exec"}),
    "numpy.testing._private.utils": frozenset({"runstring"}),
}
_STRINGS = frozenset(
    {
        *("STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE"),
        *("SHORT_BINUNICODE", "BINUNICODE8"),
    }
)
_PUTS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_GETS = frozenset({"GET", "BINGET", "LONG_BINGET"})


def unsafe(module: str, name: str) -> bool:
    """True if loading a pickle that names ``module.name`` runs a command or code."""
    module = {"__builtin__": "builtins", "__builtins__": "builtins"}.get(module, module)
    root = module.partition(".")[0]
    if module in _ANY or root in _ANY:
        return True
    return name.partition(".")[0] in _CALLS.get(module, ())


def _globals(stream: io.BytesIO) -> Iterator[tuple[str, str]]:
    """Each module and name one pickle refers to, until its STOP opcode.

    STACK_GLOBAL takes its two names from the stack. They are almost always pushed
    just before it, or fetched from the memo, so only those are followed.
    """
    stack: list[str | None] = []
    memo: dict[int, str | None] = {}
    count = 0
    for count, (opcode, argument, _) in enumerate(pickletools.genops(stream), 1):
        if count > MAX_OPS:
            return
        kind = opcode.name
        if kind in ("GLOBAL", "INST"):
            module, _, name = str(argument).partition(" ")
            yield module, name
            stack = [None]
        elif kind == "STACK_GLOBAL":
            if len(stack) >= 2 and None not in stack[-2:]:
                yield str(stack[-2]), str(stack[-1])
            stack = [None]
        elif kind in _STRINGS:
            text = (
                argument.decode("latin-1") if isinstance(argument, bytes) else argument
            )
            stack = [*stack[-3:], str(text)]
        elif kind in _PUTS:
            memo[int(argument)] = stack[-1] if stack else None
        elif kind == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack else None
        elif kind in _GETS:
            stack = [*stack[-3:], memo.get(int(argument))]
        elif kind not in ("PROTO", "FRAME"):
            stack = [None]
        if kind == "STOP":
            return


def calls(data: bytes) -> list[str]:
    """The unsafe functions named by the pickles in ``data``, in order."""
    found: list[str] = []
    stream = io.BytesIO(data)
    for _ in range(MAX_PICKLES):
        start = stream.tell()
        if start >= len(data):
            break
        try:
            for module, name in _globals(stream):
                if unsafe(module, name) and f"{module}.{name}" not in found:
                    found.append(f"{module}.{name}")
        except (ValueError, EOFError, KeyError, IndexError, OverflowError, TypeError):
            break  # Not a pickle, or damaged past this point.
        if stream.tell() <= start:
            break
    return found


def _npy_pickle(data: bytes) -> bytes:
    """The pickle after an .npy header, when the array holds Python objects."""
    if not data.startswith(b"\x93NUMPY") or len(data) < 10:
        return b""
    major = data[6]
    size = int.from_bytes(data[8:10] if major == 1 else data[8:12], "little")
    start = (10 if major == 1 else 12) + size
    header = data[: min(start, 4096)]
    return data[start:] if b"'|O'" in header or b"'O'" in header else b""


def _looks_pickled(data: bytes) -> bool:
    """Protocol 2 and later start with PROTO. Older ones start with a mark or GLOBAL."""
    return (
        data[:1] == b"\x80" and data[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")
    ) or (data[:1] in (b"(", b"c", b"]", b"}") and data[1:2] not in (b"", b" "))


_TEXT_PICKLES = (".pkl", ".pickle", ".pck", ".pcl")


def looks_pickled(head: bytes, name: str) -> bool:
    """From its first bytes: a zip, an .npy file or a pickle, so worth reading."""
    if head.startswith((b"PK\x03\x04", b"\x93NUMPY")):
        return True
    return _looks_pickled(head) and (
        head[:1] == b"\x80" or name.lower().endswith(_TEXT_PICKLES)
    )


def payloads(data: bytes, name: str) -> Iterator[tuple[str, bytes]]:
    """(label, pickle bytes) for each pickle stored in one file."""
    lowered = name.lower()
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                inner = [
                    e
                    for e in archive.infolist()
                    if e.filename.lower().endswith((".pkl", ".pickle", ".npy"))
                    and e.file_size <= MAX_PICKLE
                ][:MAX_INNER]
                budget = MAX_PICKLE
                for entry in inner:
                    budget -= entry.file_size
                    if budget < 0:
                        break
                    content = archive.read(entry)
                    if entry.filename.lower().endswith(".npy"):
                        content = _npy_pickle(content)
                    if content:
                        yield f"{name}:{entry.filename}", content
        except (
            zipfile.BadZipFile,
            OSError,
            ValueError,
            EOFError,
            RuntimeError,  # encrypted entry
            NotImplementedError,  # compression method
        ):
            return
    elif data.startswith(b"\x93NUMPY"):
        content = _npy_pickle(data)
        if content:
            yield name, content
    elif looks_pickled(data[:16], lowered):
        yield name, data


def pickle_findings(data: bytes, name: str, path: str) -> Iterator[Finding]:
    """One finding for a file whose pickles run a command or code when loaded.

    Tests and examples hold such files on purpose, to check that loading is refused,
    so there it is only noted.
    """
    for label, content in payloads(data, name):
        found = calls(content)
        if not found:
            continue
        shown = ", ".join(found[:3]) + (" and others" if len(found) > 3 else "")
        yield Finding(
            UNSAFE_PICKLE,
            f"Loading this pickle calls {shown[:200]}, which runs a command or code",
            label,
            severity="low" if support_file(path) else "high",
        )
        return
