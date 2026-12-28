"""Read source as data. Do not import modules from the scanned package."""

import ast
import io
import re
import sys
import tokenize
import warnings
from collections.abc import Iterator
from dataclasses import replace
from itertools import islice
from pathlib import PurePosixPath

from pipsentry.models import Finding

# Each signal name is a scoring category (see scoring.WEIGHTS).
INSTALL_HOOK = "install_hook"
CREDENTIALS = "credential_access"
DYNAMIC_EXEC = "dynamic_exec"
ENCODED = "encoded_payload"
ENVIRONMENT = "env_access"
OBFUSCATION = "obfuscation"
REMOTE_EXEC = "remote_execution"
IMPORT_EXEC = "import_execution"
BUILD_COMMAND = "build_command"
SHELL_DOWNLOAD = "shell_download"
ENV_TRANSFER = "environment_transfer"
CREDENTIALS_TRANSFER = "credential_transfer"
HOST_TRANSFER = "host_transfer"
DECODED_EXEC = "decoded_execution"
DROPPED_EXEC = "dropped_execution"
STARTUP_EXEC = "startup_execution"
PERSISTENCE = "persistence"
REVERSE_SHELL = "reverse_shell"
DYNAMIC_TARGET = "dynamic_target"
HIDDEN_ENDPOINT = "hidden_endpoint"
EXFIL_ENDPOINT = "exfil_endpoint"
ENCRYPTED = "encrypted_code"

# What a file does when the package is built, imported or Python starts.
INSTALL_ROLE = "install"  # setup.py and other build hooks pip runs
BACKEND_ROLE = "backend"  # an in-tree PEP 517 backend, imported to run the build
STARTUP_ROLE = "startup"  # sitecustomize.py and usercustomize.py in site-packages
PTH_ROLE = "pth"  # an executable line of a .pth file
MODULE_ROLE = "module"
SCRIPT_ROLE = "script"  # an installed command, run when someone types its name
DATA_ROLE = "data"  # never run by Python, such as a .pth file inside a package
# Build scripts at the top of a source archive that run without being imported.
# pdm-backend runs pdm_build.py whenever it exists; others are declared in
# pyproject.toml and passed in by the archive reader.
INSTALL_SCRIPTS = frozenset({"setup.py", "pdm_build.py"})
STARTUP_MODULES = frozenset({"sitecustomize.py", "usercustomize.py"})

NETWORK_PREFIXES = (
    "requests.",
    "urllib.request.",
    "urllib3.",
    "http.client.",
    "httpx.",
    "aiohttp.",
)
# Calls that reach the network or start processes. In setup.py they run at install time.
INSTALL_CALL_PREFIXES = (
    "subprocess.",
    "socket.",
    *NETWORK_PREFIXES,
    "ftplib.",
    "smtplib.",
    "os.exec",
    "os.spawn",
)
INSTALL_CALLS = {"os.system", "os.popen", "os.startfile", "pty.spawn"}
# Calls that start a program, as opposed to helpers such as subprocess.list2cmdline.
PROCESS_CALLS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "os.posix_spawn",
    "os.posix_spawnp",
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
    *INSTALL_CALLS,
}
PROCESS_PREFIXES = ("os.exec", "os.spawn")
# Calls that send or fetch data, as opposed to building a client or a URL.
_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "request")
TRANSFER_CALLS = {
    *(f"{module}.{verb}" for module in ("requests", "requests.api") for verb in _VERBS),
    *(f"httpx.{verb}" for verb in (*_VERBS, "stream")),
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib3.request",
    "aiohttp.request",
    "socket.create_connection",
    "socket.gethostbyname",
    "socket.gethostbyname_ex",
    "socket.getaddrinfo",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
    "telnetlib.Telnet",
}
# Client objects whose methods transfer data: requests.Session().post(...).
CLIENTS = {
    "requests.Session",
    "requests.session",
    "requests.sessions.Session",
    "httpx.Client",
    "httpx.AsyncClient",
    "urllib3.PoolManager",
    "urllib3.ProxyManager",
    "urllib3.HTTPConnectionPool",
    "urllib3.HTTPSConnectionPool",
    "aiohttp.ClientSession",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
    "socket.socket",
    "socket.create_connection",
}
TRANSFER_METHODS = {
    *_VERBS,
    "stream",
    "send",
    "urlopen",
    "connect",
    "sendall",
    "sendto",
    "sendmail",
    "send_message",
    "storbinary",
    "storlines",
    "endheaders",
}
EXEC_CALLS = {"exec", "eval", "compile"}
# Calls that return a module or attribute chosen by a string, a common way to hide
# ``os.system`` from simple pattern matching.
DYNAMIC_IMPORTS = {"__import__", "importlib.import_module"}
ENV_CALLS = {"os.getenv", "os.getenvb"}
DECODE_CALLS = {
    "bytes.fromhex",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "binascii.a2b_hex",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "marshal.loads",
}
# Public names that ``from module import *`` brings in and that a check looks for.
STAR_EXPORTS = {
    "os": {
        "system",
        "popen",
        "startfile",
        "getenv",
        "getenvb",
        "environ",
        "posix_spawn",
        "posix_spawnp",
        *(f"exec{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
        *(f"spawn{s}" for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")),
    },
    "subprocess": {
        "run",
        "call",
        "check_call",
        "check_output",
        "Popen",
        "getoutput",
        "getstatusoutput",
    },
    "socket": {"socket", "create_connection", "gethostbyname", "getaddrinfo"},
    "urllib.request": {"urlopen", "urlretrieve"},
    "requests": set(_VERBS) | {"Session", "session"},
    "base64": {
        "b64decode",
        "b32decode",
        "b16decode",
        "b85decode",
        "a85decode",
        "decodebytes",
        "standard_b64decode",
        "urlsafe_b64decode",
    },
    "binascii": {"unhexlify", "a2b_base64", "a2b_hex"},
    "codecs": {"decode"},
    "zlib": {"decompress"},
    "gzip": {"decompress"},
    "bz2": {"decompress"},
    "lzma": {"decompress"},
    "marshal": {"loads"},
    "pty": {"spawn"},
}
# Path components that name credential stores (compared as whole components, so
# os.path.join(home, ".ssh", "id_rsa") matches as well as "~/.ssh/id_rsa").
# .netrc and .pypirc are left out: HTTP clients and upload tools read them
# legitimately (requests reads .netrc for credentials).
CREDENTIAL_PARTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".git-credentials",
    "id_rsa",
    "id_ed25519",
}
# Multi-word browser and wallet stores and persistence (startup) locations.
SENSITIVE_SUBSTRINGS = (
    "login data",
    "local storage/leveldb",
    "wallet.dat",
    ".config/autostart",
    "start menu/programs/startup",
    "library/launchagents",
    "currentversion/run",
    # Cron locations, not the bare word: mypy maps "crontab" to a stub package.
    "/etc/cron",
    "/var/spool/cron",
)
# Shell commands that fetch a script and run it in one step.
_SHELL_WORDS = ("curl", "wget", "iex", "invoke-expression", "powershell", "mshta")
SHELL_DOWNLOAD_COMMAND = re.compile(
    r"\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|k|z)?sh\b"
    r"|\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*python[0-9.]*\b"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,300}"
    r"(?:downloadstring|invoke-webrequest|net\.webclient)"
    r"|(?:downloadstring|invoke-webrequest)[^\n]{0,300}\|\s*(?:iex|invoke-expression)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,200}\s-(?:e|ec|en|enc|encodedcommand)\s+"
    r"[a-z0-9+/=]{16,}"
    r"|\bmshta(?:\.exe)?\s+https?:",
    re.IGNORECASE,
)
# JavaScript that decodes a string and runs it.
SCRIPT_DECODE = re.compile(
    r"\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(", re.IGNORECASE
)


# Services whose only use in a package is to collect what is sent to them. A webhook
# counts only with its identifier and token, not as a template to fill in.
_CATCHERS = re.compile(
    r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{15,}/[\w-]{30,}"
    r"|api\.telegram\.org/bot\d{6,}:[\w-]{30,}"
    r"|hooks\.slack\.com/services/T\w{8,}/B\w{8,}/\w{20,}"
    r"|\b(?:webhook\.site/[0-9a-f-]{30,}|[\w-]+\.(?:m\.)?pipedream\.net"
    r"|[\w-]+\.(?:oast\.(?:fun|live|me|online|pro|site)|oastify\.com|interact\.sh"
    r"|burpcollaborator\.net|requestcatcher\.com|canarytokens\.com|dnslog\.cn"
    r"|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com))\b",
    re.IGNORECASE,
)
# "T00000000/B00000000/XXXXXXXX…" is how manuals write one.
_EXAMPLE_TOKEN = re.compile(r"/(?:([xX0*.])\1{7,}|T0{8,}/B0{8,})")


_CATCHER_WORDS = (
    *("webhook", "api.telegram", "hooks.slack", "pipedream", ".oast", "interact.sh"),
    *(
        "burpcollab",
        "requestcatcher",
        "canarytokens",
        "dnslog",
        "ngrok",
        "trycloudflare",
    ),
)


def catches_data(text: str) -> bool:
    if len(text) > 20_000:
        return False
    lowered = text.lower()
    return any(word in lowered for word in _CATCHER_WORDS) and bool(
        _CATCHERS.search(_EXAMPLE_TOKEN.sub("/", text))
    )


def script_findings(
    content: bytes, filename: str, installed: bool = False
) -> Iterator[Finding]:
    """Download-and-run or decode-and-run lines in shell, JavaScript or PowerShell."""
    utf16 = content.startswith((b"\xff\xfe", b"\xfe\xff"))
    text = content.decode("utf-16" if utf16 else "utf-8", "replace")
    lowered = text.lower()
    if not any(word in lowered for word in (*_SHELL_WORDS, "atob", "buffer.from")):
        return
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "::", "rem ", "REM ")):
            continue
        # Minified files hold everything on one line.
        for start in range(0, len(line), 100_000):
            part = line[start : start + 100_400]
            if SHELL_DOWNLOAD_COMMAND.search(part) or SCRIPT_DECODE.search(part):
                yield Finding(
                    REMOTE_EXEC if installed else SHELL_DOWNLOAD,
                    "Installed command downloads or decodes code and runs it"
                    if installed
                    else "Bundled script downloads or decodes code and runs it",
                    filename,
                    number,
                    line[:200].strip(),
                )
                break


# Folders and files that are not imported when the installed package is used.
SUPPORT_PARTS = {
    "test",
    "tests",
    "testing",
    "doc",
    "docs",
    "example",
    "examples",
    "bench",
    "benchmark",
    "benchmarks",
    "ci",
    "scripts",
    "tools",
}
SUPPORT_FILES = {"conftest.py", "noxfile.py", "fabfile.py", "tasks.py", "dodo.py"}
# Every name we look for has a few dotted parts (urllib.request.urlopen). Longer
# chains are ignored: walking each node of an a.b.b.b... chain to its root
# would take quadratic time, so a crafted file could stall the scanner.
MAX_DOTTED_PARTS = 8
# Nodes inspected below one call. Bounds the work a crafted expression can cause.
MAX_CALL_NODES = 96
# exec("...") of a literal is parsed as code this many levels deep.
MAX_LITERAL_DEPTH = 2
OBFUSCATED_NAME = re.compile(r"_0x[0-9a-fA-F]{4,}|[Il1]{8,}|[O0]{8,}")


def normalized_path(name: str) -> str:
    """The path an installer writes: ``\\`` separates folders and ``.`` is dropped."""
    return str(PurePosixPath(name.replace("\\", "/").lstrip("/")))


def archive_relative(name: str) -> str:
    """A path below the archive's top folder, where pip looks for build files."""
    path = normalized_path(name)
    return path.partition("/")[2] if "/" in path else path


def _name(node: ast.AST) -> str:
    """``os.environ.get`` for the matching Name/Attribute chain."""
    parts = []
    while isinstance(node, ast.Attribute):
        if len(parts) >= MAX_DOTTED_PARTS:
            return ""
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_string(args: list[ast.expr], index: int) -> bool:
    """True if positional argument ``index`` is a string literal."""
    return (
        len(args) > index
        and isinstance(args[index], ast.Constant)
        and isinstance(args[index].value, str)
    )


def is_install_script(filename: str, hooks: frozenset[str] = frozenset()) -> bool:
    """True for a build script pip runs: setup.py at the top of the archive.

    Big projects keep other setup.py files in subfolders (mypy has one under
    mypyc/lib-rt/) and pip never runs those. pip opens ``setup.py`` by name, so
    ``SETUP.PY`` also runs on case-insensitive file systems.
    """
    return archive_relative(filename).lower() in INSTALL_SCRIPTS | hooks


def file_role(filename: str) -> str:
    """Guess what a file does from its archive path."""
    path = normalized_path(filename)
    if path.endswith(".pth"):
        return PTH_ROLE
    if archive_relative(path) in STARTUP_MODULES:
        return STARTUP_ROLE
    return INSTALL_ROLE if is_install_script(path) else MODULE_ROLE


def support_file(filename: str) -> bool:
    """Tests, documentation and maintenance scripts are not imported in use."""
    parts = normalized_path(filename).lower().split("/")
    name = parts[-1]
    return (
        not SUPPORT_PARTS.isdisjoint(parts[:-1])
        or name in SUPPORT_FILES
        or name.startswith("test_")
        or name.endswith("_test.py")
    )


def _decoded(name: str) -> bool:
    return name in DECODE_CALLS or (
        name.startswith("base64.") and name.endswith("decode")
    )


def is_transfer(name: str) -> bool:
    """True for a call that sends or receives data over the network."""
    if name in TRANSFER_CALLS:
        return True
    owner, _, method = name.rpartition(".")
    return method in TRANSFER_METHODS and owner in CLIENTS


def encrypted(node: ast.Call, name: str) -> bool:
    """``__pyarmor__(__name__, __file__, b"...")``: PyArmor's runtime decrypts the
    module's code from the bytes and runs it. Nothing else here is readable."""
    if name.rpartition(".")[2] != "__pyarmor__" or len(node.args) < 3:
        return False
    blob = node.args[2]
    return (
        isinstance(blob, ast.Constant)
        and isinstance(blob.value, bytes)
        and len(blob.value) >= 32
    )


def is_process(name: str) -> bool:
    return name in PROCESS_CALLS or name.startswith(PROCESS_PREFIXES)


# Syntax that a Windows path cannot contain but a regular expression often does:
# \\Z or \\d at the end of a word, a repeated group or class, |, (?, or a leading ^.
_REGEX_SYNTAX = re.compile(
    r"\\[AbBdDsSwWZz](?![A-Za-z0-9_])|[\])][*+?{]|\||\(\?|^\^|(?<!\\)\.[*+]"
)


def _string_reasons(text: str, pattern: bool = False) -> list[tuple[str, str]]:
    """Check a string literal for credential paths, encoded blobs and shell downloads.

    ``pattern`` is true for a string passed to ``re``. In a regular expression a
    backslash escapes the next character, so ``\\.aws`` is not a folder name.
    """
    reasons = []
    if "." in text and catches_data(text):
        reasons.append((EXFIL_ENDPOINT, "Holds the full address of a data collector"))
    value = text.lower().replace("\\", "/")
    if len(text) <= 4096 and (pattern or _REGEX_SYNTAX.search(text)):
        value = "" if pattern else text.lower().replace("\\", "")
    parts = value.split("/")
    if not CREDENTIAL_PARTS.isdisjoint(parts) or any(
        s in value for s in SENSITIVE_SUBSTRINGS
    ):
        reasons.append((CREDENTIALS, "References a credential or startup location"))
    if (
        len(text) >= 120
        and len(text) % 4 == 0
        and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text)
    ):
        reasons.append((ENCODED, "Long base64-like string"))
    if len(value) >= 120 and re.fullmatch(r"[0-9a-f]+", value):
        reasons.append((ENCODED, "Long hexadecimal string"))
    # Commands are short. Bounding the length keeps the search linear.
    if (
        len(value) <= 4096
        and any(word in value for word in _SHELL_WORDS)
        and SHELL_DOWNLOAD_COMMAND.search(value)
    ):
        reasons.append((SHELL_DOWNLOAD, "Shell command downloads and runs a script"))
    return reasons


def _parse(source: bytes, filename: str) -> ast.AST:
    """ast.parse, with warnings switched off.

    Bad escapes in the code we're reading raise SyntaxWarning, which would print
    the attacker's text to our terminal and fail under ``-W error``.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source, filename=filename)


# Shared marker nodes (Load, Add, Eq...) that no check looks at.
_SKIPPED_FIELDS = frozenset({"ctx", "op", "ops"})
_DECODE, _TRANSFER = 1, 2


def _index(tree: ast.AST) -> tuple[list, dict[int, int], dict[int, int]]:
    """Every node in ``ast.walk`` order, its function scope and its parent.

    One pass, extending the list it reads, replaces the separate tree walks each
    check would otherwise make.
    """
    nodes = [tree]
    scopes = {id(tree): id(tree)}
    parents: dict[int, int] = {}
    position = 0
    while position < len(nodes):
        node = nodes[position]
        position += 1
        key = id(node)
        scope = scopes[key]
        inner = None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Decorators and default values run when the definition runs.
            body = node.body if isinstance(node.body, list) else [node.body]
            inner, inner_scope = {id(item) for item in body}, key
        for field in node._fields:
            if field in _SKIPPED_FIELDS:
                continue
            value = getattr(node, field, None)
            if isinstance(value, ast.AST):
                value = (value,)
            elif not isinstance(value, list):
                continue
            for child in value:
                if not isinstance(child, ast.AST):
                    continue
                child_key = id(child)
                nodes.append(child)
                parents[child_key] = key
                if inner and child_key in inner:
                    scopes[child_key] = inner_scope
                else:
                    scopes[child_key] = scope
    return nodes, scopes, parents


def _bindings(nodes: list) -> list[tuple[ast.Name, ast.expr]]:
    """Single-name bindings: ``x = v``, ``x: T = v``, ``(x := v)``, ``with v as x``."""
    found = []
    for node in nodes:
        if isinstance(node, ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                found.append((node.targets[0], node.value))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if isinstance(node.target, ast.Name) and node.value is not None:
                found.append((node.target, node.value))
        elif isinstance(node, ast.withitem) and isinstance(
            node.optional_vars, ast.Name
        ):
            found.append((node.optional_vars, node.context_expr))
    found.sort(key=lambda item: (item[0].lineno, item[0].col_offset))
    return found


def _literal_code(node: ast.Call, name: str) -> bytes | None:
    """The source of ``exec("...")``: a constant is code we can read, not a payload."""
    if name in EXEC_CALLS and node.args and isinstance(node.args[0], ast.Constant):
        value = node.args[0].value
        if isinstance(value, str):
            return value.encode("utf-8", "surrogatepass")
        if isinstance(value, bytes):
            return value
    return None


_UNPARSED = frozenset({"unreadable_source", "skipped_source"})


def python2_only(error: Exception) -> bool:
    """True if the first error is one that every Python 3 gives.

    The parser stops at the first error, so such a file cannot run on Python 3.
    """
    return isinstance(error, SyntaxError) and str(error.msg).startswith(
        (
            "Missing parentheses in call to 'print'",
            "Missing parentheses in call to 'exec'",
            "leading zeros in decimal integer literals",
            "invalid decimal literal",
        )
    )


def analyze_source(source: bytes, filename: str) -> list[Finding]:
    """Find suspicious calls, names, strings and data flow in one Python file."""
    return list(file_findings(source, filename, file_role(filename)))


def file_findings(
    source: bytes,
    filename: str,
    role: str,
    *,
    imports: dict[str, int] | None = None,
    root: bool = True,
) -> Iterator[Finding]:
    """Local evidence, then behaviour followed inside this one file.

    ``root`` says that importing the file is normal use, so its body runs unasked.
    """
    from pipsentry.static_analysis.flow import analyze_program

    local = list(_source_findings(source, filename, role, imports=imports))
    yield from local
    if not _UNPARSED.isdisjoint(f.check for f in local) or role == PTH_ROLE:
        return
    path = archive_relative(filename) if role != MODULE_ROLE else "module.py"
    build = role in (INSTALL_ROLE, BACKEND_ROLE)
    found = analyze_program(
        {path: source},
        wheel=not build,
        names={path: filename},
        install=[path] if build else [],
        scripts=[path] if role == SCRIPT_ROLE else [],
        roots=None if root else [],
    )
    seen = {(f.check, f.line) for f in local}
    lines = source.decode("utf-8", "replace").splitlines()
    for item in found:
        if (item.check, item.line) not in seen:
            yield with_snippet(item, lines)


def with_snippet(finding: Finding, lines: list[str]) -> Finding:
    if not finding.line or finding.line > len(lines):
        return finding
    return replace(finding, snippet=lines[finding.line - 1][:400].strip()[:200])


def _source_findings(
    source: bytes,
    filename: str,
    role: str | None = None,
    depth: int = 0,
    *,
    imports: dict[str, int] | None = None,
) -> Iterator[Finding]:
    """Yield findings for one file. ``role`` defaults to a guess from the path."""
    try:
        tree = _parse(source, filename)
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    except (
        SyntaxError,
        ValueError,
        RecursionError,
        LookupError,
        OverflowError,
        SystemError,
    ) as exc:
        # ast can only read syntax the running interpreter knows; numpy's
        # ``type X = ...`` statements, for example, need Python 3.12.
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        yield Finding(
            "skipped_source" if python2_only(exc) else "unreadable_source",
            f"Could not parse Python source with Python {version} ({type(exc).__name__})",
            filename,
        )
        return
    role = role or file_role(filename)
    # Build backends exist to run build code, so exec alone is not a hook there.
    install = role in (INSTALL_ROLE, BACKEND_ROLE)
    startup = role in (STARTUP_ROLE, PTH_ROLE)
    nodes, scopes, parents = _index(tree)
    lines = None
    docstrings = set()
    stars: list[str] = []
    # Map local names back to modules: ``from os import environ`` means environ is
    # os.environ, and ``import subprocess as sp`` means sp is subprocess.
    aliases = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if imports is not None and len(imports) <= 512:
                    imports.setdefault(alias.name.partition(".")[0], node.lineno)
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if imports is not None and len(imports) <= 512:
                imports.setdefault(node.module.partition(".")[0], node.lineno)
            for alias in node.names:
                if alias.name == "*":
                    if node.module in STAR_EXPORTS:
                        stars.append(node.module)
                else:
                    aliases[alias.asname or alias.name] = node.module + "." + alias.name
        elif (
            isinstance(
                node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            )
            and node.body
            and isinstance(node.body[0], ast.Expr)
        ):
            value = node.body[0].value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                docstrings.add(id(value))

    def simple(node: ast.AST) -> str:
        """Dotted name with import aliases applied."""
        name = _name(node)
        first, dot, rest = name.partition(".")
        base = aliases.get(first) or starred(first) or first
        return base + (dot + rest if dot else "")

    def starred(name: str) -> str:
        """``from os import *`` makes a bare ``system`` mean ``os.system``."""
        for module in stars:
            if name in STAR_EXPORTS[module]:
                return f"{module}.{name}"
        return ""

    def resolved(node: ast.AST, depth: int = 0) -> str:
        """Like ``simple``, but also sees through common hiding tricks:
        ``__import__("os").system``, ``importlib.import_module("os").system``,
        ``getattr(os, "system")``, ``builtins.exec`` and client objects such as
        ``requests.Session().post`` resolve to the real name.
        """
        attributes = []
        while isinstance(node, ast.Attribute):
            if len(attributes) >= MAX_DOTTED_PARTS:
                return ""
            attributes.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            base = aliases.get(node.id) or starred(node.id) or node.id
        elif isinstance(node, ast.Call):
            function = simple(node.func)
            if function in DYNAMIC_IMPORTS and _is_string(node.args, 0):
                base = node.args[0].value
            elif function == "getattr" and _is_string(node.args, 1) and depth < 4:
                owner = resolved(node.args[0], depth + 1)
                if not owner:
                    return ""
                base = owner + "." + node.args[1].value
            elif function in CLIENTS:
                base = function
            else:
                return ""
        else:
            return ""
        name = ".".join([base, *reversed(attributes)])
        return name.removeprefix("builtins.").removeprefix("__builtins__.")

    # ``sp = subprocess``, ``run = exec`` or ``sp = __import__("subprocess")``
    # create a new name for a module or builtin; follow it like an import alias.
    bindings = _bindings(nodes)
    modules = {name.split(".")[0] for name in aliases.values()}
    for target_node, value in bindings:
        name = target_node.id
        if name in aliases:
            continue
        target = resolved(value)
        if (
            target
            and len(target) <= 256
            and (
                target.partition(".")[0] in modules
                or target in EXEC_CALLS
                or isinstance(value, ast.Call)
            )
        ):
            aliases[name] = target

    # Resolve each call once. Flag decoding and downloading calls on every
    # ancestor, so "does this argument contain one?" is a single lookup.
    names: dict[int, str] = {}
    flags: dict[int, int] = {}
    for node in nodes:
        if isinstance(node, ast.Call):
            name = names[id(node)] = resolved(node.func)
            bits = (_DECODE if _decoded(name) else 0) | (
                _TRANSFER if is_transfer(name) else 0
            )
            if bits:
                flags[id(node)] = bits
    if flags:
        for node in reversed(nodes):  # children come before their parents
            bits = flags.get(id(node))
            parent = parents.get(id(node))
            if bits and parent is not None:
                flags[parent] = flags.get(parent, 0) | bits
    del parents

    # Follow decoded and downloaded data through variables, in source order:
    # ``payload = b64decode(blob)`` then ``exec(payload)``. A function sees its own
    # assignments first and module-level ones otherwise.
    module_scope = id(tree)
    assigned: set[tuple[int, str]] = set()
    decoded: set[tuple[int, str]] = set()
    downloaded: set[tuple[int, str]] = set()

    def tainted(node: ast.AST, kind: set[tuple[int, str]]) -> bool:
        for part in islice(ast.walk(node), MAX_CALL_NODES):
            if isinstance(part, ast.Name):
                scope = scopes.get(id(part), module_scope)
                if (scope, part.id) in kind or (
                    (scope, part.id) not in assigned and (module_scope, part.id) in kind
                ):
                    return True
        return False

    for target_node, value in bindings:
        key = (scopes.get(id(target_node), module_scope), target_node.id)
        bits = flags.get(id(value), 0)
        if bits & _DECODE or (decoded and tainted(value, decoded)):
            decoded.add(key)
        if bits & _TRANSFER or (downloaded and tainted(value, downloaded)):
            downloaded.add(key)
        assigned.add(key)
    del bindings

    def bulk_environment(call: ast.Call) -> bool:
        """Look for a whole environment passed to the same network call."""
        for part in islice(ast.walk(call), MAX_CALL_NODES):
            if isinstance(part, ast.Call):
                name = resolved(part.func)
                if name in {"os.environ.copy", "os.environ.items", "os.environ.values"}:
                    return True
                if (
                    name in {"dict", "str", "repr", "json.dumps"}
                    and part.args
                    and resolved(part.args[0]) == "os.environ"
                ):
                    return True
            elif isinstance(part, ast.Dict) and any(
                key is None and resolved(value) == "os.environ"
                for key, value in zip(part.keys, part.values, strict=True)
            ):
                return True  # {**os.environ}
        return any(resolved(arg) == "os.environ" for arg in call.args) or any(
            resolved(kw.value) == "os.environ" for kw in call.keywords
        )

    def literal_findings(node: ast.Call, name: str) -> list[Finding] | None:
        """Findings for code given to exec as a literal, or None if it stays opaque.

        Nested literals are read to a fixed depth. Deeper ones, and code this
        Python cannot parse, count as dynamic execution of unknown code.
        """
        code = _literal_code(node, name) if depth < MAX_LITERAL_DEPTH else None
        if code is None:
            return None
        found = list(_source_findings(code, filename, role, depth + 1))
        if not _UNPARSED.isdisjoint(item.check for item in found):
            return None
        return found

    seen_identifiers = set()
    expressions: set[int] = set()
    if role == STARTUP_ROLE and depth == 0:
        yield Finding(INSTALL_HOOK, "Python startup customization module", filename, 1)
    for node in nodes:
        reasons = []
        literal = None
        if isinstance(node, ast.Call):
            name = names[id(node)]
            literal = literal_findings(node, name)
            if name.startswith(("re.", "regex.")) and node.args:
                # Calls are visited before their arguments.
                expressions.update(
                    id(p) for p in islice(ast.walk(node.args[0]), MAX_CALL_NODES)
                )
            network = name.startswith(NETWORK_PREFIXES) or is_transfer(name)
            if startup and (
                (name in {"exec", "eval"} and literal is None)
                or name in INSTALL_CALLS
                or name.startswith(INSTALL_CALL_PREFIXES)
            ):
                reasons.append(
                    (
                        "startup_execution",
                        "Network, process or dynamic execution in a startup hook",
                    )
                )
            if install and (
                name.startswith(INSTALL_CALL_PREFIXES) or name in INSTALL_CALLS
            ):
                reasons.append(
                    (BUILD_COMMAND, "Network or process call in a build script")
                )
            if network and bulk_environment(node):
                reasons.append(
                    (
                        "environment_transfer",
                        "A network call receives the whole process environment",
                    )
                )
            if name in EXEC_CALLS and node.args and literal is None:
                argument = node.args[0]
                bits = flags.get(id(argument), 0)
                if bits & _DECODE or (decoded and tainted(argument, decoded)):
                    reasons.append(
                        (
                            "decoded_execution",
                            "Decoded or decompressed data passed to dynamic execution",
                        )
                    )
                if bits & _TRANSFER or (downloaded and tainted(argument, downloaded)):
                    reasons.append(
                        (REMOTE_EXEC, "Downloaded data passed to dynamic execution")
                    )
            if name in EXEC_CALLS:
                reasons.append((DYNAMIC_EXEC, "Dynamic code execution or compilation"))
            if encrypted(node, name):
                reasons.append((ENCRYPTED, "Module code is encrypted with PyArmor"))
            # getattr(os, "environ") is a call that returns os.environ.
            if name in ENV_CALLS or resolved(node) == "os.environ":
                reasons.append((ENVIRONMENT, "Reads an environment variable"))
            if _decoded(name):
                reasons.append((ENCODED, "Decodes or decompresses an encoded value"))
        elif isinstance(node, (ast.Attribute, ast.Name)):
            # Covers os.environ["X"], os.environ.get(...), dict(os.environ), etc.
            if resolved(node) == "os.environ":
                reasons.append((ENVIRONMENT, "Accesses environment variables"))
            # Long descriptive names are normal; machine-generated ones look like
            # _0x4f2a or IlIlIlIl.
            if (
                isinstance(node, ast.Name)
                and node.id not in seen_identifiers
                and OBFUSCATED_NAME.fullmatch(node.id)
            ):
                seen_identifiers.add(node.id)
                reasons.append(
                    (OBFUSCATION, "Unusual identifier; inspect for obfuscation")
                )
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, (str, bytes))
            and id(node) not in docstrings
        ):
            text = node.value
            if isinstance(text, bytes):
                text = text.decode("latin-1")
            for kind, reason in _string_reasons(text, id(node) in expressions):
                # A download-and-run command is decisive where it runs unasked.
                if kind == SHELL_DOWNLOAD and (
                    install or startup or role == SCRIPT_ROLE
                ):
                    kind = REMOTE_EXEC
                reasons.append((kind, reason))
        line = getattr(node, "lineno", None)
        if reasons or literal is not None:
            if lines is None:
                lines = (
                    source.decode(encoding, errors="replace")
                    .replace("\r\n", "\n")
                    .replace("\r", "\n")
                    .split("\n")
                )
            snippet = (
                lines[line - 1][:400].strip()[:200]
                if line and line <= len(lines)
                else None
            )
        for kind, reason in reasons:
            yield Finding(kind, reason, filename, line, snippet)
        # The literal is code in the same file, run in the same context.
        for item in literal or ():
            yield replace(item, line=line, snippet=snippet)


# The exact text that setuptools writes for namespace packages and for its own
# distutils replacement. Only the package names in it vary.
_PARTS = r"\('[\w']+(?:, ?'\w+')*,?\)"
GENERATED_PTH = re.compile(
    r"import sys, ?types, ?os; ?(?:has_mfs = sys\.version_info > \(3, 5\); ?)?"
    r"p = os\.path\.join\((?:sys\._getframe\(1\)\.f_locals\['sitedir'\]|root), "
    r"\*" + _PARTS + r"\); ?"
    r"(?:importlib = (?:has_mfs and )?__import__\('importlib\.util'\); ?"
    r"(?:has_mfs and )?__import__\('importlib\.machinery'\); ?"
    r"m = (?:has_mfs and )?sys\.modules\.setdefault\('[\w.]+', "
    r"importlib\.util\.module_from_spec\(importlib\.machinery\.PathFinder\.find_spec"
    r"\('[\w.]+', \[os\.path\.dirname\(p\)\]\)\)\); ?m = m or |"
    r"ie = os\.path\.exists\(os\.path\.join\(p, ?'__init__\.py'\)\); ?m = not ie and )"
    r"sys\.modules\.setdefault\('[\w.]+', types\.ModuleType\('[\w.]+'\)\); ?"
    r"mp = \(m or \[\]\) and m\.__dict__\.setdefault\('__path__', ?\[\]\); ?"
    r"\(p not in mp\) and mp\.append\(p\)"
    r"(?:; ?m and setattr\(sys\.modules\['[\w.]+'\], '\w+', m\))?"
    r"|import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
    r"enabled = os\.environ\.get\(var, '(?:local|stdlib)'\) == 'local'; "
    r"enabled and __import__\('_distutils_hack'\)(?:\.add_shim\(\))?;?\s*"
)


def analyze_pth(content: bytes, filename: str) -> list[Finding]:
    """Report executable startup lines without running any of them."""
    return list(_pth_findings(content, filename))


def _pth_findings(content: bytes, filename: str) -> Iterator[Finding]:
    with io.TextIOWrapper(
        io.BytesIO(content), encoding="utf-8-sig", errors="replace"
    ) as lines:
        call_lines = 0
        for number, line in enumerate(lines, 1):
            # Python 3.15 strips each line first, so an indented import also runs.
            line = line.strip()
            if line.startswith(("import ", "import\t")):
                generated = GENERATED_PTH.fullmatch(line)
                yield Finding(
                    INSTALL_HOOK,
                    "Startup line that setuptools generates"
                    if generated
                    else "Executable .pth line runs code at Python startup",
                    filename,
                    number,
                    line[:200].strip(),
                    severity="low" if generated else "",
                )
                # Python evaluates each executable .pth line separately.
                if "(" in line:
                    call_lines += 1
                    if call_lines == 257:
                        yield Finding(
                            "incomplete",
                            "Too many executable startup expressions",
                            filename,
                            number,
                        )
                    if call_lines <= 256:
                        for item in _source_findings(line.encode(), filename, PTH_ROLE):
                            yield replace(item, line=number)
