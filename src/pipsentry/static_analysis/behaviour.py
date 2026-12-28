"""What the flow analysis reports, and how serious it is in each context.

A behaviour chain (data from a sensitive or remote source that reaches a dangerous
place) in code that runs unasked is high. One dangerous call without a chain is a
reason to look. The same things in code that waits for the user are ordinary for many
packages, so they are low or medium.
"""

from __future__ import annotations

import ast
import ipaddress
import posixpath
import re
import shlex
from typing import TYPE_CHECKING

from pipsentry.models import Finding
from pipsentry.static_analysis.patterns import (
    CREDENTIAL_PARTS,
    CREDENTIALS_TRANSFER,
    DECODED_EXEC,
    DROPPED_EXEC,
    DYNAMIC_TARGET,
    ENV_TRANSFER,
    EXFIL_ENDPOINT,
    HIDDEN_ENDPOINT,
    HOST_TRANSFER,
    IMPORT_EXEC,
    INSTALL_HOOK,
    PERSISTENCE,
    REMOTE_EXEC,
    REVERSE_SHELL,
    SENSITIVE_SUBSTRINGS,
    SHELL_DOWNLOAD_COMMAND,
    STARTUP_EXEC,
    catches_data,
    support_file,
)
from pipsentry.static_analysis.pickles import UNSAFE_PICKLE
from pipsentry.static_analysis.values import HOLE, Seq, Taints, Value, each, text, words

if TYPE_CHECKING:
    from pipsentry.static_analysis.flow import Flow, Frame

LOW, MEDIUM, HIGH = "low", "medium", "high"
_RANK = {"": 0, LOW: 1, MEDIUM: 2, HIGH: 3}
# Code in these contexts runs without the user asking for it.
AUTOMATIC = frozenset({"install", "startup", "import"})
# "command": an installed command. "module": importing a module that the package's own
# top-level import does not reach. "deferred": a function that nothing here calls.
_BASE = {
    "install": (INSTALL_HOOK, MEDIUM, "while the package is built"),
    "startup": (STARTUP_EXEC, HIGH, "each time Python starts"),
    "import": (IMPORT_EXEC, MEDIUM, "when the package is imported"),
    "module": (IMPORT_EXEC, LOW, "when this module is imported on its own"),
    "bundled": (
        IMPORT_EXEC,
        LOW,
        "when a file that is not installed, such as an example, runs",
    ),
}
_PLAIN = frozenset(check for check, _, _ in _BASE.values())
_WHEN = {
    **{context: when for context, (_, _, when) in _BASE.items()},
    "command": "when an installed command is used",
    "deferred": "when this function is called",
}
MAX_FINDINGS = 400
MAX_TRACE = 12
MAX_DIRECT = 6
# Copying data to memory, or making memory callable, through ctypes.
_NATIVE_MEMORY = words(
    """
    memmove RtlMoveMemory RtlCopyMemory WriteProcessMemory CFUNCTYPE WINFUNCTYPE
    NtWriteVirtualMemory CreateThread CreateRemoteThread EnumWindows QueueUserAPC
    """
)

# Programs that only compile, or only report something about this machine.
# Without one of these nearby, copied bytes are only data, such as a certificate.
_RUNS_MEMORY = re.compile(
    rb"VirtualAlloc|VirtualProtect|mprotect|PROT_EXEC|MAP_JIT|Create(?:Remote)?Thread|"
    rb"QueueUserAPC|NtCreateThreadEx|HeapCreate|Enum\w+(?:Windows|Proc|A|W)\b|FUNCTYPE"
)
_BUILD_TOOLS = words(
    """
    gcc g++ cc c++ clang clang++ cl cpp ld ar ranlib lipo otool
    install_name_tool strip make gmake nmake ninja cmake meson autoconf automake
    autoreconf libtool configure pkg-config pkgconf cargo rustc rustup go swig
    cython bison flex yacc protoc nasm yasm llvm-config python-config pg_config
    mysql_config xslt-config xml2-config curl-config sdl2-config nc-config gdal-
    config geos-config krb5-config net-snmp-config nvcc patch node-gyp
    """
)
_QUERIES = words(
    """
    uname ldconfig lsb_release sw_vers xcrun xcode-select getconf which where
    tput stty locale ldd sysctl arch hostnamectl dpkg-architecture dpkg-query
    file pg_config pkg-config fc-list fc-match system_profiler pgrep ps
    """
)
_GIT_QUERIES = words(
    """
    describe rev-parse log show status ls-files rev-list diff tag branch config
    archive symbolic-ref cat-file --version version
    """
)
_SHELL_SYNTAX = re.compile(r"[;&|`<>\n]|\$\(")
_NETWORK_TOOLS = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat|socat|nslookup|dig|ping|scp|sftp|ftp|powershell|pwsh|"
    r"invoke-webrequest|invoke-restmethod|certutil|bitsadmin)\b",
    re.IGNORECASE,
)
# One command that stores a download and starts it, or that hides what it runs.
_DROPPER = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|iwr|start-bitstransfer|bitsadmin|certutil)\b"
    r"[\s\S]{4,600}?(?:&&|;|\||\n)[\s\S]{0,300}?"
    r"(?:\bchmod\s+(?:\+x|[0-7]*[157][0-7]*)|\bstart\b|\bstart-process\b|\bpython[0-9.]*\s|"
    r"\b(?:ba|z|da)?sh\s+\S|&&\s*(?:nohup\s+)?\.?/\S)"
    r"|/dev/tcp/"
    r"|\b(?:nc|ncat)\b[^\n]{0,80}\s-(?:e|c)\s"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,300}(?:-w(?:indowstyle)?\s+hidden|downloadfile|"
    r"downloadstring|frombase64string)"
    r"|\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b[^\n]{0,200}https?:",
    re.IGNORECASE,
)
_PERSIST_COMMAND = re.compile(
    r"\bschtasks(?:\.exe)?\s[^\n]*/create|\bcrontab\s+(?:-(?!l)|\S*/)|\blaunchctl\s+load|"
    r"\bsystemctl\s[^\n]*\benable\b|\breg(?:\.exe)?\s+add\b[^\n]*currentversion.run",
    re.IGNORECASE,
)
_PERSIST_PATH = re.compile(
    r"/\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|profile)$"
    r"|\.ssh/authorized_keys|/launchagents/|/launchdaemons/|^/etc/cron|/var/spool/cron"
    r"|start menu/programs/startup|\.config/autostart|\.config/systemd/user/"
    r"|^/etc/(?:rc\.local|systemd/system|init\.d|profile\.d|ld\.so\.preload)"
    r"|(?:site|dist)[-_.]?packages.*\.(?:pth|start)$"
    r"|(?:site|user)customize\.py$",
    re.IGNORECASE,
)
_RUN_KEY = re.compile(r"currentversion[/\\]+run", re.IGNORECASE)
# Kinds of data worth telling the reader about, with the words to use.
_NAMES = {
    "environment": "the whole process environment",
    "credential": "the content of a credential file",
    "secret": "a secret from the environment",
    "host": "the user or host name",
}


_LAUNCHERS = re.compile(
    r"^(?:.*[/\\])?(?:python[0-9.]*|(?:ba|z|da|k)?sh|cmd|powershell|pwsh|start|nohup|sudo|"
    r"rundll32|regsvr32|msiexec|wscript|cscript|open|env|perl|ruby|node|java)(?:\.exe)?$"
    r"|sys\.executable",
    re.IGNORECASE,
)


def _run(argv: list[str]) -> list[str]:
    """The arguments that name something to run, rather than something to work on."""
    found, take = [], True
    for part in argv:
        if take and not part.startswith(("-", "/c", "/C", "/k")):
            found.append(part.removeprefix("./").rstrip(";&"))
            take = bool(_LAUNCHERS.search(part)) or part.endswith(";")
        elif part in (";", "&&", "&", "|", "||") or part.endswith((";", "&&")):
            take = True
    return found


_ADDRESS = re.compile(
    r"(?:^|://|@|[\s'\"(,=])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})"
    r"(?=$|[:/\s'\"),?])"
)


# The computer's own name, alone or with a domain that never leaves the network.
_OWN_NAME = re.compile(
    r"‹socket\.get\w*\([^‹›]*\)›"
    r"(?:\.(?:local|localdomain|localhost|lan|home\.arpa|internal|in-addr\.arpa)\.?)?"
)
_LOCAL_DOMAIN = re.compile(
    r"\.(?:local|localdomain|localhost|lan|home\.arpa|internal|arpa)\.?$", re.IGNORECASE
)
_LOOKUPS = frozenset(
    {"socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo"}
)
# Text worked out at run time, then a fixed domain: ‹user›.collector.example.
_SUBDOMAIN = re.compile(r"›[\w-]*\.(?:[A-Za-z0-9-]+\.)*[A-Za-z][A-Za-z0-9-]*\.?$")


def public_address(text: str) -> bool:
    """True if the text names a server by a public IPv4 address.

    A service that is meant to be used has a name. Malware that reports to its
    owner often uses the bare address of a rented server.
    """
    for match in _ADDRESS.finditer(text[:4000]):
        address = ipaddress.ip_address(match.group(1))
        if address.is_global and not address.is_multicast:
            return True
    return False


class Rules:
    def __init__(self, flow: Flow):
        self.flow = flow
        self.found: dict[tuple, Finding] = {}
        self.reached_unread: set[str] = set()

    @property
    def automatic(self) -> bool:
        return self.flow.context in AUTOMATIC

    def level(self, automatic: str, module: str, deferred: str) -> str:
        if self.automatic:
            return automatic
        far = self.flow.context == "module" and len(self.flow.stack) > MAX_DIRECT
        if self.flow.context == "bundled" or far:
            return LOW if module else ""
        return module if self.flow.context == "module" else deferred

    def chain_level(self, automatic: str, module: str, deferred: str) -> str:
        """Like ``level``, for a command line that was kept encoded in the code.

        A person runs an installed command for its own work. Some commands install
        things, so downloads they run and shell files they change are their work too.
        A command that was hidden from the reader is not, so it counts like a module
        that runs it when imported.
        """
        if self.flow.context == "command":
            return module
        return self.level(automatic, module, deferred)

    def report(
        self, check: str, reason: str, severity: str, frame: Frame, node: ast.AST
    ) -> None:
        """Keep the most serious context for each place and kind of finding."""
        if not severity:
            return
        path, line = self.flow.place(frame, node)
        # One process or network call is one finding, in its most serious context.
        kind = "" if check in _PLAIN else check
        key = kind, path, line
        old = self.found.get(key)
        if old is not None and _RANK[old.severity] >= _RANK[severity]:
            return
        if old is None and len(self.found) >= MAX_FINDINGS:
            return
        context = self.flow.context
        trace = [step for step in self.flow.stack if not step.endswith(":0")]
        self.found[key] = Finding(
            check,
            f"{reason} {_WHEN[context]}",
            path,
            line or None,
            None,
            severity=severity,
            context=context,
            trace=tuple(trace[-MAX_TRACE:]),
        )

    def results(self) -> list[Finding]:
        order = {HIGH: 0, MEDIUM: 1, LOW: 2}
        return sorted(
            self.found.values(),
            key=lambda f: (order[f.severity], f.file or "", f.line or 0, f.check),
        )

    def base(
        self, frame: Frame, node, what: str, severity: str = "", known: bool = True
    ) -> None:
        """A process or network call with nothing else known against it.

        ``known`` is False if its target could not be worked out. Through many calls,
        the path to it then usually depends on settings that are off.
        """
        far = len(self.flow.stack) > MAX_DIRECT and not known
        if far and self.flow.context == "import":
            severity = LOW
        if self.flow.context in _BASE:
            check, usual, _ = _BASE[self.flow.context]
            self.report(check, what, severity or usual, frame, node)

    # Sources

    @staticmethod
    def is_credential(path: str) -> bool:
        lowered = path.lower().replace("\\", "/")
        if lowered.endswith((".pub", "known_hosts", "/config")):
            return False
        return not CREDENTIAL_PARTS.isdisjoint(lowered.split("/")) or any(
            part in lowered for part in SENSITIVE_SUBSTRINGS[:3]
        )

    # Sinks

    def sensitive(
        self,
        taints: Taints,
        frame: Frame,
        node,
        where: str,
        known: bool = True,
        bare: bool = False,
    ) -> bool:
        """Data about the user or machine that leaves it.

        ``bare`` says the server is named by a public IP address, or that the data
        is part of a name to look up. Sending this data there is worth a look even
        in code that waits for a call.
        """
        flows = (
            ("environment", ENV_TRANSFER, (HIGH, HIGH, HIGH)),
            ("credential", CREDENTIALS_TRANSFER, (HIGH, MEDIUM, MEDIUM)),
            ("secret", CREDENTIALS_TRANSFER, (HIGH, MEDIUM, "")),
            # A module that reports who and where it runs, as soon as it is
            # imported, is how dependency confusion attacks announce themselves.
            ("host", HOST_TRANSFER, (HIGH, MEDIUM, "")),
        )
        # An API client sends its own token, through many layers of calls. Malware
        # that takes one does it directly.
        direct = len(self.flow.stack) <= MAX_DIRECT
        for kind, check, levels in flows:
            severity = self.level(*levels)
            # Objects that keep the environment for later, such as settings with
            # ${ENV} expansions, carry it through many calls. Malware takes it
            # directly, or in code that runs by itself.
            far = not direct and (kind != "environment" or not self.automatic)
            if kind in ("secret", "host", "environment") and far:
                limit = MEDIUM if known else LOW
                severity = min(severity, limit, key=_RANK.get)
            if bare and self.flow.context != "bundled":
                severity = max(severity, MEDIUM, key=_RANK.get)
            elif (
                kind == "host"
                and self.flow.context == "module"
                and severity
                # Tests and examples that wheels carry by mistake talk to servers.
                and support_file(self.flow.place(frame, node)[0])
            ):
                severity = LOW
            if kind in taints and severity:
                self.report(
                    check, f"{where} receives {_NAMES[kind]}", severity, frame, node
                )
                return True
        return False

    def network(self, name: str, args, kwargs, frame: Frame, node) -> Value:
        flow = self.flow
        values = [*args, *kwargs.values()]
        taints = flow.all_taints(values)
        target = " ".join(text(v) for v in values[:4])
        result = Value(
            sym=f"‹{name}@{getattr(node, 'lineno', 0)}›",
            taints={**taints, "downloaded": flow.origin(frame, node)},
        )
        if name.startswith("socket.get"):
            # Looking up this computer's own name. The name must be all there is:
            # socket.gethostname() + ".collector.example" sends it away.
            alone = values and all(
                _OWN_NAME.fullmatch(option.sym) for option in each(values[0])
            )
            if alone or not values:
                return Value()
        if name.startswith("socket."):
            result.taints["socket"] = result.taints["downloaded"]
        address = args[0] if args else kwargs.get("url", Value())
        if name.endswith((".request", ".Request")) and len(args) > 1:
            address = args[1]
        known = bool(re.search(r"\w", HOLE.sub("", text(address))))
        bare = any(public_address(text(option)) for option in each(address)[:16])
        # The user or host name put in front of a fixed domain: DNS servers on the
        # way pass the name to whoever runs that domain. Nothing else needs that.
        # A host name read from settings or a URL is looked up whole instead.
        bare |= name in _LOOKUPS and any(
            _SUBDOMAIN.search(shown) and not _LOCAL_DOMAIN.search(shown)
            for shown in (text(option) for option in each(address)[:16])
        )
        if not self.sensitive(taints, frame, node, "A network call", known, bare):
            address = flow.taints(args[0]) if args else {}
            if "decoded" in address:
                self.report(
                    HIDDEN_ENDPOINT,
                    "A network call uses an address that was stored encoded",
                    self.level(HIGH, MEDIUM, LOW),
                    frame,
                    node,
                )
            elif catches_data(target):
                self.report(
                    EXFIL_ENDPOINT,
                    "A network call contacts a chat webhook or request-capture service",
                    self.level(HIGH, MEDIUM, MEDIUM),
                    frame,
                    node,
                )
        self.base(frame, node, "Network call runs", known=known)
        return result

    def command(self, value: Value) -> tuple[str, list[str]]:
        """The text of a command and, where it can be told, its arguments."""
        ref = value.ref
        if isinstance(ref, Seq):
            parts = [text(item) or "‹?›" for item in ref.items[:200]]
            return " ".join(parts), parts
        whole = text(value)
        try:
            return whole, shlex.split(whole[:4000], posix=True)
        except ValueError:
            return whole, whole.split()

    def process(self, name: str, args, kwargs, frame: Frame, node) -> Value:
        flow = self.flow
        used = {k: v for k, v in kwargs.items() if k not in ("env", "cwd")}
        command = (
            args[0] if args else kwargs.get("args", kwargs.get("command", Value()))
        )
        taints = flow.all_taints([*args, *used.values()])
        outcome = Value(
            sym=f"‹{name}@{getattr(node, 'lineno', 0)}›",
            taints={"host": flow.origin(frame, node)} if self.automatic else {},
        )
        if name.startswith(("os.exec", "os.spawn", "os.posix_spawn")):
            command = Value(ref=Seq(args[1:] if name.startswith("os.spawn") else args))
        ordinary = bool(each(command))
        # Marks on the command line itself, rather than on the input it is given.
        own = dict(flow.taints(command))
        for option in each(command):
            whole, argv = self.command(option)
            found = self.stored(whole, argv if self.automatic else _run(argv))
            taints.update(found)
            own.update(found)
            if self.follow(argv, option, frame, node):
                continue
            ordinary &= self.ordinary(whole, argv)
            self.shell(whole, frame, node)
        chained = False
        for kind, check, verb in (
            ("downloaded", REMOTE_EXEC, "Downloaded"),
            ("decoded", DECODED_EXEC, "Decoded"),
        ):
            if kind in taints:
                stored = taints[kind].startswith("file:")
                hidden = self.hidden_command(kind, stored, own, frame, node)
                levels = (HIGH, MEDIUM, MEDIUM if hidden else LOW)
                self.report(
                    DROPPED_EXEC if stored else check,
                    f"{verb} data is {'saved to disk and run' if stored else 'run as a command'}",
                    self.chain_level(*levels) if hidden else self.level(*levels),
                    frame,
                    node,
                )
                chained = True
        if (
            "socket"
            in flow.all_taints(
                [v for k, v in kwargs.items() if k in ("stdin", "stdout", "stderr")]
            )
            or "redirected" in frame.marks
        ):
            self.report(
                REVERSE_SHELL,
                "A process is given a network connection as its input or output",
                HIGH,
                frame,
                node,
            )
        whole, _ = self.command(command)
        if _NETWORK_TOOLS.search(whole):
            chained |= self.sensitive(taints, frame, node, "A network command")
        if ordinary and not chained:
            self.base(frame, node, "Build tool or system query runs", LOW)
        else:
            known = bool(re.search(r"\w", HOLE.sub("", whole)))
            self.base(frame, node, "Process starts", known=known)
        return outcome

    def hidden_command(
        self, kind: str, stored: bool, own: Taints, frame: Frame, node
    ) -> bool:
        """A command worth a look even in code that waits for a call or a command.

        A download saved and then run, or a command line that the package's own code
        kept encoded or scrambled. Data decoded at run time, such as git objects, and
        input given to a command, such as a plugin's request, do not count. Tests
        write scripts to files and run them, so files written first, and tests, stay
        at the low level.
        """
        if stored:
            return kind == "downloaded" and kind in own
        origin = own.get("concealed", "").rpartition(":")[0]
        return (
            kind == "decoded"
            and "concealed" in own
            and not support_file(self.flow.place(frame, node)[0])
            # Tests feed encoded samples through the code they test.
            and not (origin and support_file(origin))
        )

    def stored(self, whole: str, argv: list[str]) -> Taints:
        """What was written earlier to a file that this command names."""
        found: Taints = {}
        for path, taints in self.flow.written.items():
            if len(HOLE.sub("", path)) + 3 * path.count("‹") < 3:
                continue
            if (path in whole and self.automatic) or any(
                part.startswith(path + "/") or posixpath.normpath(part or ".") == path
                for part in argv
            ):
                found.update({kind: "file:" + where for kind, where in taints.items()})
        return found

    def ordinary(self, whole: str, argv: list[str]) -> bool:
        """A compiler or a question about this machine, and nothing chained to it."""
        plain = re.sub(r"\s2>\s?(?:&1|/dev/null)", " ", HOLE.sub("", whole))
        if not argv or _SHELL_SYNTAX.search(plain):
            return False
        program = argv[0].replace("\\", "/").rpartition("/")[2].lower()
        program = program.removesuffix(".exe").removesuffix(".cmd")
        if program == "git":
            rest = argv[1:]
            while rest and rest[0].startswith(
                ("-C", "--git-dir", "--work-tree", "--no-")
            ):
                rest = rest[1 if "=" in rest[0] or rest[0].startswith("--no-") else 2 :]
            return bool(rest) and rest[0] in _GIT_QUERIES
        if argv[1:] in (["--version"], ["-m", "pip", "--version"]):
            # Asks an installed tool, which a file dropped beside the code is not.
            return "/" not in argv[0] and "\\" not in argv[0]
        if program in _QUERIES:
            return True
        versioned = re.sub(r"-?[0-9.]+$", "", program)
        tool = versioned in _BUILD_TOOLS or versioned.endswith(("-config", "_config"))
        return self.flow.context != "import" and tool

    def follow(self, argv: list[str], command: Value, frame: Frame, node) -> bool:
        """``python FILE`` and ``python -c CODE`` run code that can be read here."""
        if len(argv) < 2 or not re.search(
            r"sys\.executable|(?:^|/)python[0-9.]*(?:\.exe)?$", argv[0]
        ):
            return False
        items = command.ref.items if isinstance(command.ref, Seq) else None
        if argv[1] == "-c" and len(argv) > 2:
            code = items[2] if items and len(items) > 2 else Value(argv[2])
            if code.known and "decoded" not in self.flow.taints(code):
                self.flow.execute(code, frame, node)
                return True
            return False
        return self.flow.run_file(Value(argv[1]), frame, node) is not None

    def shell(self, whole: str, frame: Frame, node) -> None:
        if len(whole) > 20_000:
            whole = whole[:20_000]
        plain = whole.replace("‹", " ").replace("›", " ")
        if SHELL_DOWNLOAD_COMMAND.search(plain) or _DROPPER.search(plain):
            self.report(
                REMOTE_EXEC,
                "A shell command downloads or unpacks code and runs it",
                self.level(HIGH, MEDIUM, LOW),
                frame,
                node,
            )
        if _PERSIST_COMMAND.search(plain):
            self.persists(frame, node)

    def persists(self, frame: Frame, node) -> None:
        self.report(
            PERSISTENCE,
            "Code is added to a place that runs at login or startup",
            self.level(HIGH, MEDIUM, LOW),
            frame,
            node,
        )

    def write(self, path: str, taints: Taints, frame: Frame, node) -> None:
        if _PERSIST_PATH.search(path.replace("\\", "/")):
            self.persists(frame, node)

    def registry(self, name: str, args, frame: Frame, node) -> None:
        texts = " ".join(text(a) for a in args)
        if name.startswith("winreg.SetValue") and _RUN_KEY.search(texts):
            self.persists(frame, node)

    def redirect(self, taints: Taints, frame: Frame, node) -> None:
        """os.dup2(socket, 0): the next process talks to the network."""
        if "socket" in taints:
            frame.marks.add("redirected")

    def executes(
        self,
        taints: Taints,
        frame: Frame,
        node,
        *,
        template: bool = False,
        known: bool = True,
        function: bool = False,
    ) -> bool:
        """``exec`` of data. True if where it came from is already reported.

        With ``template``, only gaps in fixed code hold the data. Text that was merely
        put together from pieces is decoded code if it is ``known``, and generated code
        otherwise.
        """
        severity = self.level(MEDIUM, LOW, LOW) if template else HIGH
        # Workers, REPLs and test runners receive code to run once they are called.
        # Code that runs by itself is proof. In a function that waits, it is review.
        waiting = self.level(HIGH, HIGH, MEDIUM)
        if "downloaded" in taints:
            what = "Python code built with downloaded data is run"
            if not template:
                what = "Downloaded data is run as Python code"
                severity = waiting
            self.report(REMOTE_EXEC, what, severity, frame, node)
            return True
        # Marks from pieces have no place of origin.
        if taints.get("decoded") or (
            known and ("decoded" in taints or "scrambled" in taints)
        ):
            what = "Python code built with decoded data is run"
            if not template:
                what = "Code that was stored encoded is decoded and run"
            if not template and taints.get("decoded") and "concealed" not in taints:
                # Decoded at run time, from data that the package does not hold.
                # Bytecode made into a function is what the deserializers of keras,
                # dill and cloudpickle do. Droppers run text. Code the package kept
                # encoded, or that runs by itself, is proof.
                what = "Data decoded at run time is run as Python code"
                severity = waiting
                if function:
                    what = "Bytecode decoded at run time is made into a function"
                    severity = self.level(HIGH, MEDIUM, LOW)
            self.report(DECODED_EXEC, what, severity, frame, node)
            return True
        return False

    def unpickles(self, taints: Taints, frame: Frame, node) -> None:
        """Loading a pickle can run any command, so its source matters."""
        for kind, check, levels in (
            ("downloaded", REMOTE_EXEC, (HIGH, LOW, "")),
            ("decoded", DECODED_EXEC, (MEDIUM, LOW, "")),
        ):
            severity = self.level(*levels)
            if kind in taints and severity:
                reason = f"{kind.capitalize()} data is loaded as a pickle, which can run code"
                self.report(check, reason, severity, frame, node)

    def unsafe_model(self, frame: Frame, node) -> None:
        """torch.load(..., weights_only=False) turns off PyTorch's safe loader.

        Loading a model is what such packages are for, once asked. Doing it unsafely as
        soon as the package is imported runs whatever the model file holds.
        """
        if self.automatic:
            self.report(
                UNSAFE_PICKLE,
                "A model is loaded with PyTorch's safe loader turned off, which runs "
                "any code it holds,",
                MEDIUM,
                frame,
                node,
            )

    def unresolved(self, what: str, frame: Frame, node) -> None:
        self.report(
            DYNAMIC_TARGET,
            "Code that could not be worked out is run"
            if what == "code"
            else f"A call to an unknown {what} happens",
            self.level(MEDIUM, LOW, ""),
            frame,
            node,
        )

    def runs_file(self, path: str, frame: Frame, node) -> None:
        taints = self.stored(path, [path])
        if not self.executes(taints, frame, node):
            self.report(
                DYNAMIC_TARGET,
                "A file that is not known Python source is run as Python code",
                self.level(MEDIUM, LOW, ""),
                frame,
                node,
            )

    def native_call(self, name: str, values: list[Value], frame: Frame, node) -> None:
        if name.rpartition(".")[2] not in _NATIVE_MEMORY:
            return
        source = self.flow.files.get(self.flow.place(frame, node)[0], b"")
        if not _RUNS_MEMORY.search(source):
            return
        taints = self.flow.all_taints(values)
        for kind, check in (("downloaded", REMOTE_EXEC), ("decoded", DECODED_EXEC)):
            if kind in taints:
                self.report(
                    check,
                    f"{kind.capitalize()} data is passed to native memory functions",
                    self.level(HIGH, MEDIUM, MEDIUM),
                    frame,
                    node,
                )
                return
