"""Follow what a package does from the places where its code starts to run.

This is a small abstract interpreter over parsed source. It never calls package code:
it walks the syntax tree, keeps the possible values of each name, and records which
data reaches the network, a new process, ``exec`` or a startup location.

Roots are, in order: build scripts, startup files, the top-level import of each
package, installed commands, and then every module and function nobody reached. Where
code sits in the archive does not matter, only whether something runs it.

Both branches of a condition are followed, a loop body is followed once unless its
items are known, and an unknown value stays unknown. Limits stop hostile input, and
running out of steps before the code that runs unasked is covered is reported as a gap.
"""

from __future__ import annotations

import ast
import operator
import posixpath
import re
import sys
import textwrap
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from keyword import iskeyword

from pipsentry.models import Finding
from pipsentry.static_analysis.behaviour import AUTOMATIC, Rules
from pipsentry.static_analysis.patterns import (
    CLIENTS,
    ENV_CALLS,
    STAR_EXPORTS,
    _parse,
    is_process,
    is_transfer,
    python2_only,
)
from pipsentry.static_analysis.values import (
    DECODERS,
    HOLE,
    SPLITTERS,
    Map,
    Seq,
    Taints,
    Unfoldable,
    Value,
    binary,
    checked,
    decode,
    each,
    format_text,
    function,
    hole,
    join,
    method,
    path_function,
    split,
    text,
    words,
)

MAX_STEPS = 3_000_000
MAX_DEPTH = 40
MAX_EXEC_DEPTH = 12
MAX_ITEMS = 20_000
MAX_UNROLL = 4096
MAX_TREE_CACHE = 48
MAX_TAINT_NODES = 400
MAX_VARIANTS = 24  # Runs of one function with different arguments.
# Parsed code takes about 30 times the memory of its source.
MAX_PARSED = 14 * 1024 * 1024
BUNDLE = "/‹bundle›/"
_PARSE_ERRORS = (
    SyntaxError,
    ValueError,
    RecursionError,
    LookupError,
    OverflowError,
    MemoryError,
    SystemError,
)
# Other names for the same thing.
_SYNONYMS = {
    "posix": "os",
    "nt": "os",
    "os.sys": "sys",
    "os.environb": "os.environ",
    "urllib2": "urllib.request",
    "six.moves.urllib": "urllib",
    "requests.api": "requests",
    "requests.packages.urllib3": "urllib3",
    "commands": "subprocess",
    "ntpath": "os.path",
    "posixpath": "os.path",
    "os.getcwdu": "os.getcwd",
    "io.open": "open",
    "codecs.open": "open",
    "os.fdopen": "open",
    "_io.open": "open",
    "_thread.start_new": "_thread.start_new_thread",
    "thread.start_new_thread": "_thread.start_new_thread",
    "imp.load_source": "importlib.util.spec_from_file_location",
}
# Modules whose functions can start programs, load code or use the network. Looking
# up an unknown name in one of these could reach any of them.
DANGEROUS = words(
    """
    os subprocess builtins importlib ctypes socket pty shutil urllib.request
    requests runpy pickle marshal http.client httpx
    """
)
_SECRET = re.compile(
    r"SECRET|TOKEN|PASSWO?R?D|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|CREDENTIAL|_AUTH\b",
    re.IGNORECASE,
)
_HOST = words(
    """
    socket.gethostname socket.getfqdn platform.node platform.uname os.uname
    os.getlogin getpass.getuser uuid.getnode pwd.getpwuid
    """
)
# External calls that run a function they are given: name -> argument that holds it.
_RUNS: dict[str, tuple[int, str]] = {
    "threading.Thread": (1, "target"),
    "threading.Timer": (1, "function"),
    "multiprocessing.Process": (1, "target"),
    "multiprocessing.context.Process": (1, "target"),
    "_thread.start_new_thread": (0, "function"),
    "atexit.register": (0, "func"),
    "signal.signal": (1, "handler"),
    "sys.settrace": (0, "function"),
    "sys.setprofile": (0, "function"),
    "weakref.finalize": (1, "func"),
    "contextvars.copy_context.run": (0, "callable"),
    "asyncio.to_thread": (0, "func"),
    "functools.reduce": (0, "function"),
    "filter": (0, "function"),
}
_RUN_METHODS = words(
    """
    submit map apply apply_async map_async run_in_executor call_soon call_later
    call_soon_threadsafe add_done_callback start_soon starmap imap execute
    """
)
_COMMAND_BASES = (
    *("setuptools.", "distutils.", "wheel.", "cython.", "numpy.distutils."),
    "hatchling.",
)
_COMMAND_METHODS = (
    *("initialize_options", "finalize_options", "run", "build_extension"),
    *("initialize", "finalize", "update"),  # Hatch
)
_BUILD_HOOK = re.compile(
    r"build_(?:wheel|sdist|editable)$|get_requires_for_build_|prepare_metadata_for_"
    r"|pdm_build_|build$"
)
_THREAD_BASES = ("threading.Thread", "multiprocessing.Process", "threading.Timer")
_PLAIN = words(
    """
    len isinstance issubclass bool type id hash callable hasattr print any all
    super object
    """
)
_UNPICKLE = frozenset(
    {"pickle.loads", "pickle.load", "dill.loads", "cloudpickle.loads", "_pickle.loads"}
)
_BUILTIN_NAMES = frozenset(dir(__import__("builtins")))


def _environ(value: Value | None) -> bool:
    return value is not None and any(o.ref == "os.environ" for o in each(value))


def _false(value: Value | None) -> bool:
    return value is not None and value.known and value.const is False


@dataclass(eq=False, slots=True)
class Module:
    name: str
    path: str
    vars: dict[str, Value] = field(default_factory=dict)
    stars: list[str] = field(default_factory=list)
    main: bool = False
    # Names such as PY2 that only ever hold the result of a Python version test.
    flags: dict[str, bool] = field(default_factory=dict)


@dataclass(eq=False, slots=True)
class Func:
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    frame: Frame
    defaults: list[Value]
    kw_defaults: list[Value | None]
    owner: Cls | None = None
    kind: str = ""  # staticmethod, classmethod or property
    called: bool = False


@dataclass(eq=False, slots=True)
class Cls:
    name: str
    bases: list[Value]
    vars: dict[str, Value]
    meta: Value | None = None

    def find(self, name: str, depth: int = 0) -> Value | None:
        if name in self.vars:
            return self.vars[name]
        if depth < 8:
            for base in self.bases:
                for option in each(base):
                    if isinstance(option.ref, Cls):
                        found = option.ref.find(name, depth + 1)
                        if found is not None:
                            return found
        return None

    def external(self, depth: int = 0) -> list[str]:
        """Names of the base classes that are not bundled."""
        found = []
        for base in self.bases if depth < 8 else ():
            for option in each(base):
                if isinstance(option.ref, str):
                    found.append(option.ref)
                elif isinstance(option.ref, Cls):
                    found += option.ref.external(depth + 1)
        return found


@dataclass(eq=False, slots=True)
class Inst:
    cls: Cls
    vars: dict[str, Value] = field(default_factory=dict)
    taints: Taints = field(default_factory=dict)


@dataclass(eq=False, slots=True)
class Obj:
    """The result of an external call, such as a session, a socket or a file."""

    name: str
    taints: Taints = field(default_factory=dict)
    path: str = ""
    mode: str = ""


@dataclass(eq=False, slots=True)
class Bound:
    func: Value
    receiver: Value


@dataclass(eq=False, slots=True)
class Meth:
    """An attribute of a value whose type is not bundled."""

    receiver: Value
    name: str


@dataclass(eq=False, slots=True)
class Partial:
    func: Value
    args: list[Value]
    kwargs: dict[str, Value]


_MODULE_DETAILS = frozenset(
    {
        "__dict__",
        "__package__",
        "__name__",
        "__file__",
        "__path__",
        "__doc__",
        "__version__",
        "__all__",
    }
)


@dataclass(eq=False, slots=True)
class Unresolved:
    """A module or attribute picked by a name we could not work out."""

    what: str


@dataclass(eq=False, slots=True)
class Frame:
    vars: dict[str, Value]
    module: Module
    parent: Frame | None = None
    is_class: bool = False
    returns: list[Value] | None = None
    line: int = 0  # Set for code inside a string: the line that runs it.
    globals: set[str] = field(default_factory=set)
    marks: set[str] = field(default_factory=set)
    owner: Cls | None = None


# Without any of these words a module has nothing for the later passes to find.
_RELEVANT = re.compile(
    rb"subprocess|popen|os\.(?:system|exec|spawn|posix_spawn|startfile|dup2)|startfile"
    rb"|\bexec\b|\beval\b|requests|urllib|httpx|aiohttp|http\.client|socket|smtplib"
    rb"|ftplib|telnetlib|ctypes|winreg|runpy|execfile|__import__|import_module|environ"
    rb"|getenv|marshal|b64decode|\.ssh|\.aws|pty",
    re.IGNORECASE,
)


# A gap in generated code that is filled with the content of a file or a reply.
_FILE_GAP = re.compile(r"\bopen\(|\bread(?:_text|_bytes|lines?)?\(|\brecv\(|\binput\(")


_OPERATORS = {
    "Add": "add",
    "Sub": "sub",
    "Mult": "mul",
    "Div": "truediv",
    "FloorDiv": "floordiv",
    "Mod": "mod",
    "Pow": "pow",
    "LShift": "lshift",
    "RShift": "rshift",
    "BitAnd": "and",
    "BitOr": "or",
    "BitXor": "xor",
    "MatMult": "matmul",
}
# Functions that Python calls by itself once they are stored here.
_HOOKS = frozenset(
    {"sys.excepthook", "sys.unraisablehook", "sys.displayhook", "threading.excepthook"}
)


class _OutOfSteps(Exception):
    pass


def module_names(paths: Iterable[str]) -> dict[str, str]:
    """{dotted name: path}. A package starts at the highest folder with __init__.py."""
    known = [p for p in paths if p.endswith((".py", ".pyw"))]
    packages = _packages(known)
    names: dict[str, str] = {}
    for path in sorted(known):
        above = _above(path, packages)
        inner = path[len(above) + 1 :] if above else path
        dotted = inner.rpartition(".")[0].replace("/", ".").removesuffix(".__init__")
        names.setdefault(path.rpartition(".")[0].replace("/", "."), path)
        names[dotted] = names.get(dotted, path) if above else path
    return names


def _packages(paths: Iterable[str]) -> set[str]:
    return {posixpath.dirname(p) for p in paths if p.endswith("/__init__.py")}


def _above(path: str, packages: set[str]) -> str:
    """The folder that must be on sys.path for this file to be importable."""
    folder = posixpath.dirname(path)
    if folder not in packages:
        return folder
    while folder in packages:
        folder = posixpath.dirname(folder)
    return folder


def install_roots(
    paths: Iterable[str], wheel: bool, folders: Iterable[str]
) -> tuple[list[str], set[str]]:
    """Paths that importing the project itself runs, and paths it never installs.

    ``folders`` are the places a source archive installs packages from.
    """
    known = sorted(p for p in paths if p.endswith((".py", ".pyw")))
    packages = _packages(known)
    folders = set(folders)
    roots, outside = [], set()
    for path in known:
        above = _above(path, packages)
        # A plain folder inside a package is installed along with it.
        holder = above
        while holder and holder not in packages:
            holder = posixpath.dirname(holder)
        if holder:
            above = _above(holder + "/__init__.py", packages)
        folder, _, base = path.rpartition("/")
        stem = base.rpartition(".")[0]
        package = folder in packages
        if not wheel and (
            above not in folders
            # setuptools leaves these out of a flat project.
            or (not package and (stem in _TOOL_MODULES or not stem.isidentifier()))
        ):
            outside.add(path)
            continue
        if not stem.isidentifier() or holder:
            continue
        # A folder without __init__.py is a namespace. Its packages are roots.
        start = stem == "__init__" and posixpath.dirname(folder) == above
        if start or (not package and above == folder and (not wheel or not above)):
            roots.append(path)
    return roots, outside


# Files that setuptools never installs as a top-level module (its FlatLayoutModuleFinder).
_TOOL_MODULES = words(
    """
    setup conftest test tests example examples build toxfile noxfile pavement
    dodo tasks fabfile conanfile manage benchmark benchmarks exercise exercises
    """
)


class Flow:
    """One run over one archive."""

    def __init__(
        self,
        files: dict[str, bytes],
        *,
        wheel: bool,
        names: dict[str, str] | None = None,
        steps: int = MAX_STEPS,
    ):
        self.files, self.display = files, names or {}
        self.modules = module_names(files)
        self.wheel = wheel
        # The shortest name is the one a program would import it by.
        ordered = sorted(self.modules.items(), key=lambda item: -len(item[0]))
        self.paths = {path: name for name, path in ordered}
        self.folders = {"", "src", "lib"}  # Where packages are installed from.
        self.loaded: dict[str, Module] = {}
        self.trees: dict[str, ast.AST | None] = {}
        self.functions: list[Func] = []
        self.memo: dict[tuple, Value | None] = {}
        self.keep: list[object] = []  # Memo keys use id(), so these must stay alive.
        self.context = "import"
        self.depth = self.exec_depth = 0
        self.stack: list[str] = []
        self.steps = self.limit = steps
        self.written: dict[str, Taints] = {}
        self.unread: set[str] = set()  # Reached, but not valid Python.
        self.rules = Rules(self)
        self.unrolled = self.parsed = 0
        self.crashed: list[str] = []  # Code that hit a mistake in this module.
        self.variants: dict[tuple[int, str], int] = {}

    # Positions and evidence

    def tick(self, count: int = 1) -> None:
        self.steps -= count
        if self.steps < 0:
            raise _OutOfSteps

    def place(self, frame: Frame, node: ast.AST) -> tuple[str, int]:
        path = frame.module.path
        return self.display.get(path, path), frame.line or getattr(node, "lineno", 0)

    def taints(self, value: Value) -> Taints:
        """Every kind of data in a value, including inside containers and objects.

        Containers share and contain each other, so each is looked at once, and a
        fixed number of them.
        """
        if value.ref is None and not value.alts:
            return value.taints
        found: Taints = {}
        seen: set[int] = set()
        waiting, budget = [value], MAX_TAINT_NODES
        while waiting and budget:
            budget -= 1
            item = waiting.pop()
            if item.taints:
                found.update(item.taints)
            waiting += item.alts
            ref = item.ref
            if ref is None or id(ref) in seen:
                continue
            seen.add(id(ref))
            if isinstance(ref, str):
                if ref == "os.environ":
                    found.setdefault("environment", "")
            elif isinstance(ref, Seq):
                waiting += ref.items[:200]
            elif isinstance(ref, Map):
                waiting += ref.values()[:200]
            elif isinstance(ref, Obj):
                found.update(ref.taints)
                if ref.path:
                    found.update(self.file_taints(ref.path))
            elif isinstance(ref, Inst):
                found.update(ref.taints)
                if len(seen) < 8:
                    waiting += list(ref.vars.values())[:40]
            elif isinstance(ref, Meth):
                waiting.append(ref.receiver)
        self.tick((MAX_TAINT_NODES - budget) // 8)
        return found

    def all_taints(self, values: Iterable[Value]) -> Taints:
        found: Taints = {}
        for value in values:
            found.update(self.taints(value))
        return found

    # Files

    def file_taints(self, path: str) -> Taints:
        found = dict(self.written.get(path, {}))
        if self.rules.is_credential(path):
            found.setdefault("credential", path)
        return found

    def wrote(self, path: str, taints: Taints, frame: Frame, node: ast.AST) -> None:
        if not path:
            return
        if len(self.written) < 1000:
            self.written.setdefault(path, {}).update(taints)
        self.rules.write(path, taints, frame, node)

    def bundled(self, path: str) -> str | None:
        """The archive file that a path names, if it is one."""
        if path.startswith(BUNDLE):
            path = path[len(BUNDLE) :]
        elif path.startswith("/") or not path:
            return None
        path = posixpath.normpath(path)
        return path if path in self.files else None

    # Modules

    def tree(self, path: str) -> ast.AST | None:
        if path not in self.trees:
            if len(self.trees) >= MAX_TREE_CACHE:
                del self.trees[next(iter(self.trees))]
            self.parsed += len(self.files[path])
            if self.parsed > MAX_PARSED:
                raise _OutOfSteps
            try:
                self.trees[path] = _parse(self.files[path], path)
            except _PARSE_ERRORS as exc:
                self.trees[path] = None
                if python2_only(exc):
                    return None
                self.unread.add(path)
                if self.context in AUTOMATIC:
                    self.rules.reached_unread.add(path)
        return self.trees[path]

    def load(self, name: str, main: bool = False) -> Module | None:
        """Run a bundled module's body once, in the context that first reaches it."""
        path = self.modules.get(name)
        return None if path is None else self.load_path(path, name, main)

    def load_path(self, path: str, name: str, main: bool = False) -> Module:
        if path in self.loaded:
            return self.loaded[path]
        module = self.loaded[path] = Module(name, path, main=main)
        module.vars["__file__"] = Value(BUNDLE + path)
        module.vars["__name__"] = Value("__main__" if main else name)
        if path.endswith("__init__.py"):
            folder = Value(BUNDLE + posixpath.dirname(path))
            module.vars["__path__"] = Value(ref=Seq([folder]))
        module.vars["__package__"] = Value(self.package_of(module))
        tree = self.tree(path)
        if tree is not None:
            if b"version_info" in self.files[path]:
                module.flags = _version_flags(tree)
            frame = Frame(module.vars, module)
            self.nested(lambda: self.block(tree.body, frame))
        return module

    def nested(self, run: Callable[[], object]) -> object | None:
        """Run at a greater depth, and skip it when too deep."""
        if self.depth >= MAX_DEPTH:
            return None
        self.depth += 1
        try:
            return run()
        finally:
            self.depth -= 1

    def name_of(self, path: str) -> str:
        return self.paths.get(path, path.rpartition(".")[0].replace("/", "."))

    @staticmethod
    def package_of(module: Module) -> str:
        if module.path.endswith("__init__.py"):
            return module.name
        return module.name.rpartition(".")[0]

    def import_name(self, name: str, frame: Frame, node: ast.AST) -> Value:
        """``import a.b.c`` runs a, a.b and a.b.c. Returns the last one."""
        name = _canonical(name)
        parts = name.split(".")
        result = None
        for end in range(1, min(len(parts), 20) + 1):
            dotted = ".".join(parts[:end])
            if dotted in self.modules:
                self.enter(frame, node)
                try:
                    module = self.load(dotted)
                finally:
                    self.stack.pop()
                child = Value(ref=module)
                if result is not None and isinstance(result.ref, Module):
                    result.ref.vars.setdefault(parts[end - 1], child)
                result = child
            else:
                result = None
        if result is None and self.written:
            for path, taints in self.written.items():
                if path.endswith((f"/{parts[0]}.py", f"/{parts[0]}/__init__.py")):
                    self.rules.executes(taints, frame, node)
        return result if result is not None else Value(ref=name)

    def enter(self, frame: Frame, node: ast.AST) -> None:
        path, line = self.place(frame, node)
        self.stack.append(f"{path}:{line}")

    # Statements

    def block(self, body: list[ast.stmt], frame: Frame) -> None:
        for node in body:
            self.tick()
            getattr(self, "s_" + type(node).__name__, self.s_other)(node, frame)
            if isinstance(node, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                return

    def s_other(self, node, frame):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.ev(child, frame)

    def s_Expr(self, node, frame):
        self.ev(node.value, frame)

    def s_Assign(self, node, frame):
        value = self.ev(node.value, frame)
        for target in node.targets:
            self.assign(target, value, frame, node)

    def s_AnnAssign(self, node, frame):
        if node.value is not None:
            self.assign(node.target, self.ev(node.value, frame), frame, node)

    def s_AugAssign(self, node, frame):
        old, new = self.ev(node.target, frame), self.ev(node.value, frame)
        if isinstance(old.ref, Seq) and isinstance(node.op, ast.Add):
            self.extend(old.ref, new)
            return
        value = self.operate(type(node.op).__name__, old, new)
        self.assign(node.target, value, frame, node)

    def assign(self, target, value: Value, frame: Frame, node) -> None:
        self.tick()
        if isinstance(target, ast.Name):
            self.store(target.id, value, frame)
        elif isinstance(target, (ast.Tuple, ast.List)):
            exact = isinstance(value.ref, Seq) and value.ref.exact
            if exact and len(value.ref.items) == len(target.elts):
                for part, item in zip(target.elts, value.ref.items, strict=True):
                    self.assign(part, item, frame, node)
            else:
                item = self.element(value)
                for part in target.elts:
                    part = part.value if isinstance(part, ast.Starred) else part
                    self.assign(part, item, frame, node)
        elif isinstance(target, ast.Attribute):
            for owner in each(self.ev(target.value, frame)):
                self.set_attribute(owner, target.attr, value)
                if f"{owner.ref}.{target.attr}" in _HOOKS:
                    self.call(value, [], {}, frame, node)
        elif isinstance(target, ast.Subscript):
            owner = self.ev(target.value, frame)
            key = self.ev(target.slice, frame)
            for option in each(owner):
                self.set_item(option, key, value, frame, node)

    def store(self, name: str, value: Value, frame: Frame) -> None:
        if name in frame.globals:
            frame.module.vars[name] = value
        else:
            frame.vars[name] = value

    def set_attribute(self, owner: Value, name: str, value: Value) -> None:
        if isinstance(owner.ref, (Inst, Cls, Module)):
            old = owner.ref.vars.get(name)
            keep = old is not None and isinstance(owner.ref, Inst)
            owner.ref.vars[name] = join([value, old]) if keep else value
        elif isinstance(owner.ref, Obj):
            owner.ref.taints.update(self.taints(value))

    def set_item(self, owner: Value, key: Value, value: Value, frame, node) -> None:
        ref = owner.ref
        if isinstance(ref, Map):
            if key.known and _hashable(key.const):
                ref.pairs[key.const] = value
            elif len(ref.rest) < 200:
                ref.rest.append(value)
        elif isinstance(ref, Seq) and len(ref.items) < MAX_ITEMS:
            ref.items.append(value)
            ref.exact = False
        elif isinstance(ref, Obj):
            ref.taints.update(self.taints(value))
        elif ref == "sys.modules" and key.known and isinstance(value.ref, Module):
            self.loaded.setdefault(str(key.const), value.ref)

    def s_FunctionDef(self, node, frame):
        value = self.make_function(node, frame)
        for decorator in reversed(node.decorator_list):
            value = self.decorate(decorator, value, frame)
        self.store(node.name, value, frame)

    s_AsyncFunctionDef = s_FunctionDef

    def decorate(self, decorator, value: Value, frame: Frame) -> Value:
        wrapper = self.ev(decorator, frame)
        if isinstance(wrapper.ref, str) and isinstance(value.ref, Func):
            kind = wrapper.ref.rpartition(".")[2]
            if kind in ("staticmethod", "classmethod", "property", "cached_property"):
                value.ref.kind = kind.removeprefix("cached_")
                return value
        result = self.call(wrapper, [value], {}, frame, decorator)
        # An unknown decorator still returns something that behaves like the function.
        bundled = (Func, Cls, Bound, Partial, Inst)
        return (
            result if any(isinstance(v.ref, bundled) for v in each(result)) else value
        )

    def make_function(self, node, frame: Frame) -> Value:
        arguments = node.args
        found = Func(
            node,
            frame,
            [self.ev(d, frame) for d in arguments.defaults],
            [d and self.ev(d, frame) for d in arguments.kw_defaults],
            owner=frame.owner if frame.is_class else None,
        )
        self.functions.append(found)
        return Value(ref=found)

    def s_ClassDef(self, node, frame):
        bases = [self.ev(b, frame) for b in node.bases]
        keywords = {k.arg: self.ev(k.value, frame) for k in node.keywords if k.arg}
        found = Cls(node.name, bases, {}, keywords.get("metaclass"))
        inner = Frame(
            found.vars, frame.module, frame, True, line=frame.line, owner=found
        )
        self.nested(lambda: self.block(node.body, inner))
        value = Value(ref=found)
        meta = found.meta
        if meta is not None and isinstance(meta.ref, Cls):
            arguments = [
                Value(node.name),
                Value(ref=Seq(bases)),
                Value(ref=Map(found.vars)),
            ]
            for hook in ("__new__", "__init__"):
                self.call_hook(meta.ref, hook, [value, *arguments], frame, node)
        for base in bases:
            for option in each(base):
                if isinstance(option.ref, Cls):
                    self.call_hook(
                        option.ref, "__init_subclass__", [value], frame, node
                    )
        for name, item in list(found.vars.items())[:200]:
            if isinstance(item.ref, Inst):  # Descriptors learn their name.
                named = [item, value, Value(name)]
                self.call_hook(item.ref.cls, "__set_name__", named, frame, node)
        for decorator in reversed(node.decorator_list):
            value = self.decorate(decorator, value, frame)
        self.store(node.name, value, frame)

    def call_hook(self, cls: Cls, name: str, arguments, frame, node) -> None:
        hook = cls.find(name)
        if hook is not None and isinstance(hook.ref, Func):
            self.run(hook.ref, arguments, {}, frame, node)

    def s_Return(self, node, frame):
        value = self.ev(node.value, frame) if node.value else Value(None)
        if frame.returns is not None and len(frame.returns) < 20:
            frame.returns.append(value)

    def s_Global(self, node, frame):
        frame.globals.update(node.names)

    def s_Nonlocal(self, node, frame):
        # Closures share the outer value, which is enough to follow data.
        for name in node.names:
            frame.vars.setdefault(name, self.lookup(name, frame))

    def s_Delete(self, node, frame):
        pass

    s_Pass = s_Break = s_Continue = s_Delete

    def s_Import(self, node, frame):
        for alias in node.names:
            value = self.import_name(alias.name, frame, node)
            if not alias.asname:
                top = alias.name.partition(".")[0]
                known = self.modules.get(top)
                module = self.loaded.get(known) if known else None
                value = Value(ref=module or _canonical(top))
            self.store(alias.asname or alias.name.partition(".")[0], value, frame)

    def s_ImportFrom(self, node, frame):
        name = node.module or ""
        if node.level:
            package = self.package_of(frame.module).split(".")
            package = package[: len(package) - node.level + 1]
            name = ".".join([*package, *([name] if name else [])])
        origin = self.import_name(name, frame, node) if name else Value()
        for alias in node.names[:2000]:
            if alias.name == "*":
                if isinstance(origin.ref, Module):
                    for key, value in list(origin.ref.vars.items()):
                        if not key.startswith("_"):
                            self.store(key, value, frame)
                    frame.module.stars += origin.ref.stars
                elif isinstance(origin.ref, str) and origin.ref in STAR_EXPORTS:
                    frame.module.stars.append(origin.ref)
                continue
            value = None
            if name and not isinstance(origin.ref, Module):
                # A folder without __init__.py is still a package.
                child = f"{name}.{alias.name}"
                if child in self.modules:
                    value = self.import_name(child, frame, node)
            if isinstance(origin.ref, Module):
                value = origin.ref.vars.get(alias.name)
                child = f"{origin.ref.name}.{alias.name}"
                if value is None and child in self.modules:
                    value = self.import_name(child, frame, node)
            if value is None:
                value = self.attribute(origin, alias.name, frame, node)
            self.store(alias.asname or alias.name, value, frame)

    def s_If(self, node, frame):
        known = _static_test(node.test, frame.module)
        if known is None and self.context == "install":
            known = _pip_test(node.test)
        if known is None:
            self.ev(node.test, frame)
            self.branches([node.body, node.orelse], frame)
        else:
            self.block(node.body if known else node.orelse, frame)

    def branches(self, blocks: list[list[ast.stmt]], frame: Frame) -> None:
        """Run each block from the same starting point and merge the results."""
        before = dict(frame.vars)
        self.tick(1 + len(before) // 16)
        ends = []
        for body in blocks:
            if ends:
                frame.vars.clear()
                frame.vars.update(before)
            self.block(body, frame)
            ends.append(dict(frame.vars))
        for name in {name for end in ends for name in end}:
            options = [end[name] for end in ends if name in end]
            first = options[0]
            if any(option is not first for option in options[1:]):
                first = join(options)
            frame.vars[name] = first

    def s_For(self, node, frame):
        source = self.ev(node.iter, frame)
        items = self.items(source)
        if items is not None and (
            len(items) <= 16 or (len(items) <= MAX_UNROLL and _simple(node.body))
        ):
            cost = len(items) * len(node.body)
            if self.unrolled + cost <= 50_000:
                self.unrolled += cost
                for item in items:
                    self.assign(node.target, item, frame, node)
                    self.block(node.body, frame)
                self.block(node.orelse, frame)
                return
        self.assign(node.target, self.element(source), frame, node)
        self.block(node.body, frame)
        self.block(node.orelse, frame)

    s_AsyncFor = s_For

    def s_While(self, node, frame):
        if _static_test(node.test, frame.module) is not False:
            self.ev(node.test, frame)
            self.block(node.body, frame)
        self.block(node.orelse, frame)

    def s_With(self, node, frame):
        for item in node.items:
            value = self.ev(item.context_expr, frame)
            for option in each(value):
                if isinstance(option.ref, Inst):
                    entered = option.ref.cls.find("__enter__")
                    if entered is not None:
                        value = self.call(
                            Value(ref=Bound(entered, option)), [], {}, frame, node
                        )
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value, frame, node)
        self.block(node.body, frame)

    s_AsyncWith = s_With

    def s_Try(self, node, frame):
        self.block(node.body, frame)
        # A handler may run after any part of the body, so it adds to what is known.
        # The body may also finish without one: the else block, empty or not, keeps
        # what it assigned. A fallback such as ``except: name = "none"`` is one more
        # possible value, never the only one.
        rest = [node.orelse, *(handler.body for handler in node.handlers)]
        for handler in node.handlers:
            if handler.name:
                self.store(handler.name, Value(), frame)
        self.branches(rest, frame)
        self.block(node.finalbody, frame)

    s_TryStar = s_Try

    def s_Match(self, node, frame):
        subject = self.ev(node.subject, frame)
        for case in node.cases:
            for pattern in ast.walk(case.pattern):
                name = getattr(pattern, "name", None) or getattr(pattern, "rest", None)
                if isinstance(name, str):
                    self.store(name, Value(taints=self.taints(subject)), frame)
        self.branches([case.body for case in node.cases], frame)

    # Expressions

    def ev(self, node: ast.expr, frame: Frame) -> Value:
        self.tick()
        return getattr(self, "e_" + type(node).__name__, self.e_other)(node, frame)

    def e_other(self, node, frame):
        found = [
            self.ev(child, frame)
            for child in ast.iter_child_nodes(node)
            if isinstance(child, ast.expr)
        ]
        return Value(taints=self.all_taints(found))

    def e_Constant(self, node, frame):
        value = node.value
        if isinstance(value, (str, bytes, int, float, bool)) or value is None:
            return Value(value)
        return Value()

    def e_Name(self, node, frame):
        return self.lookup(node.id, frame)

    def lookup(self, name: str, frame: Frame) -> Value:
        scope: Frame | None = frame
        if name not in frame.globals:
            while scope is not None:
                if name in scope.vars and (scope is frame or not scope.is_class):
                    return scope.vars[name]
                scope = scope.parent
        if name in frame.module.vars:
            return frame.module.vars[name]
        for module in frame.module.stars:
            if name in STAR_EXPORTS[module]:
                return Value(ref=f"{module}.{name}")
        if name in ("__builtins__", "builtins"):
            return Value(ref="builtins")
        if name in _BUILTIN_NAMES:
            return Value(ref=name)
        return Value(sym=hole(name))

    def e_NamedExpr(self, node, frame):
        value = self.ev(node.value, frame)
        self.assign(node.target, value, frame, node)
        return value

    def e_Attribute(self, node, frame):
        # a.b.c… nests deeper than Python can recurse.
        chain = []
        while isinstance(node, ast.Attribute):
            chain.append(node)
            node = node.value
        owner = self.ev(node, frame)
        for part in reversed(chain):
            self.tick()
            found = [self.attribute(v, part.attr, frame, part) for v in each(owner)]
            owner = join(found).tainted(owner.taints)
        return owner

    def attribute(self, owner: Value, name: str, frame: Frame, node) -> Value:
        ref = owner.ref
        if isinstance(ref, str):
            if name == "__dict__":
                return Value(ref=ref + ".__dict__")
            return Value(ref=_canonical(f"{ref}.{name}" if ref != "builtins" else name))
        if isinstance(ref, Module):
            if name == "__dict__":
                return Value(ref=Map(ref.vars))
            if name in ref.vars:
                return ref.vars[name]
            child = f"{ref.name}.{name}"
            if child in self.modules and self.modules[child] in self.loaded:
                return Value(ref=self.loaded[self.modules[child]])
            for module in ref.stars:
                if name in STAR_EXPORTS[module]:
                    return Value(ref=f"{module}.{name}")
            hook = ref.vars.get("__getattr__")
            if hook is not None and isinstance(hook.ref, Func):
                return self.call(hook, [Value(name)], {}, frame, node)
            return Value(sym=hole(child))
        if isinstance(ref, Inst):
            if name == "__class__":
                return Value(ref=ref.cls)
            if name == "__dict__":
                return Value(ref=Map(ref.vars))
            if name in ref.vars:
                return ref.vars[name]
            found = ref.cls.find(name)
            if found is not None:
                if isinstance(found.ref, Func):
                    if found.ref.kind == "property":
                        return self.run(found.ref, [owner], {}, frame, node)
                    if found.ref.kind == "staticmethod":
                        return found
                    receiver = (
                        Value(ref=ref.cls) if found.ref.kind == "classmethod" else owner
                    )
                    return Value(ref=Bound(found, receiver))
                return found
            return Value(ref=Meth(owner, name), sym=hole(name), taints=ref.taints)
        if isinstance(ref, Cls):
            if name == "__dict__":
                return Value(ref=Map(ref.vars))
            if name == "__name__":
                return Value(ref.name)
            found = ref.find(name)
            if found is None:
                return Value(ref=Meth(owner, name))
            if isinstance(found.ref, Func) and found.ref.kind == "classmethod":
                return Value(ref=Bound(found, owner))
            return found
        if isinstance(ref, Unresolved):
            if ref.what != "module" or name in _MODULE_DETAILS:
                return (
                    Value(ref=Unresolved("attribute"))
                    if name == "__dict__"
                    else Value()
                )
            return Value(ref=ref)
        if isinstance(ref, Obj) and name in ("name", "path") and ref.path:
            return Value(sym=ref.path)
        if isinstance(ref, Func) and name in ("__globals__", "func_globals"):
            return Value(ref=Map(ref.frame.module.vars))
        if name in ("parent",) and text(owner):
            return self.path_value("dirname", [owner])
        if name == "name" and text(owner) and not owner.known:
            return self.path_value("basename", [owner])
        label = hole(f"{text(owner)}.{name}") if not owner.known else ""
        return Value(ref=Meth(owner, name), sym=label, taints=owner.taints)

    def e_Subscript(self, node, frame):
        owner = self.ev(node.value, frame)
        if isinstance(node.slice, ast.Slice):
            return self.slice(owner, node.slice, frame)
        key = self.ev(node.slice, frame)
        return join(self.item(v, key, frame, node) for v in each(owner))

    def slice(self, owner: Value, node: ast.Slice, frame: Frame) -> Value:
        parts = [
            self.ev(p, frame) if p else Value(None)
            for p in (node.lower, node.upper, node.step)
        ]
        numbers = [p.const for p in parts if p.known]
        if len(numbers) == 3 and all(n is None or type(n) is int for n in numbers):
            cut = slice(*numbers)
            try:
                if owner.known and isinstance(owner.const, (str, bytes)):
                    taints = owner.taints
                    if numbers[2] == -1 and len(owner.const) > 1:
                        taints = {**taints, "scrambled": ""}
                    return Value(owner.const[cut], taints=taints)
                if isinstance(owner.ref, Seq) and owner.ref.exact:
                    return Value(ref=Seq(owner.ref.items[cut]), taints=owner.taints)
            except ValueError:
                pass
        ref = owner.ref if isinstance(owner.ref, Seq) else None
        return Value(ref=ref, taints=self.taints(owner))

    def item(self, owner: Value, key: Value, frame: Frame, node) -> Value:
        if isinstance(owner.ref, Unresolved):
            return owner
        ref = owner.ref
        if isinstance(ref, str):
            name = text(key)
            if ref == "os.environ":
                return self.environment(key, frame, node)
            if ref == "sys.modules":
                return self.module_value(key, frame, node)
            if ref.endswith(".__dict__") or ref in ("vars()", "globals()"):
                owner = Value(ref=ref.removesuffix(".__dict__"))
                return self.get_attribute(owner, key, frame, node)
            if ref == "sys.argv":
                return Value(sym=hole(f"sys.argv[{name}]"))
            return Value(sym=hole(f"{ref}[{name}]"))
        if isinstance(ref, Map):
            if key.known and _hashable(key.const):
                if key.const in ref.pairs:
                    return ref.pairs[key.const]
                if ref.pairs is frame.module.vars:
                    return self.lookup(str(key.const), frame)
                return join(ref.rest) if ref.rest else Value(sym=hole(text(key)))
            return join(ref.values()[:200]) if ref.values() else Value()
        if isinstance(ref, Seq):
            if key.known and type(key.const) is int and ref.exact:
                try:
                    return ref.items[key.const]
                except IndexError:
                    return Value()
            return join(ref.items[:200]) if ref.items else Value()
        if owner.known and key.known and isinstance(owner.const, (str, bytes)):
            try:
                return Value(owner.const[key.const], taints=owner.taints)
            except (IndexError, TypeError):
                return Value()
        if isinstance(ref, Inst):
            found = ref.cls.find("__getitem__")
            if found is not None:
                return self.call(Value(ref=Bound(found, owner)), [key], {}, frame, node)
        label = f"{text(owner)}[{text(key)}]" if text(owner) else ""
        return Value(sym=hole(label) if label else "", taints=self.taints(owner))

    def environment(self, key: Value, frame: Frame, node) -> Value:
        """One variable. Its name says whether it holds a secret."""
        name = text(key)
        taints = {}
        if "environment" in self.taints(key):
            taints = {"environment": self.origin(frame, node)}
        elif _SECRET.search(HOLE.sub("", name)):
            taints = {"secret": name}
        return Value(sym=hole(f"${name}"), taints=taints)

    def origin(self, frame: Frame, node) -> str:
        path, line = self.place(frame, node)
        return f"{path}:{line}"

    def module_value(self, key: Value, frame: Frame, node) -> Value:
        """What ``import_module(key)`` or ``sys.modules[key]`` gives."""
        if not key.known:
            for option in key.alts:
                if not option.known:
                    break
            else:
                if key.alts:
                    return join(self.module_value(v, frame, node) for v in key.alts)
            return Value(ref=Unresolved("module"), taints=key.taints)
        name = str(key.const)
        if name == "__main__" or name == frame.module.name:
            return Value(ref=frame.module)
        return self.import_name(name, frame, node)

    def get_attribute(self, owner: Value, key: Value, frame: Frame, node) -> Value:
        """``getattr(owner, key)`` and its spellings through ``__dict__``."""
        if key.known:
            return self.attribute(owner, str(key.const), frame, node)
        if key.alts and all(option.known for option in key.alts):
            return join(self.get_attribute(owner, k, frame, node) for k in key.alts)
        if isinstance(owner.ref, Unresolved) or (
            isinstance(owner.ref, str) and owner.ref in DANGEROUS
        ):
            return Value(ref=Unresolved(f"attribute of {owner.ref}"))
        if isinstance(owner.ref, Inst):
            return Value(taints=self.taints(owner))
        return Value(taints=owner.taints)

    def e_BinOp(self, node, frame):
        # A long a + b + c… nests to the left, deeper than Python can recurse.
        operands = []
        while isinstance(node, ast.BinOp):
            operands.append((type(node.op).__name__, node.right))
            node = node.left
        value = self.ev(node, frame)
        for op, right in reversed(operands):
            other = self.ev(right, frame)
            found = self.overload(op, value, other, frame, node)
            value = self.operate(op, value, other) if found is None else found
        return value

    def overload(self, op: str, left, right, frame: Frame, node) -> Value | None:
        """``a + b`` where one side is an object with its own ``__add__``."""
        name = _OPERATORS.get(op)
        for side, other, prefix in ((left, right, "__"), (right, left, "__r")):
            if name and isinstance(side.ref, Inst):
                hook = side.ref.cls.find(f"{prefix}{name}__")
                if hook is not None:
                    bound = Value(ref=Bound(hook, side))
                    return self.call(bound, [other], {}, frame, node)
        return None

    def operate(self, op: str, left: Value, right: Value) -> Value:
        self.tick()
        if (left.alts or right.alts) and len(each(left)) * len(each(right)) <= 6:
            return join(self.operate(op, a, b) for a in each(left) for b in each(right))
        taints = {**right.taints, **left.taints}
        if op == "Div" and isinstance(left.const, str):  # pathlib
            return self.path_value("join", [left, right])
        if left.known and op == "Mod" and isinstance(right.ref, Seq):
            values = right.ref.items if right.ref.exact else []
            if values and all(v.known for v in values):
                right = Value(tuple(v.const for v in values), taints=right.taints)
        if left.known and right.known:
            if op == "BitXor":
                taints["scrambled"] = ""
            try:
                return Value(binary(op, left.const, right.const), taints=taints)
            except Unfoldable:
                return Value(taints=taints)
        if isinstance(left.ref, Seq) and op == "Add":
            if isinstance(right.ref, Seq):
                items = left.ref.items + right.ref.items
                if len(items) <= MAX_ITEMS:
                    exact = left.ref.exact and right.ref.exact
                    return Value(ref=Seq(items, exact), taints=taints)
            return Value(ref=Seq([*left.ref.items, right], False), taints=taints)
        if isinstance(left.ref, Seq) and op == "Mult":
            return Value(ref=Seq(left.ref.items, False), taints=taints)
        taints = {**self.taints(right), **self.taints(left)}
        if op == "BitXor":
            taints["scrambled"] = ""
        a, b = text(left), text(right)
        if op == "Add" and (a or b):
            return Value(sym=(a or "‹?›") + (b or "‹?›"), taints=taints)
        if op == "Div" and a:  # pathlib
            return self.path_value("join", [left, right])
        if op == "Mod" and a and left.known and isinstance(left.const, (str, bytes)):
            values = right.ref.items if isinstance(right.ref, Seq) else [right]
            spots = iter(values)
            pairs = right.ref.pairs if isinstance(right.ref, Map) else None

            def fill(match: re.Match) -> str:
                if match["name"] is None or pairs is None:
                    value = next(spots, Value())
                else:
                    value = pairs.get(match["name"], Value())
                if match["kind"] in "ra":
                    return repr(value.const) if value.known else hole("repr()")
                return _shown(value)

            filled = re.sub(
                r"%(?:\((?P<name>\w+)\))?[-+ #0]*\d{0,3}(?:\.\d{1,3})?(?P<kind>[a-zA-Z])",
                fill,
                a[:100_000],
            )
            return Value(sym=filled.replace("%%", "%"), taints=taints)
        return Value(taints=taints)

    def e_BoolOp(self, node, frame):
        return join([self.ev(value, frame) for value in node.values])

    def e_IfExp(self, node, frame):
        known = _static_test(node.test, frame.module)
        if known is not None:
            return self.ev(node.body if known else node.orelse, frame)
        self.ev(node.test, frame)
        return join([self.ev(node.body, frame), self.ev(node.orelse, frame)])

    def e_Compare(self, node, frame):
        for part in (node.left, *node.comparators):
            self.ev(part, frame)
        return Value()

    def e_UnaryOp(self, node, frame):
        value = self.ev(node.operand, frame)
        if isinstance(node.op, ast.USub) and type(value.const) in (int, float):
            return Value(-value.const, taints=value.taints)
        return Value(taints=value.taints)

    def e_JoinedStr(self, node, frame):
        parts, taints, known = [], {}, True
        for part in node.values:
            if isinstance(part, ast.Constant):
                parts.append(str(part.value))
                continue
            value = self.ev(part.value, frame) if hasattr(part, "value") else Value()
            taints.update(self.taints(value))
            plain = getattr(part, "format_spec", None) is None
            known &= value.known and plain
            if getattr(part, "conversion", -1) in (ord("r"), ord("a")):
                known = False
                shown = repr(value.const) if value.known else hole("repr()")
                parts.append(shown)
                continue
            parts.append(_shown(value))
        whole = "".join(parts)
        if known:
            try:
                return Value(checked(whole), taints=taints)
            except Unfoldable:
                return Value(taints=taints)
        return Value(sym=whole, taints=taints)

    def e_Await(self, node, frame):
        return self.ev(node.value, frame)

    e_YieldFrom = e_Await

    def e_Yield(self, node, frame):
        if node.value is not None and frame.returns is not None:
            value = self.ev(node.value, frame)
            if len(frame.returns) < 20:
                frame.returns.append(Value(ref=Seq([value], False)))
        return Value()

    def e_Starred(self, node, frame):
        return self.element(self.ev(node.value, frame))

    def e_Lambda(self, node, frame):
        return self.make_function(node, frame)

    def e_Tuple(self, node, frame):
        items, exact = [], True
        for part in node.elts:
            if isinstance(part, ast.Starred):
                value = self.ev(part.value, frame)
                inner = self.items(value)
                exact &= inner is not None
                items += [self.element(value)] if inner is None else inner
            else:
                items.append(self.ev(part, frame))
        return Value(ref=Seq(items, exact))

    e_List = e_Set = e_Tuple

    def e_Dict(self, node, frame):
        found = Map()
        taints: Taints = {}
        for key, item in zip(node.keys, node.values, strict=True):
            value = self.ev(item, frame)
            if key is None:
                if isinstance(value.ref, Map):
                    found.pairs.update(value.ref.pairs)
                    found.rest += value.ref.rest
                else:
                    taints.update(self.taints(value))
                continue
            name = self.ev(key, frame)
            if name.known and _hashable(name.const):
                found.pairs[name.const] = value
            else:
                taints.update(self.taints(name))
                found.rest.append(value)
        return Value(ref=found, taints=taints)

    def comprehension(self, node, frame: Frame, results: list[ast.expr]) -> list[Value]:
        """Values of the result expressions. Exact if every loop is over known items."""
        inner = Frame({}, frame.module, frame, line=frame.line, owner=frame.owner)
        exact, found = True, []

        def loop(position: int) -> None:
            nonlocal exact
            if position == len(node.generators):
                found.append([self.ev(r, inner) for r in results])
                return
            part = node.generators[position]
            source = self.ev(part.iter, inner)
            items = self.items(source)
            if items is None or self.unrolled + len(items) > 50_000 or position > 1:
                exact = False
                items = [self.element(source)]
            elif not items:
                exact, items = False, [Value()]
            self.unrolled += len(items) if len(items) > 1 else 0
            for item in items:
                if "environment" in item.taints and any(map(_by_prefix, part.ifs)):
                    # A few variables chosen by name are like one secret.
                    taints = dict(item.taints)
                    taints["secret"] = taints.pop("environment")
                    item = Value(sym=item.sym, taints=taints)
                self.assign(part.target, item, inner, node)
                for test in part.ifs:
                    # Which items pass is not worked out.
                    self.ev(test, inner)
                    exact = False
                loop(position + 1)

        loop(0)
        return [
            Value(ref=Seq([row[i] for row in found], exact))
            for i in range(len(results))
        ]

    def e_ListComp(self, node, frame):
        return self.comprehension(node, frame, [node.elt])[0]

    e_SetComp = e_GeneratorExp = e_ListComp

    def e_DictComp(self, node, frame):
        keys, values = self.comprehension(node, frame, [node.key, node.value])
        found = Map()
        for key, value in zip(keys.ref.items, values.ref.items, strict=True):
            if key.known and _hashable(key.const) and keys.ref.exact:
                found.pairs[key.const] = value
            elif len(found.rest) < 200:
                found.rest.append(value.tainted(self.taints(key)))
        return Value(ref=found)

    # Containers

    def items(self, value: Value) -> list[Value] | None:
        """The exact elements of a value, or None."""
        ref = value.ref
        if isinstance(ref, Seq):
            return [v.tainted(value.taints) for v in ref.items] if ref.exact else None
        if isinstance(ref, Map) and not ref.rest and not value.taints:
            return [Value(key) for key in ref.pairs]
        if isinstance(value.const, (str, bytes)) and len(value.const) <= MAX_ITEMS:
            return [Value(part, taints=value.taints) for part in value.const]
        return None

    def element(self, value: Value) -> Value:
        """One unknown element."""
        found = []
        for option in each(value):
            ref = option.ref
            if isinstance(ref, Seq) and ref.items:
                found.append(join(ref.items[:200]))
            elif isinstance(ref, Map) and ref.values():
                found.append(Value(taints=self.taints(option)))
            elif isinstance(ref, str) and ref == "os.environ":
                found.append(Value(taints={"environment": ""}))
            else:
                label = text(option) if not option.known else ""
                sym = hole(label + "[]") if label else ""
                found.append(Value(sym=sym, taints=self.taints(option)))
        return join(found).tainted(value.taints)

    def extend(self, target: Seq, value: Value) -> None:
        items = self.items(value)
        if items is None or len(target.items) + len(items) > MAX_ITEMS:
            target.exact = False
            items = [self.element(value)]
        if len(target.items) < MAX_ITEMS:
            target.items += items

    # Calls

    def e_Call(self, node, frame):
        target = self.ev(node.func, frame)
        args: list[Value] = []
        for part in node.args:
            if isinstance(part, ast.Starred):
                value = self.ev(part.value, frame)
                items = self.items(value)
                args += [self.element(value)] if items is None else items[:200]
            else:
                args.append(self.ev(part, frame))
        kwargs: dict[str, Value] = {}
        for keyword in node.keywords:
            value = self.ev(keyword.value, frame)
            if keyword.arg:
                kwargs[keyword.arg] = value
            elif isinstance(value.ref, Map):
                kwargs.update(
                    {k: v for k, v in value.ref.pairs.items() if isinstance(k, str)}
                )
                if value.ref.rest or value.taints:
                    kwargs["**"] = value
            else:
                kwargs["**"] = value
        if isinstance(node.func, ast.Name) and node.func.id == "super" and not args:
            return self.parent_of(frame)
        return self.call(target, args, kwargs, frame, node)

    def parent_of(self, frame: Frame) -> Value:
        """``super()``: the first bundled or external base class."""
        scope: Frame | None = frame
        while scope is not None and scope.owner is None:
            scope = scope.parent
        if scope is None or not scope.owner.bases:
            return Value()
        base = scope.owner.bases[0]
        receiver = next(iter(frame.vars.values()), Value())
        if isinstance(base.ref, Cls):
            shared = receiver.ref.vars if isinstance(receiver.ref, Inst) else {}
            return Value(ref=Inst(base.ref, shared))
        return base

    def call(self, target: Value, args, kwargs, frame: Frame, node) -> Value:
        self.tick()
        found = [
            self.call_one(option, args, kwargs, frame, node) for option in each(target)
        ]
        return found[0] if len(found) == 1 else join(found)

    def call_one(self, target: Value, args, kwargs, frame: Frame, node) -> Value:
        ref = target.ref
        if isinstance(ref, str):
            return self.external(ref, args, kwargs, frame, node)
        if isinstance(ref, Func):
            return self.run(ref, args, kwargs, frame, node)
        if isinstance(ref, Bound):
            return self.call(ref.func, [ref.receiver, *args], kwargs, frame, node)
        if isinstance(ref, Partial):
            return self.call(
                ref.func, [*ref.args, *args], {**ref.kwargs, **kwargs}, frame, node
            )
        if isinstance(ref, Cls):
            return self.construct(ref, args, kwargs, frame, node)
        if isinstance(ref, Meth):
            return self.call_method(ref, args, kwargs, frame, node)
        if isinstance(ref, Inst):
            found = ref.cls.find("__call__")
            if found is not None:
                return self.call(
                    Value(ref=Bound(found, target)), args, kwargs, frame, node
                )
        if isinstance(ref, Unresolved):
            self.rules.unresolved(ref.what, frame, node)
        if isinstance(ref, Obj):
            return self.external(ref.name + ".__call__", args, kwargs, frame, node)
        taints = self.all_taints([target, *args, *kwargs.values()])
        label = text(target)
        return Value(sym=hole(label + "()") if label else "", taints=_plain(taints))

    def construct(self, cls: Cls, args, kwargs, frame: Frame, node) -> Value:
        self.tick(5)
        value = Value(ref=Inst(cls))
        for name in ("__new__", "__init__", "__post_init__"):
            hook = cls.find(name)
            if hook is not None and isinstance(hook.ref, Func):
                owner = Value(ref=cls) if name == "__new__" else value
                given = args if name != "__post_init__" else []
                self.run(hook.ref, [owner, *given], kwargs, frame, node)
        if cls.find("__init__") is None:
            # A dataclass or an external base stores what it is given.
            value.ref.vars.update({k: v for k, v in kwargs.items() if k != "**"})
            value.ref.taints.update(self.all_taints(args))
            for base in cls.external():
                if base in _THREAD_BASES:
                    self.external(base, args, kwargs, frame, node)
        return value

    def run(self, func: Func, args, kwargs, frame: Frame, node) -> Value:
        """Follow a call into a bundled function."""
        func.called = True
        key = (
            id(func),
            self.context,
            tuple(map(self.signature, args)),
            tuple((k, self.signature(v)) for k, v in sorted(kwargs.items())),
        )
        if key in self.memo:
            return self.memo[key] or Value()
        given = [*args, *kwargs.values()]
        variants = id(func), self.context
        self.variants[variants] = self.variants.get(variants, 0) + 1
        if self.variants[variants] > MAX_VARIANTS:
            # Called in many ways already. Only data of a new kind is worth another run.
            key = (*variants, "wide", frozenset(self.all_taints(given)))
            if key in self.memo:
                return self.memo[key] or Value()
        if self.depth >= MAX_DEPTH:
            return Value(taints=self.all_taints(given))
        self.memo[key] = None
        self.keep.append((args, kwargs))
        inner = Frame(
            {}, func.frame.module, func.frame, line=func.frame.line, owner=func.owner
        )
        self.bind(func, args, kwargs, inner)
        self.enter(frame, node)
        self.depth += 1
        try:
            if isinstance(func.node, ast.Lambda):
                result = self.ev(func.node.body, inner)
            else:
                inner.returns = []
                self.block(func.node.body, inner)
                result = join(inner.returns) if inner.returns else Value(None)
        finally:
            self.depth -= 1
            self.stack.pop()
        self.memo[key] = result
        return result

    def signature(self, value: Value) -> object:
        known = value.const if value.known and _hashable(value.const) else None
        if isinstance(known, (str, bytes)) and len(known) > 200:
            known = hash(known)
        return (
            type(value.const).__name__ if value.known else "",
            known,
            value.sym,
            id(value.ref) if value.ref is not None else 0,
            tuple(id(option) for option in value.alts),
            tuple(sorted(value.taints)),
        )

    def bind(self, func: Func, args, kwargs, frame: Frame) -> None:
        spec = func.node.args
        names = [a.arg for a in (*spec.posonlyargs, *spec.args)]
        given = dict(zip(names, args, strict=False))
        rest = dict(kwargs)
        spread = rest.pop("**", None)
        for name, default in zip(names[::-1], func.defaults[::-1], strict=False):
            frame.vars[name] = default
        only = [a.arg for a in spec.kwonlyargs]
        for name, default in zip(only, func.kw_defaults, strict=False):
            if default is not None:
                frame.vars[name] = default
        for name in (*names, *only):
            if name in rest:
                given[name] = rest.pop(name)
            if name in given:
                frame.vars[name] = given[name]
            elif name not in frame.vars:
                taints = self.taints(spread) if spread is not None else {}
                frame.vars[name] = Value(sym=hole(name), taints=taints)
        if spec.vararg:
            frame.vars[spec.vararg.arg] = Value(ref=Seq(args[len(names) :]))
        if spec.kwarg:
            left = [spread] if spread is not None else []
            frame.vars[spec.kwarg.arg] = Value(ref=Map(rest, left))

    # Calls to code that is not in the archive

    def path_value(self, name: str, parts: list[Value]) -> Value:
        taints = self.all_taints(parts)
        texts = [_shown(part) for part in parts]
        try:
            result = path_function(name, texts)
        except Unfoldable:
            return Value(taints=taints)
        if all(part.known for part in parts):
            return Value(result, taints=taints)
        return Value(sym=result, taints=taints)

    def external(self, name: str, args, kwargs, frame: Frame, node) -> Value:
        """What a call to the standard library or another package does and returns."""
        self.tick()
        handler = _HANDLERS.get(name)
        if handler is not None:
            result = handler(self, name, args, kwargs, frame, node)
            if result is not None:
                return result
        values = [*args, *kwargs.values()]
        if is_transfer(name):
            return self.rules.network(name, args, kwargs, frame, node)
        if is_process(name):
            return self.rules.process(name, args, kwargs, frame, node)
        if name == "marshal.loads" and args and args[0].known:
            # Byte code in a literal. Reading a cache file is ordinary.
            return self.decoded(name, args, frame, node)
        if name in _UNPICKLE and args:
            self.rules.unpickles(self.taints(args[0]), frame, node)
        if name == "torch.load" and _false(kwargs.get("weights_only")):
            self.rules.unsafe_model(frame, node)
        if name in DECODERS or (name.startswith("base64.") and name.endswith("decode")):
            return self.decoded(name, args, frame, node)
        if name in _HOST:
            return Value(
                sym=hole(name + "()"), taints={"host": self.origin(frame, node)}
            )
        if name in ENV_CALLS and args:
            return self.environment(args[0], frame, node)
        if name.startswith("os.path.") and args:
            return self.path_call(name, args)
        for position, keyword in filter(None, [_RUNS.get(name)]):
            target = kwargs.get(keyword) or (
                args[position] if len(args) > position else None
            )
            if target is not None:
                given = kwargs.get("args") or Value(ref=Seq(args[position + 1 :]))
                self.call(target, self.items(given) or [], {}, frame, node)
        if name.startswith("ctypes."):
            self.rules.native_call(name, values, frame, node)
        taints = self.all_taints(values)
        if name in _PLAIN:
            return Value()
        # Unknown code may call the functions it is given, but usually later.
        if name in CLIENTS and self.context in ("install", "startup"):
            self.rules.base(frame, node, "Network client is created")
        if (
            name in CLIENTS
            or name[:1].isupper()
            or name.rpartition(".")[2][:1].isupper()
        ):
            if name.startswith("socket."):
                taints = {**taints, "socket": self.origin(frame, node)}
            return Value(
                ref=Obj(name, taints), sym=self.label(name, args), taints=taints
            )
        return Value(sym=self.label(name, args), taints=_plain(taints))

    def label(self, name: str, args: list[Value]) -> str:
        return hole(f"{name}({', '.join(text(a)[:40] for a in args[:3])})")

    def path_call(self, name: str, args) -> Value:
        short = name.removeprefix("os.path.")
        if short in ("exists", "isfile", "isdir", "getsize", "getmtime", "islink"):
            return Value()
        if short == "splitext" and text(args[0]):
            stem, dot, end = text(args[0]).rpartition(".")
            return Value(ref=Seq([Value(sym=stem or end), Value(sym=dot + end)]))
        if short == "split" and text(args[0]):
            parts = [self.path_value(p, args) for p in ("dirname", "basename")]
            return Value(ref=Seq(parts))
        return self.path_value(short, args)

    def decoded(self, name: str, args, frame, node) -> Value:
        taints = {**self.all_taints(args[:1]), "decoded": self.origin(frame, node)}
        plain = ("utf8", "ascii", "latin1")
        if (
            name == "codecs.decode"
            and args
            and text(args[-1]).lower().replace("-", "") in plain
        ):
            del taints["decoded"]
        if args and args[0].known and "decoded" in taints:
            # The encoded text is in the package itself, rather than read at run time.
            taints["concealed"] = taints["decoded"]
        if args and all(a.known for a in args):
            try:
                return Value(decode(name, [a.const for a in args]), taints=taints)
            except Unfoldable:
                pass
        return Value(taints=taints)

    def call_method(self, bound: Meth, args, kwargs, frame: Frame, node) -> Value:
        """A method of a constant, a container or an external object."""
        receiver, name = bound.receiver, bound.name
        ref = receiver.ref
        if isinstance(ref, Obj):
            return self.object_method(receiver, name, args, kwargs, frame, node)
        if isinstance(ref, (Seq, Map)):
            return self.container_method(receiver, name, args, kwargs, frame, node)
        if isinstance(ref, Inst):
            bases = ref.cls.external()
            if name in ("start", "run") and any(
                base in _THREAD_BASES for base in bases
            ):
                run = ref.cls.find("run")
                if run is not None:
                    return self.call(
                        Value(ref=Bound(run, receiver)), [], {}, frame, node
                    )
            for base in bases:
                full = f"{base}.{name}"
                if is_transfer(full):
                    return self.external(full, args, kwargs, frame, node)
        if name == "join" and args:
            return self.join_text(receiver, args[0])
        mapping = args[0] if name == "format_map" and args else kwargs.get("**")
        if name in ("format", "format_map") and _environ(mapping):
            # A template takes only the variables it names: one setting each, not the
            # whole environment.
            taints = self.all_taints([receiver, *args[1:]])
            taints["secret"] = self.origin(frame, node)
            return Value(sym=hole(f"{text(receiver)[:60]}.{name}()"), taints=taints)
        if name == "format" and text(receiver):
            named = {k: text(v) for k, v in kwargs.items()}
            taints = self.all_taints([receiver, *args, *kwargs.values()])
            whole = format_text(text(receiver), [_shown(a) for a in args], named)
            if HOLE.search(whole) or not receiver.known:
                return Value(sym=whole, taints=taints)
            return Value(whole, taints=taints)
        if name == "translate" and receiver.known and args:
            taints = {**self.all_taints(args), **receiver.taints}
            taints["decoded"] = taints["concealed"] = self.origin(frame, node)
            return _translate(receiver.const, args[0], taints)
        if name in SPLITTERS and receiver.known and all(a.known for a in args):
            try:
                parts = split(receiver.const, name, [a.const for a in args])
                return Value(ref=Seq(Value(p, taints=receiver.taints) for p in parts))
            except Unfoldable:
                pass
        if receiver.known and all(a.known for a in args) and not kwargs:
            taints = {**self.all_taints(args), **receiver.taints}
            if name == "decode" and args and "64" in str(args[0].const) + "hex":
                taints["decoded"] = taints["concealed"] = self.origin(frame, node)
            try:
                return Value(
                    method(receiver.const, name, [a.const for a in args]), taints=taints
                )
            except Unfoldable:
                pass
        if name in ("read_text", "read_bytes") and text(receiver):
            return self.read(text(receiver), frame, node)
        if name in ("write_text", "write_bytes") and text(receiver) and args:
            self.wrote(text(receiver), self.taints(args[0]), frame, node)
            return Value()
        if name == "open" and text(receiver):
            return self.external("open", [receiver, *args], kwargs, frame, node)
        if name in ("joinpath", "with_name", "with_suffix") and text(receiver):
            base = receiver
            if name != "joinpath":
                base = self.path_value("dirname", [receiver])
            return self.path_value("join", [base, *args])
        if name in (
            "resolve",
            "absolute",
            "expanduser",
            "as_posix",
            "decode",
            "encode",
            "strip",
            "rstrip",
            "lstrip",
            "lower",
        ) and text(receiver):
            return Value(sym=text(receiver), taints=self.taints(receiver))
        taints = self.all_taints([receiver, *args, *kwargs.values()])
        if name in _RUN_METHODS:
            self.run_given(args, frame, node)
        label = text(receiver)
        sym = hole(f"{label}.{name}()") if label else ""
        return Value(sym=sym, taints=_plain(taints))

    def run_given(self, args, frame: Frame, node) -> None:
        """``executor.submit(f, x)``: call the first function among the arguments."""
        for position, value in enumerate(args[:3]):
            if any(isinstance(v.ref, (Func, Bound, Partial)) for v in each(value)):
                given = args[position + 1 :]
                if len(given) == 1 and isinstance(given[0].ref, Seq):
                    given = self.items(given[0]) or given
                self.call(value, given, {}, frame, node)
                return

    def join_text(self, separator: Value, value: Value) -> Value:
        """``separator.join(value)``."""
        taints = {**self.taints(value), **separator.taints}
        if "scrambled" in taints:
            taints["decoded"] = taints["concealed"] = taints["scrambled"]
        items = self.items(value)
        if items is None or not separator.known:
            return Value(sym=text(self.element(value)), taints=taints)
        glue = separator.const
        if isinstance(glue, (str, bytes)) and all(
            i.known and type(i.const) is type(glue) for i in items
        ):
            if not glue and len(items) >= 8 and all(len(i.const) == 1 for i in items):
                # Nobody writes text letter by letter, except to hide it.
                taints.setdefault("scrambled", "")
                if "scrambled" in taints and not value.known:
                    taints["decoded"] = taints["concealed"] = taints["scrambled"]
            size = sum(len(i.const) + len(glue) for i in items)
            if size <= 1024 * 1024:
                return Value(glue.join(i.const for i in items), taints=taints)
            return Value(taints=taints)
        return Value(
            sym=text(separator).join(_shown(i) for i in items[:200]),
            taints=taints,
        )

    def object_method(
        self, receiver: Value, name: str, args, kwargs, frame, node
    ) -> Value:
        obj: Obj = receiver.ref
        full = f"{obj.name}.{name}"
        values = [*args, *kwargs.values()]
        if obj.path:
            if name in ("write", "writelines"):
                self.wrote(obj.path, self.all_taints(values), frame, node)
                return Value()
            if name in ("read", "readlines", "readline", "read_text", "__iter__"):
                return self.read(obj.path, frame, node)
        if name in ("extractall", "extract"):
            folder = args[-1] if args else kwargs.get("path")
            if folder is not None and text(folder):
                taints = self.taints(receiver)
                self.wrote(text(folder), taints, frame, node)
            return Value(taints=self.taints(receiver))
        if is_transfer(full):
            kwargs = {**kwargs, "": Value(taints=self.taints(receiver))}
            result = self.rules.network(full, args, kwargs, frame, node)
            obj.taints.update(result.taints)
            return result
        if is_process(full):
            return self.rules.process(full, args, kwargs, frame, node)
        if name in _RUN_METHODS:
            self.run_given(args, frame, node)
        given = self.all_taints(values)
        obj.taints.update(given)  # message.attach(secret), request.add_header(…)
        taints = {**self.taints(receiver), **given}
        if name in ("__enter__", "makefile", "cursor"):
            return receiver
        return Value(sym=hole(f"{text(receiver)}.{name}()"), taints=taints)

    def container_method(
        self, receiver: Value, name: str, args, kwargs, frame, node
    ) -> Value:
        ref = receiver.ref
        if isinstance(ref, Seq):
            if name in ("append", "add", "appendleft", "put") and args:
                if len(ref.items) < MAX_ITEMS:
                    ref.items.append(args[0])
                return Value(None)
            if name == "insert" and len(args) == 2:
                at = args[0].const if type(args[0].const) is int else 0
                if len(ref.items) < MAX_ITEMS:
                    ref.items.insert(at, args[1])
                return Value(None)
            if name in ("extend", "update") and args:
                self.extend(ref, args[0])
                return Value(None)
            if name == "reverse":
                ref.items.reverse()
                for item in ref.items[:1]:
                    if isinstance(item.const, (str, bytes, int)):
                        item.taints.setdefault("scrambled", "")
                return Value(None)
            if name == "copy":
                return Value(ref=Seq(ref.items, ref.exact), taints=receiver.taints)
            if name in ("pop", "popleft") and ref.items:
                return join(ref.items[:200])
            return Value(taints=self.taints(receiver))
        if name in ("get", "pop", "setdefault") and args:
            found = self.item(receiver, args[0], frame, node)
            if args[0].known and args[0].const in ref.pairs:
                return found
            return join([found, *args[1:2]])
        if name == "update":
            for value in [*args, Value(ref=Map(dict(kwargs)))]:
                if isinstance(value.ref, Map):
                    ref.pairs.update(value.ref.pairs)
                    ref.rest += value.ref.rest[:200]
                elif len(ref.rest) < 200:
                    ref.rest.append(Value(taints=self.taints(value)))
            return Value(None)
        if name == "copy":
            return Value(
                ref=Map(dict(ref.pairs), list(ref.rest)), taints=receiver.taints
            )
        if name == "keys":
            return Value(ref=Seq([Value(k) for k in ref.pairs], not ref.rest))
        if name == "values":
            return Value(ref=Seq(ref.values(), not ref.rest), taints=receiver.taints)
        if name == "items":
            pairs = [Value(ref=Seq([Value(k), v])) for k, v in ref.pairs.items()]
            pairs += [Value(ref=Seq([Value(), v])) for v in ref.rest]
            return Value(ref=Seq(pairs, not ref.rest), taints=receiver.taints)
        return Value(taints=self.taints(receiver))

    def read(self, path: str, frame: Frame, node) -> Value:
        """The content of a file: known for bundled source, otherwise what flowed in."""
        taints = self.file_taints(path)
        for folder, found in self.written.items():
            if found and path.startswith(folder + "/"):
                taints.update(found)
        name = self.bundled(path)
        if (
            name is not None
            and len(self.files[name]) <= 1024 * 1024
            and path not in self.written
        ):
            source = self.files[name].decode("utf-8", "replace")
            return Value(source, taints=taints, ref=("file", name))
        return Value(sym=hole(f"open({path})"), taints=taints)

    # Code in strings and files

    def execute(
        self,
        code: Value,
        frame: Frame,
        node,
        *,
        expression: bool = False,
        function: bool = False,
    ) -> Value:
        """``exec`` or ``eval``. Known code is followed, anything else is reported.

        ``function`` says the code becomes a function object that runs when called.
        """
        results = []
        for option in each(code):
            taints = {**self.taints(option), **code.taints}
            source = option.const if option.known else self.skeleton(option)
            # In fixed code around a gap, the gap is a name or a value.
            template = not option.known and source is not None
            hidden = self.rules.executes(
                taints,
                frame,
                node,
                template=template,
                known=option.known,
                function=function,
            )
            if isinstance(source, bytes):
                source = source.decode("utf-8", "replace")
            origin = option.ref[1] if isinstance(option.ref, tuple) else ""
            if isinstance(source, str) and self.exec_depth < MAX_EXEC_DEPTH:
                done = self.execute_text(source, frame, node, expression, origin)
                if done is not None:
                    results.append(done)
                    continue
            if not hidden and not isinstance(option.ref, ast.AST):
                self.rules.unresolved("code", frame, node)
        return join(results) if results else Value()

    @staticmethod
    def skeleton(value: Value) -> str | None:
        """Code built from a template: its fixed text, with a name in each gap.

        Only plain names, numbers and strings can fill a gap without changing what
        the fixed text does, so this holds for generated accessors and the like.
        None if a gap can hold statements: the text is gaps only, a gap is a whole
        line, or it is filled with the content of a file.
        """
        if not value.sym or len(HOLE.sub("", value.sym).strip()) < 8:
            return None
        if any(_FILE_GAP.search(gap) for gap in HOLE.findall(value.sym)):
            return None
        source = value.sym.replace(hole("repr()"), "''")
        if re.search(r"(?m)^[ \t]*(?:‹[^›]*›[ \t]*)+$", source):
            return None
        source = HOLE.sub("_", source)
        # ``def name{signature}:`` has its parentheses inside the gap.
        return re.sub(r"(?m)^([ \t]*(?:async )?def \w+)[ \t]*:", r"\1(*_):", source)

    def execute_text(
        self, source: str, frame, node, expression, origin=""
    ) -> Value | None:
        """None if the text is not code that this Python can parse."""
        self.tick(1 + len(source) // 50)
        if len(source) > 1024 * 1024:
            return None
        self.exec_depth += 1
        try:
            tree = _parse(
                source.strip().encode() if expression else source.encode(), "code"
            )
        except _PARSE_ERRORS:
            return None
        finally:
            self.exec_depth -= 1
        module = frame.module
        line = frame.line or getattr(node, "lineno", 0)
        if origin:
            module, line = Module(module.name, origin, frame.module.vars), 0
        inner = Frame(frame.vars, module, frame.parent, frame.is_class, line=line)
        self.exec_depth += 1
        self.enter(frame, node)
        try:
            if (
                expression
                and len(tree.body) == 1
                and isinstance(tree.body[0], ast.Expr)
            ):
                return (
                    self.nested(lambda: self.ev(tree.body[0].value, inner)) or Value()
                )
            self.nested(lambda: self.block(tree.body, inner))
        finally:
            self.stack.pop()
            self.exec_depth -= 1
        return Value()

    def run_file(self, path: Value, frame: Frame, node) -> Value | None:
        """Run a bundled Python file, as ``python FILE`` or ``runpy`` would."""
        name = self.bundled(text(path))
        if name is None:
            return None
        self.enter(frame, node)
        try:
            return Value(ref=self.load_path(name, "__main__", main=True))
        finally:
            self.stack.pop()

    # Roots

    def root(
        self, context: str, label: str, share: int, run: Callable[[], object]
    ) -> bool:
        """False if it ran out of steps. Each root has its own share."""
        self.context, self.depth, self.stack = context, 0, []
        self.exec_depth = 0
        spare = self.steps - share
        self.steps = min(self.steps, share)
        try:
            run()
            return True
        except (_OutOfSteps, RecursionError):
            self.steps = max(0, self.steps)
            return False
        except MemoryError:
            raise  # The worker reports it, and what it had found so far.
        except Exception as exc:  # noqa: BLE001 - one surprise must not hide the rest
            place = label or (self.stack[0] if self.stack else context)
            self.crashed.append(f"{place} ({type(exc).__name__})")
            return True
        finally:
            self.steps += max(0, spare)

    def call_entry(self, entry: str) -> None:
        """``package.module:object`` from entry_points.txt or a .start file."""
        name, _, attributes = entry.partition(":")
        frame = Frame({}, Module("", ""))
        value = self.import_name(name.strip(), frame, ast.Pass(lineno=0))
        for part in attributes.strip().split(".") if attributes else ():
            value = self.attribute(value, part, frame, ast.Pass(lineno=0))
        self.stack = []
        self.call(value, [], {}, frame, ast.Pass(lineno=0))

    def startup_lines(self, path: str) -> None:
        """``import`` lines of a .pth file. site.py runs each one on its own."""
        module = Module("site", path)
        for number, line in enumerate(
            self.files[path].decode("utf-8-sig", "replace").splitlines(), 1
        ):
            line = line.strip()
            if line.startswith(("import ", "import\t")) and number <= 5000:
                frame = Frame(module.vars, module, line=number)
                if (
                    self.execute_text(line, frame, ast.Pass(lineno=number), False)
                    is None
                ):
                    self.rules.unresolved("code", frame, ast.Pass(lineno=number))

    def install_from(self, folder: Value) -> None:
        """Packages in this folder are installed. If unknown, any folder may be."""
        for option in each(folder):
            path = text(option)
            if not path or HOLE.search(path):
                packages = _packages(self.files)
                self.folders |= {_above(p, packages) for p in self.files}
                return
            path = path.removeprefix(BUNDLE).replace("\\", "/")
            path = posixpath.normpath(path).strip("/")
            # package_dir can name the parent folder or the package itself.
            self.folders |= {"" if path == "." else path, posixpath.dirname(path)}

    def build_hooks(self, builds: list[str]) -> None:
        """Call what a build tool calls after loading a build script.

        setuptools creates command classes and calls these methods. Backends and
        hook files define functions with names set by PEP 517, PDM and Hatch.
        """
        for path, module in list(self.loaded.items()):
            frame, where = Frame(module.vars, module), ast.Pass(lineno=0)
            for name, value in list(module.vars.items()):
                ref = value.ref
                if isinstance(ref, Cls) and any(
                    base.lower().startswith(_COMMAND_BASES) for base in ref.external()
                ):
                    item = self.construct(ref, [], {}, frame, where)
                    for hook in _COMMAND_METHODS:
                        self.call_hook(ref, hook, [item], frame, where)
                elif (
                    isinstance(ref, Func) and path in builds and _BUILD_HOOK.match(name)
                ):
                    self.run(ref, [], {}, frame, where)


def _shown(value: Value) -> str:
    """The text of a value inside a longer text. Known empty text stays empty."""
    if value.known:
        return "None" if value.const is None else text(value)
    return text(value) or "‹?›"


def _by_prefix(test: ast.expr) -> bool:
    """``name.startswith("DEMO_")``, also as part of ``and`` and ``or``."""
    if isinstance(test, ast.BoolOp):
        enough = any if isinstance(test.op, ast.And) else all
        return enough(map(_by_prefix, test.values))
    return (
        isinstance(test, ast.Call)
        and isinstance(test.func, ast.Attribute)
        and test.func.attr == "startswith"
        and len(test.args) == 1
        and isinstance(test.args[0], ast.Constant)
        and isinstance(test.args[0].value, str)
        and len(test.args[0].value) >= 4
    )


def _plain(taints: Taints) -> Taints:
    """Without the mark for text put together from pieces, which other calls end."""
    return {kind: where for kind, where in taints.items() if kind != "scrambled"}


def _hashable(value: object) -> bool:
    return isinstance(value, (str, bytes, int, float, bool)) or value is None


def _canonical(name: str) -> str:
    """One spelling for each external name."""
    name = name.removeprefix("builtins.").removeprefix("__builtins__.")
    if name in _SYNONYMS:
        return _SYNONYMS[name]
    parts = name.split(".")
    for end in range(min(len(parts) - 1, 4), 0, -1):
        prefix = ".".join(parts[:end])
        if prefix in _SYNONYMS:
            return _canonical(".".join([_SYNONYMS[prefix], *parts[end:]]))
    return name if len(parts) <= 8 else ""


def _static_test(node: ast.expr, module: Module) -> bool | None:
    """The result of a test that has only one outcome here, such as a __main__ guard.

    Variables are never trusted for this, because other code could have changed them.
    The exception is a name whose one assignment is a test for Python 2 or 3.
    """
    if isinstance(node, ast.Name) and node.id in module.flags:
        return module.flags[node.id]
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.Name) and node.id == "TYPE_CHECKING":
        return False
    if isinstance(node, ast.Attribute) and node.attr == "TYPE_CHECKING":
        return False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        known = _static_test(node.operand, module)
        return None if known is None else not known
    if isinstance(node, ast.BoolOp):
        found = [_static_test(value, module) for value in node.values]
        decisive = isinstance(node.op, ast.Or)
        if decisive in found:
            return decisive
        return None if None in found else not decisive
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        python = _python_test(node.left, node.ops[0], node.comparators[0])
        if python is not None:
            return python
        sides = (node.left, node.comparators[0])
        names = {s.id for s in sides if isinstance(s, ast.Name)}
        values = {s.value for s in sides if isinstance(s, ast.Constant)}
        if names == {"__name__"} and values == {"__main__"}:
            if isinstance(node.ops[0], ast.Eq):
                return module.main
            if isinstance(node.ops[0], ast.NotEq):
                return not module.main
    return None


def _version_flags(tree: ast.Module) -> dict[str, bool]:
    stores = Counter(
        n.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)
    )
    found = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Compare)
            and len(node.value.ops) == 1
            and stores[node.targets[0].id] == 1
        ):
            test = node.value
            known = _python_test(test.left, test.ops[0], test.comparators[0])
            if known is not None:
                found[node.targets[0].id] = known
    return found


def _python_test(left: ast.expr, op: ast.cmpop, right: ast.expr) -> bool | None:
    """Tests that tell Python 2 from 3. The minor version is never assumed."""
    compare = _COMPARISONS.get(type(op))
    if compare is None:
        return None
    try:
        wanted = ast.literal_eval(right)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    spelled = (
        ast.unparse(left) if isinstance(left, (ast.Attribute, ast.Subscript)) else ""
    )
    if spelled in ("sys.version_info[0]", "sys.version_info.major"):
        return compare(3, wanted) if type(wanted) is int else None
    if spelled in ("sys.version_info", "sys.version_info[:2]") and (
        isinstance(wanted, tuple) and wanted and type(wanted[0]) is int
    ):
        # (3, x) is decided by the minor version, except for "at least 3.0".
        if wanted[0] != 3:
            return compare((3,), wanted[:1])
        if not any(wanted[1:]) and isinstance(op, (ast.GtE, ast.Lt)):
            return isinstance(op, ast.GtE)
    return None


_COMPARISONS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}


# Commands that pip and build frontends give to setup.py.
_PIP_COMMANDS = words(
    """
    egg_info dist_info editable_wheel bdist_wheel install develop build build_ext
    build_py sdist
    """
)


def _pip_test(node: ast.expr) -> bool | None:
    """False for ``"publish" in sys.argv`` and ``sys.argv[-1] == "publish"``."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return False if any(_pip_test(v) is False for v in node.values) else None
    if not (isinstance(node, ast.Compare) and len(node.ops) == 1):
        return None
    if not isinstance(node.ops[0], (ast.Eq, ast.In)):
        return None
    word, place = node.left, node.comparators[0]
    if isinstance(node.ops[0], ast.Eq) and isinstance(place, ast.Constant):
        word, place = place, word
    if isinstance(place, ast.Subscript):
        place = place.value
    is_argv = (
        isinstance(place, ast.Attribute)
        and place.attr == "argv"
        and isinstance(place.value, ast.Name)
        and place.value.id == "sys"
    )
    command = word.value if isinstance(word, ast.Constant) else None
    if not is_argv or not isinstance(command, str) or command in _PIP_COMMANDS:
        return None
    # Options such as --user can come from the user or from pip.
    return False if command.isidentifier() else None


def _simple(body: list[ast.stmt]) -> bool:
    """A loop body that only computes, so repeating it is cheap."""
    return len(body) <= 4 and all(
        isinstance(node, (ast.Assign, ast.AugAssign, ast.Expr)) for node in body
    )


# Handlers for external calls. Each returns a Value, or None to use the default.


def _h_exec(flow, name, args, kwargs, frame, node):
    code = args[0] if args else kwargs.get("source", Value())
    return flow.execute(code, frame, node, expression=name == "eval")


def _h_dedent(flow, name, args, kwargs, frame, node):
    value = args[0] if args else Value()
    if value.known and isinstance(value.const, str):
        return Value(textwrap.dedent(value.const), taints=value.taints)
    if value.sym:
        return Value(sym=textwrap.dedent(value.sym), taints=value.taints)
    return value


def _h_compile(flow, name, args, kwargs, frame, node):
    return args[0] if args else kwargs.get("source", Value())


def _h_import(flow, name, args, kwargs, frame, node):
    key = args[0] if args else kwargs.get("name", Value())
    if key.known and str(key.const).startswith("."):
        base = args[1] if len(args) > 1 else kwargs.get("package", Value())
        package = str(base.const) if base.known else flow.package_of(frame.module)
        dotted = str(key.const)
        level = len(dotted) - len(dotted.lstrip("."))
        parts = package.split(".")
        key = Value(".".join([*parts[: len(parts) - level + 1], dotted.lstrip(".")]))
    if (
        name == "__import__"
        and key.known
        and "." in str(key.const)
        and not (len(args) > 3 or "fromlist" in kwargs)
    ):
        flow.module_value(key, frame, node)
        key = Value(str(key.const).partition(".")[0])
    return flow.module_value(key, frame, node)


def _h_getattr(flow, name, args, kwargs, frame, node):
    if len(args) < 2:
        return Value()
    found = [flow.get_attribute(owner, args[1], frame, node) for owner in each(args[0])]
    return join([*found, *args[2:3]]) if len(args) > 2 else join(found)


def _h_vars(flow, name, args, kwargs, frame, node):
    if name == "globals" or (name == "vars" and not args and frame.returns is None):
        return Value(ref=Map(frame.module.vars))
    if name == "locals" or not args:
        return Value(ref=Map(frame.vars))
    return flow.attribute(args[0], "__dict__", frame, node)


def _h_dict(flow, name, args, kwargs, frame, node):
    if args and args[0].ref == "os.environ" and not kwargs:
        return args[0]
    found = Map(dict(kwargs))
    taints = {}
    for value in args[:1]:
        if isinstance(value.ref, Map):
            found.pairs = {**value.ref.pairs, **found.pairs}
            found.rest += value.ref.rest
        else:
            taints = flow.taints(value)
    return Value(ref=found, taints=taints)


def _h_list(flow, name, args, kwargs, frame, node):
    if not args:
        return Value(ref=Seq())
    if name in ("sorted", "filter", "set", "frozenset"):
        items = None
    else:
        items = flow.items(args[0])
    if items is None:
        if args[0].ref == "os.environ":
            return Value(taints={"environment": flow.origin(frame, node)})
        inner = flow.element(args[-1] if name == "filter" else args[0])
        return Value(ref=Seq([inner], False), taints=args[0].taints)
    if name == "reversed":
        # Only text can be hidden by reversing it. A list of classes cannot.
        items = [
            i.tainted({"scrambled": ""})
            if isinstance(i.const, (str, bytes, int))
            else i
            for i in reversed(items)
        ]
    return Value(ref=Seq(items))


def _h_range(flow, name, args, kwargs, frame, node):
    numbers = [a.const for a in args]
    if numbers and all(type(n) is int for n in numbers) and 0 not in numbers[2:]:
        found = range(*numbers[:3])
        if (
            -1 < len(found) <= MAX_ITEMS
            if abs(found.stop - found.start) < 2**40
            else False
        ):
            return Value(ref=Seq(Value(n) for n in found))
    return Value()


def _h_zip(flow, name, args, kwargs, frame, node):
    if name == "enumerate":
        items = flow.items(args[0]) if args else None
        start = args[1].const if len(args) > 1 else 0
        if items is None or type(start) is not int:
            inner = flow.element(args[0]) if args else Value()
            return Value(ref=Seq([Value(ref=Seq([Value(), inner]))], False))
        return Value(
            ref=Seq(Value(ref=Seq([Value(start + i), v])) for i, v in enumerate(items))
        )
    lists = [flow.items(a) for a in args]
    if lists and None not in lists:
        rows = zip(*lists, strict=False)
        return Value(ref=Seq(Value(ref=Seq(row)) for row in rows))
    return Value(ref=Seq([Value(ref=Seq([flow.element(a) for a in args]))], False))


def _h_map(flow, name, args, kwargs, frame, node):
    if len(args) < 2:
        return Value()
    items = flow.items(args[1]) if len(args) == 2 else None
    if items is not None and flow.unrolled + len(items) <= 50_000 and items:
        flow.unrolled += len(items)
        return Value(ref=Seq([flow.call(args[0], [i], {}, frame, node) for i in items]))
    inner = [flow.element(a) for a in args[1:]]
    return Value(ref=Seq([flow.call(args[0], inner, {}, frame, node)], False))


def _h_scalar(flow, name, args, kwargs, frame, node):
    """str, bytes, chr, ord, int and similar conversions."""
    taints = flow.all_taints(args)
    if name == "chr" and (not args or not args[0].known or not 9 <= _int(args[0]) < 33):
        taints = {**taints, "scrambled": ""}
    if name in ("bytes", "bytearray") and args:
        items = flow.items(args[0]) if isinstance(args[0].ref, Seq) else None
        if "scrambled" in taints or (items and len(items) > 1):
            # Bytes worked out from numbers, such as a key and XOR. A command line
            # is never written that way, except to hide it.
            taints["decoded"] = taints["concealed"] = flow.origin(frame, node)
        if items is not None:
            try:
                return Value(bytes(i.const for i in items), taints=taints)
            except (TypeError, ValueError):
                return Value(taints=taints)
    if args and all(a.known for a in args) and not kwargs:
        try:
            return Value(function(name, [a.const for a in args]), taints=taints)
        except Unfoldable:
            return Value(taints=taints)
    if name in ("str", "bytes", "repr") and args:
        return Value(sym=text(args[0]), taints=taints)
    return Value(taints=taints)


def _int(value: Value) -> int:
    return value.const if type(value.const) is int else -1


def _h_open(flow, name, args, kwargs, frame, node):
    if not args and "file" not in kwargs:
        return Value()
    target = args[0] if args else kwargs["file"]
    if isinstance(target.ref, Obj) and target.ref.path:
        return target
    path = text(target)
    mode = text(args[1] if len(args) > 1 else kwargs.get("mode", Value("r")))
    if any(letter in mode for letter in "wax+"):
        flow.wrote(path, {}, frame, node)
    return Value(ref=Obj("open", path=path, mode=mode), taints=flow.taints(target))


def _h_temporary(flow, name, args, kwargs, frame, node):
    path = "/tmp/" + hole(f"temporary {getattr(node, 'lineno', 0)}")
    if "suffix" in kwargs:
        path += text(kwargs["suffix"])
    obj = Value(ref=Obj("open", path=path, mode="w"))
    if name == "tempfile.mkstemp":
        return Value(ref=Seq([obj, Value(sym=path)]))
    if name in ("tempfile.mkdtemp", "tempfile.mktemp"):
        return Value(sym=path)
    return obj


def _h_urlretrieve(flow, name, args, kwargs, frame, node):
    result = flow.rules.network(name, args, kwargs, frame, node)
    target = args[1] if len(args) > 1 else kwargs.get("filename")
    if target is not None:
        flow.wrote(text(target), result.taints, frame, node)
        return Value(ref=Seq([target, Value()]))
    path = Value(sym=hole("urlretrieve"))
    flow.wrote(text(path), result.taints, frame, node)
    return Value(ref=Seq([path, Value()]))


def _h_copy(flow, name, args, kwargs, frame, node):
    if len(args) < 2:
        return Value()
    source, target = args[:2]
    path = text(source)
    taints = {**flow.taints(source), **(flow.file_taints(path) if path else {})}
    where = target.ref.path if isinstance(target.ref, Obj) else text(target)
    flow.wrote(where, taints, frame, node)
    return target


def _h_path(flow, name, args, kwargs, frame, node):
    if name.endswith((".home", ".cwd")):
        return Value("~") if name.endswith("home") else Value(BUNDLE.rstrip("/"))
    if not args:
        return Value(".")
    return flow.path_value("join", args) if len(args) > 1 else args[0]


def _h_cwd(flow, name, args, kwargs, frame, node):
    return Value(BUNDLE.rstrip("/"))


def _h_archive(flow, name, args, kwargs, frame, node):
    source = args[0] if args else kwargs.get("fileobj") or kwargs.get("name") or Value()
    taints = flow.taints(source)
    if text(source):
        taints.update(flow.file_taints(text(source)))
    return Value(ref=Obj(name, taints), taints=taints)


def _h_unpack(flow, name, args, kwargs, frame, node):
    if args:
        taints = {**flow.taints(args[0]), **flow.file_taints(text(args[0]))}
        folder = args[1] if len(args) > 1 else kwargs.get("extract_dir", Value("."))
        flow.wrote(text(folder), taints, frame, node)
    return Value()


def _h_partial(flow, name, args, kwargs, frame, node):
    return Value(ref=Partial(args[0], args[1:], kwargs)) if args else Value()


def _translate(source: object, table: Value, taints: Taints) -> Value:
    """``str.translate``, worked out if its table is a literal."""
    pairs = table.ref.pairs if isinstance(table.ref, Map) else {}
    if isinstance(source, str) and pairs and all(v.known for v in pairs.values()):
        try:
            changed = source.translate({k: v.const for k, v in pairs.items()})
            return Value(checked(changed), taints=taints)
        except (TypeError, ValueError, Unfoldable):
            pass
    return Value(taints=taints)


def _h_reduce(flow, name, args, kwargs, frame, node):
    items = flow.items(args[1]) if len(args) > 1 else None
    if items is None or len(items) > 32:
        return None
    items = [*args[2:3], *items]
    value = items[0] if items else Value()
    for item in items[1:]:
        value = flow.call(args[0], [value, item], {}, frame, node)
    return value


def _h_sort_key(flow, name, args, kwargs, frame, node):
    """Calls the key function, then goes on as usual."""
    key = kwargs.get("key")
    if key is not None and args:
        flow.call(key, [flow.element(args[0])], {}, frame, node)
    if name == "sorted":
        return _h_list(flow, name, args, kwargs, frame, node)
    return Value(taints=flow.all_taints(args))


def _h_attrgetter(flow, name, args, kwargs, frame, node):
    """operator.attrgetter("system") and methodcaller("system", …), as a function."""
    names = text(args[0]).split(".") if args and args[0].known else []
    if len(names) != 1 or not names[0].isidentifier() or iskeyword(names[0]):
        return Value()
    source = f"lambda o: o.{names[0]}"
    if name.endswith("methodcaller"):
        source = f"lambda *a, **k: a[-1].{names[0]}(*a[:-1], **k)"
        caller = flow.ev(ast.parse(source, mode="eval").body, frame)
        return Value(ref=Partial(caller, args[1:], kwargs))
    return flow.ev(ast.parse(source, mode="eval").body, frame)


def _h_environ(flow, name, args, kwargs, frame, node):
    """Methods of os.environ."""
    kind = name.rpartition(".")[2]
    if kind in ("get", "pop", "setdefault", "__getitem__") and args:
        found = flow.environment(args[0], frame, node)
        return join([found, *args[1:2]]) if len(args) > 1 else found
    if kind == "copy":
        return Value(ref="os.environ")
    if kind in ("items", "values", "keys", "__str__", "__repr__"):
        return Value(taints={"environment": flow.origin(frame, node)})
    return Value()


def _h_dup(flow, name, args, kwargs, frame, node):
    flow.rules.redirect(flow.all_taints(args), frame, node)
    return Value()


def _h_run_path(flow, name, args, kwargs, frame, node):
    target = args[-1] if name.startswith("importlib") and args else None
    target = target or (args[0] if args else kwargs.get("location", Value()))
    if name == "runpy.run_module":
        return flow.module_value(target, frame, node)
    done = flow.run_file(target, frame, node)
    if done is None:
        flow.rules.runs_file(text(target), frame, node)
    return done or Value()


def _h_spec(flow, name, args, kwargs, frame, node):
    """spec_from_file_location(name, path): the module body runs on exec_module."""
    target = args[1] if len(args) > 1 else kwargs.get("location", Value())
    return flow.run_file(target, frame, node) or Value()


def _h_from_spec(flow, name, args, kwargs, frame, node):
    return args[0] if args else Value()


def _h_thread_result(flow, name, args, kwargs, frame, node):
    return args[0] if args else Value()


def _h_type(flow, name, args, kwargs, frame, node):
    if len(args) == 1:
        ref = args[0].ref
        return Value(ref=ref.cls) if isinstance(ref, Inst) else Value()
    if len(args) == 3 and isinstance(args[2].ref, Map):
        bases = args[1].ref.items if isinstance(args[1].ref, Seq) else []
        return Value(ref=Cls(text(args[0]), bases, args[2].ref.pairs))
    return Value()


def _h_setattr(flow, name, args, kwargs, frame, node):
    if len(args) == 3 and args[1].known:
        for owner in each(args[0]):
            flow.set_attribute(owner, str(args[1].const), args[2])
    return Value(None)


def _h_wraps(flow, name, args, kwargs, frame, node):
    return Value(ref="functools.wraps()")


def _h_dlopen(flow, name, args, kwargs, frame, node):
    return None


def _h_next(flow, name, args, kwargs, frame, node):
    return flow.element(args[0]) if args else Value()


def _h_request(flow, name, args, kwargs, frame, node):
    taints = flow.all_taints([*args, *kwargs.values()])
    return Value(
        ref=Obj(name, taints), sym=text(args[0]) if args else "", taints=taints
    )


def _h_setup(flow, name, args, kwargs, frame, node):
    """setup(package_dir={"": "python"}): where packages are installed from."""
    folders = kwargs.get("package_dir")
    if folders is not None or "**" in kwargs:
        if (
            folders is not None
            and isinstance(folders.ref, Map)
            and not folders.ref.rest
        ):
            for value in folders.ref.pairs.values():
                flow.install_from(value)
        else:
            flow.install_from(Value())
    return Value()


def _h_find_packages(flow, name, args, kwargs, frame, node):
    where = args[0] if args else kwargs.get("where")
    if where is not None:
        flow.install_from(where)
    return Value()


def _h_registry(flow, name, args, kwargs, frame, node):
    flow.rules.registry(name, args, frame, node)
    return Value(sym=" ".join(text(a) for a in args[:3]))


_HANDLERS: dict[str, Callable] = {
    "exec": _h_exec,
    "eval": _h_exec,
    "compile": _h_compile,
    "types.FunctionType": lambda f, n, a, k, fr, nd: _run_code_object(f, a, fr, nd),
    "types.LambdaType": lambda f, n, a, k, fr, nd: _run_code_object(f, a, fr, nd),
    "textwrap.dedent": _h_dedent,
    "__import__": _h_import,
    "importlib.import_module": _h_import,
    "importlib.__import__": _h_import,
    "getattr": _h_getattr,
    "inspect.getattr_static": _h_getattr,
    "setattr": _h_setattr,
    "vars": _h_vars,
    "globals": _h_vars,
    "locals": _h_vars,
    "dict": _h_dict,
    "collections.OrderedDict": _h_dict,
    "collections.ChainMap": _h_dict,
    **dict.fromkeys(("list", "tuple", "set", "frozenset", "reversed", "iter"), _h_list),
    **dict.fromkeys(("sorted", "min", "max"), _h_sort_key),
    "functools.reduce": _h_reduce,
    "collections.deque": _h_list,
    "next": _h_next,
    # One of the items: malware spreads its reports over a few servers.
    "random.choice": _h_next,
    "secrets.choice": _h_next,
    "filter": None,
    "range": _h_range,
    "zip": _h_zip,
    "enumerate": _h_zip,
    "map": _h_map,
    **dict.fromkeys(
        (
            "str",
            "bytes",
            "bytearray",
            "chr",
            "ord",
            "int",
            "float",
            "hex",
            "abs",
            "repr",
            "len",
        ),
        _h_scalar,
    ),
    "open": _h_open,
    **dict.fromkeys(
        (
            "tempfile.NamedTemporaryFile",
            "tempfile.TemporaryFile",
            "tempfile.mkstemp",
            "tempfile.mkdtemp",
            "tempfile.mktemp",
        ),
        _h_temporary,
    ),
    "urllib.request.urlretrieve": _h_urlretrieve,
    "urllib.urlretrieve": _h_urlretrieve,
    "wget.download": _h_urlretrieve,
    "urllib.request.Request": _h_request,
    "requests.Request": _h_request,
    **dict.fromkeys(
        (
            "shutil.copy",
            "shutil.copy2",
            "shutil.copyfile",
            "shutil.copyfileobj",
            "shutil.copytree",
            "shutil.move",
            "os.rename",
            "os.replace",
            "os.link",
            "os.symlink",
        ),
        _h_copy,
    ),
    **dict.fromkeys(
        (
            "pathlib.Path",
            "pathlib.PurePath",
            "pathlib.PosixPath",
            "pathlib.WindowsPath",
            "pathlib.PurePosixPath",
            "pathlib.Path.home",
            "pathlib.Path.cwd",
        ),
        _h_path,
    ),
    "os.getcwd": _h_cwd,
    "os.fspath": _h_thread_result,
    **dict.fromkeys(
        (
            "zipfile.ZipFile",
            "tarfile.open",
            "tarfile.TarFile",
            "io.BytesIO",
            "io.StringIO",
            "sqlite3.connect",
        ),
        _h_archive,
    ),
    "shutil.unpack_archive": _h_unpack,
    "functools.partial": _h_partial,
    "operator.attrgetter": _h_attrgetter,
    "operator.methodcaller": _h_attrgetter,
    "functools.wraps": _h_wraps,
    **dict.fromkeys(
        (
            "functools.lru_cache",
            "functools.cache",
            "functools.cached_property",
            "functools.update_wrapper",
            "contextlib.contextmanager",
            "asyncio.run",
            "asyncio.ensure_future",
            "asyncio.create_task",
            "copy.copy",
            "copy.deepcopy",
            "memoryview",
            "shlex.quote",
            "typing.cast",
        ),
        lambda f, n, a, k, fr, nd: (
            a[1]
            if n == "typing.cast" and len(a) > 1
            else _h_thread_result(f, n, a, k, fr, nd)
        ),
    ),
    **{
        f"os.environ.{kind}": _h_environ
        for kind in (
            "get",
            "pop",
            "setdefault",
            "__getitem__",
            "copy",
            "items",
            "values",
            "keys",
            "__str__",
            "__repr__",
            "update",
            "clear",
        )
    },
    "os.dup2": _h_dup,
    "setuptools.setup": _h_setup,
    "distutils.core.setup": _h_setup,
    "setuptools.find_packages": _h_find_packages,
    "setuptools.find_namespace_packages": _h_find_packages,
    "setuptools.PEP420PackageFinder.find": _h_find_packages,
    "runpy.run_path": _h_run_path,
    "runpy.run_module": _h_run_path,
    "execfile": _h_run_path,
    "importlib.util.spec_from_file_location": _h_spec,
    "importlib.util.module_from_spec": _h_from_spec,
    "importlib.machinery.SourceFileLoader": _h_spec,
    "type": _h_type,
    **dict.fromkeys(
        (
            "winreg.OpenKey",
            "winreg.CreateKey",
            "winreg.CreateKeyEx",
            "winreg.OpenKeyEx",
            "winreg.SetValueEx",
            "winreg.SetValue",
        ),
        _h_registry,
    ),
}
_HANDLERS = {name: handler for name, handler in _HANDLERS.items() if handler}


def _run_code_object(flow, args, frame, node):
    """FunctionType(code, …) turns a code object into something callable."""
    code = args[0] if args else Value()
    if "decoded" in flow.taints(code) or "downloaded" in flow.taints(code):
        flow.execute(code, frame, node, function=True)
    return Value(taints=flow.taints(code))


def analyze_program(
    files: dict[str, bytes],
    *,
    wheel: bool,
    names: dict[str, str] | None = None,
    install: Iterable[str] = (),
    package_dirs: Iterable[str] = (),
    startup: Iterable[str] = (),
    commands: Iterable[str] = (),
    scripts: Iterable[str] = (),
    roots: Iterable[str] | None = None,
    outside: set[str] | None = None,
    steps: int = MAX_STEPS,
) -> list[Finding]:
    """Findings for a whole archive.

    ``files`` maps installed paths, such as ``demo/__init__.py`` or ``x.pth``, to
    source. ``names`` gives the path to show. ``startup`` and ``commands`` hold
    ``module:function`` entries, ``install`` build scripts besides setup.py, and
    ``scripts`` files that run as programs. ``package_dirs`` are folders that the
    build configuration installs packages from. ``roots`` replaces the files that
    count as imported in normal use. ``outside`` receives the files that a source
    archive does not install.
    """
    flow = Flow(files, wheel=wheel, names=names, steps=steps)
    flow.folders.update(package_dirs)
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(max(limit, 12_000))
    try:
        return _analyze(flow, list(install), startup, commands, scripts, roots, outside)
    finally:
        sys.setrecursionlimit(limit)


def _analyze(
    flow: Flow, install, startup, commands, scripts, roots, outside
) -> list[Finding]:
    files = flow.files
    jobs: list[tuple[str, str, Callable[[], object]]] = []

    def job(context: str, label: str, run: Callable, *args) -> None:
        jobs.append((context, label, lambda: run(*args)))

    builds = [path for path in dict.fromkeys(install) if path in files]
    if not flow.wheel and "setup.py" in files and "setup.py" not in builds:
        builds.insert(0, "setup.py")
    for path in builds:
        job("install", path, flow.load_path, path, path.rpartition(".")[0], True)
    if builds:
        job("install", "build hooks", flow.build_hooks, builds)
    for path in sorted(files):
        if path.endswith(".pth") and "/" not in path:
            job("startup", path, flow.startup_lines, path)
    for name in ("sitecustomize", "usercustomize"):
        if name in flow.modules:
            job("startup", name, flow.load, name)
    for entry in startup:
        job("startup", entry, flow.call_entry, entry)
    build_labels = {label for kind, label, _ in jobs if kind == "install"}
    # Roots that run unasked share the budget, and none can use up more than a part.
    share = max(flow.steps // max(1, len(jobs)), flow.steps // 4, 1)
    gaps = [
        label for kind, label, run in jobs if not flow.root(kind, label, share, run)
    ]
    # Running the build script showed where packages are installed from.
    found, away = install_roots(files, flow.wheel, flow.folders)
    away -= {*builds, *flow.loaded}
    jobs = []
    for path in found if roots is None else roots:
        if path not in builds:
            job("import", path, flow.load_path, path, flow.name_of(path))
    share = max(flow.steps // max(1, len(jobs)), flow.steps // 4, 1)
    gaps += [
        label for kind, label, run in jobs if not flow.root(kind, label, share, run)
    ]
    if outside is not None:
        outside |= away
    # What follows adds detail about code that waits for the user.
    flow.steps = max(flow.steps, flow.limit // 4)
    jobs = []
    for entry in commands:
        job("command", entry, flow.call_entry, entry)
    for path in scripts:
        job("command", path, flow.load_path, path, "__main__", True)
    relevant = {p for p, content in files.items() if _RELEVANT.search(content)}
    for path in sorted(relevant):
        if path.endswith((".py", ".pyw")) and path not in builds:
            context = "bundled" if path in away else "module"
            job(context, path, flow.load_path, path, flow.name_of(path))
    for context, label, run in jobs:
        if flow.steps <= 0:
            break
        flow.root(context, label, max(flow.limit // 20, 1), run)
    position = 0
    done: set[int] = {id(f.node) for f in flow.functions if f.called}
    while position < len(flow.functions) and flow.steps > 0:
        func = flow.functions[position]
        position += 1
        path = func.frame.module.path
        if id(func.node) not in done and path in relevant and path not in away:
            done.add(id(func.node))
            owner = [Value(ref=Inst(func.owner))] if func.owner else []
            if func.kind == "staticmethod":
                owner = []
            frame = func.frame
            flow.root(
                "deferred",
                "",
                max(flow.limit // 100, 1),
                lambda f=func, o=owner, fr=frame: flow.run(f, o, {}, fr, f.node),
            )
    found = flow.rules.results()
    if gaps:
        shown = ", ".join(dict.fromkeys(gaps[:3]))
        found.append(
            Finding(
                "incomplete",
                f"Following the code that {shown} runs reached the step limit.",
                context="install" if set(gaps) <= build_labels else "",
            )
        )
    if flow.crashed:
        shown = ", ".join(dict.fromkeys(flow.crashed[:3]))
        found.append(
            Finding(
                "incomplete", f"Following code stopped on an internal error: {shown}"
            )
        )
    for path in sorted(flow.unread):
        if path in flow.rules.reached_unread:
            found.append(
                Finding(
                    "unreadable_source",
                    "Could not parse a file that runs without being asked",
                    flow.display.get(path, path),
                )
            )
    return found


__all__ = ["AUTOMATIC", "analyze_program", "module_names"]
