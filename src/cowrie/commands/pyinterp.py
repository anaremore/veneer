"""A small, bounded Python 3.10 interpreter for `python3 -c`, scripts and stdin.

It walks the AST of the attacker's code with every value it can build kept
small (strings, ints, containers, total allocation), every loop and call
counted, and nothing from the host reachable: modules are emulations over the
fake filesystem and persona, attribute access on built-in values goes through
a whitelist of methods, and anything outside the supported subset stops the
program silently, as the old one-liner evaluator did. What it does support
behaves as CPython does, tracebacks and exit codes included.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
import operator
import posixpath
import random
import re
import string
import time
import zlib
from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell import fs as fsmod

MAX_STEPS = 200_000
MAX_DEPTH = 60
MAX_SEQ = 65_536
MAX_CONTAINER = 100_000
MAX_INT_BITS = 4096
MAX_ALLOC = 32 << 20
MAX_OUTPUT = 256 << 10
MAX_WALL = 3.0
MAX_EXEC_NESTING = 4

PY_VERSION = "3.10.12"
PY_VERSION_FULL = "3.10.12 (main, Sep 11 2024, 15:47:36) [GCC 11.4.0]"


class Unsupported(Exception):
    """Outside the emulated subset: stop the program quietly."""


class SysExit(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _Return(Exception):
    def __init__(self, value: Any) -> None:
        super().__init__()
        self.value = value


# --------------------------------------------------------------------------
# Exceptions as the program sees them

_EXC_PARENTS = {
    "BaseException": None,
    "SystemExit": "BaseException",
    "KeyboardInterrupt": "BaseException",
    "Exception": "BaseException",
    "ArithmeticError": "Exception",
    "ZeroDivisionError": "ArithmeticError",
    "OverflowError": "ArithmeticError",
    "AssertionError": "Exception",
    "AttributeError": "Exception",
    "EOFError": "Exception",
    "ImportError": "Exception",
    "ModuleNotFoundError": "ImportError",
    "LookupError": "Exception",
    "IndexError": "LookupError",
    "KeyError": "LookupError",
    "MemoryError": "Exception",
    "NameError": "Exception",
    "UnboundLocalError": "NameError",
    "OSError": "Exception",
    "FileNotFoundError": "OSError",
    "FileExistsError": "OSError",
    "IsADirectoryError": "OSError",
    "NotADirectoryError": "OSError",
    "PermissionError": "OSError",
    "ProcessLookupError": "OSError",
    "TimeoutError": "OSError",
    "ConnectionError": "OSError",
    "ConnectionRefusedError": "ConnectionError",
    "RuntimeError": "Exception",
    "NotImplementedError": "RuntimeError",
    "RecursionError": "RuntimeError",
    "StopIteration": "Exception",
    "TypeError": "Exception",
    "ValueError": "Exception",
    "UnicodeError": "ValueError",
    "UnicodeDecodeError": "UnicodeError",
    "UnicodeEncodeError": "UnicodeError",
    "JSONDecodeError": "ValueError",
    "SyntaxError": "Exception",
    "IndentationError": "SyntaxError",
}
_ALIASES = {"IOError": "OSError", "EnvironmentError": "OSError"}


class ExcClass:
    def __init__(self, name: str) -> None:
        self.name = name

    def is_sub(self, other: ExcClass) -> bool:
        n: str | None = self.name
        while n is not None:
            if n == other.name:
                return True
            n = _EXC_PARENTS.get(n)
        return False

    def __repr__(self) -> str:
        mod = "json.decoder." if self.name == "JSONDecodeError" else ""
        return f"<class '{mod}{self.name}'>"


ExcClass.__name__ = "type"
EXC = {n: ExcClass(n) for n in _EXC_PARENTS}
for _a, _t in _ALIASES.items():
    EXC[_a] = EXC[_t]


class ExcInstance:
    def __init__(self, cls: ExcClass, args: tuple[Any, ...] = ()) -> None:
        self.cls = cls
        self.args = tuple(args)
        self.tb: list[tuple[str, str, int]] = []
        self.errno: Any = None
        self.strerror: Any = None
        self.filename: Any = None
        if cls.is_sub(EXC["OSError"]) and len(args) >= 2 and isinstance(args[0], int):
            self.errno, self.strerror = args[0], args[1]
            if len(args) > 2:
                self.filename = args[2]

    def message(self) -> str:
        if self.errno is not None:
            base = f"[Errno {self.errno}] {self.strerror}"
            return f"{base}: {self.filename!r}" if self.filename is not None else base
        if self.cls.name == "KeyError" and len(self.args) == 1:
            return repr(self.args[0])
        if not self.args:
            return ""
        if len(self.args) == 1:
            return _str(self.args[0])
        return repr(self.args)

    def __str__(self) -> str:
        return self.message()

    def __repr__(self) -> str:
        inner = ", ".join(repr(a) for a in self.args)
        return f"{self.cls.name}({inner})"


ExcInstance.__name__ = "Exception"


class PyRaise(Exception):
    """A program-level exception propagating through the interpreter."""

    def __init__(self, exc: ExcInstance) -> None:
        super().__init__(exc.cls.name)
        self.exc = exc


def _str(v: Any) -> str:
    if isinstance(v, str):
        return v
    return str(v)


# --------------------------------------------------------------------------
# Objects the program can hold


class Module:
    def __init__(self, name: str, attrs: dict[str, Any], path: str | None = None, stub: frozenset[str] = frozenset()) -> None:
        self.name = name
        self.attrs = attrs
        self.path = path or f"/usr/lib/python3.10/{name.replace('.', '/')}.py"
        self.stub = stub  # names that exist but are not emulated

    def __repr__(self) -> str:
        if self.path == "built-in":
            return f"<module '{self.name}' (built-in)>"
        return f"<module '{self.name}' from '{self.path}'>"


Module.__name__ = "module"


class Builtin:
    def __init__(self, name: str, fn: Any, owner: str | None = None) -> None:
        self.name = name
        self.fn = fn
        self.owner = owner

    def __repr__(self) -> str:
        if self.owner:
            return f"<built-in method {self.name} of {self.owner} object at 0x7f3c{id(self) & 0xFFFFFF:06x}>"
        return f"<built-in function {self.name}>"


Builtin.__name__ = "builtin_function_or_method"


class TypeObj:
    """int, str, list, ...: callable, usable in isinstance, printed as <class>."""

    def __init__(self, name: str, pytype: Any, ctor: Any) -> None:
        self.name = name
        self.pytype = pytype
        self.ctor = ctor

    def __repr__(self) -> str:
        return f"<class '{self.name}'>"


TypeObj.__name__ = "type"


class Function:
    def __init__(self, interp: Interp, node: Any, closure: list[dict[str, Any]], defaults: list[Any], kw_defaults: list[Any]) -> None:
        self.interp = interp
        self.node = node
        self.name = getattr(node, "name", "<lambda>")
        self.closure = closure
        self.filename = interp.frames[-1][0] if interp.frames else interp.filename
        self.lines = interp.frames[-1][3] if interp.frames else interp.lines
        self.defaults = defaults
        self.kw_defaults = kw_defaults

    def __repr__(self) -> str:
        return f"<function {self.name} at 0x7f3c{id(self) & 0xFFFFFF:06x}>"


Function.__name__ = "function"


class Record:
    """A named tuple-ish result: os.stat_result, posix.uname_result, ..."""

    def __init__(self, tname: str, fields: list[tuple[str, Any]], hidden: dict[str, Any] | None = None) -> None:
        self.tname = tname
        self.fields = fields
        self.hidden = hidden or {}

    def get(self, name: str) -> Any:
        for k, v in self.fields:
            if k == name:
                return v
        if name in self.hidden:
            return self.hidden[name]
        raise KeyError(name)

    def __iter__(self) -> Any:
        return iter([v for _k, v in self.fields])

    def __getitem__(self, i: Any) -> Any:
        return tuple(v for _k, v in self.fields)[i]

    def __len__(self) -> int:
        return len(self.fields)

    def __repr__(self) -> str:
        inner = ", ".join(f"{k}={v!r}" for k, v in self.fields)
        return f"{self.tname}({inner})"


Record.__name__ = "tuple"


class Stream:
    """sys.stdout / sys.stderr / sys.stdin."""

    def __init__(self, interp: Interp, name: str) -> None:
        self.interp = interp
        self.sname = name

    def __repr__(self) -> str:
        mode = "r" if self.sname == "<stdin>" else "w"
        return f"<_io.TextIOWrapper name='{self.sname}' mode='{mode}' encoding='utf-8'>"


Stream.__name__ = "TextIOWrapper"


class File:
    def __init__(self, interp: Interp, shown: str, path: str, mode: str) -> None:
        self.interp = interp
        self.shown = shown
        self.path = path
        self.mode = mode
        self.binary = "b" in mode
        self.closed = False
        self.buf = b""
        self.pos = 0
        self.writing = any(c in mode for c in "wax+")
        self.proc = False

    def __repr__(self) -> str:
        if self.binary:
            kind = "BufferedReader" if not self.writing else "BufferedWriter"
            return f"<_io.{kind} name={self.shown!r}>"
        return f"<_io.TextIOWrapper name={self.shown!r} mode={self.mode!r} encoding='UTF-8'>"


File.__name__ = "TextIOWrapper"


class Hash:
    def __init__(self, name: str, data: bytes = b"") -> None:
        self.hname = name
        self.h = hashlib.new(name)
        self.h.update(data)

    def __repr__(self) -> str:
        return f"<{self.hname} _hashlib.HASH object @ 0x7f3c{id(self) & 0xFFFFFF:06x}>"


Hash.__name__ = "HASH"


# Methods a program may call on built-in values, by type. Everything else
# (dunders, format_map, mro, ...) is an AttributeError.
_SAFE_METHODS: dict[type, frozenset[str]] = {
    str: frozenset(
        "capitalize casefold count encode endswith find index isalnum isalpha isascii isdecimal "
        "isdigit isidentifier islower isnumeric isprintable isspace istitle isupper lower lstrip "
        "partition removeprefix removesuffix rfind rindex rpartition rsplit rstrip split splitlines "
        "startswith strip swapcase title upper".split()
    ),
    bytes: frozenset(
        "count decode endswith find hex index isalnum isalpha isdigit islower isspace isupper lower "
        "lstrip partition rfind rsplit rstrip split splitlines startswith strip upper".split()
    ),
    list: frozenset("append clear copy count extend index insert pop remove reverse".split()),
    tuple: frozenset("count index".split()),
    dict: frozenset("clear copy get items keys pop popitem setdefault update values".split()),
    set: frozenset("add clear copy difference discard intersection isdisjoint issubset issuperset pop remove symmetric_difference union update".split()),
    int: frozenset({"bit_length"}),
    float: frozenset({"is_integer"}),
}


def _type_name(v: Any) -> str:
    if v is None:
        return "NoneType"
    for cls in (bool, int, float, str, bytes, list, tuple, dict, set, range):
        if type(v) is cls:
            return cls.__name__
    if isinstance(v, Module):
        return "module"
    if isinstance(v, Function):
        return "function"
    if isinstance(v, Builtin):
        return "builtin_function_or_method"
    if isinstance(v, (TypeObj, ExcClass)):
        return "type"
    if isinstance(v, ExcInstance):
        return v.cls.name
    if isinstance(v, Record):
        return v.tname
    if isinstance(v, (File, Stream)):
        return "_io.TextIOWrapper"
    if isinstance(v, Hash):
        return "_hashlib.HASH"
    return "object"


# --------------------------------------------------------------------------


class Interp:
    def __init__(self, cmd: Any, filename: str, source: str, argv: list[str], stdin: bytes | None) -> None:
        self.cmd = cmd
        self.fs = cmd.fs
        self.filename = filename
        self.lines = source.splitlines()
        self.argv = argv
        self.stdin = stdin.decode("utf-8", "replace") if isinstance(stdin, bytes) else ""
        self.stdin_pos = 0
        self.steps = 0
        self.alloc = 0
        self.out_bytes = 0
        self.started = time.monotonic()
        self.frames: list[list[Any]] = []  # [filename, funcname, lineno, lines]
        self.unsupported: tuple[str, int] | None = None
        self.exec_nesting = 0
        self.fds: dict[int, tuple[str, int]] = {}
        self.next_fd = 3
        self.modules: dict[str, Module] = {}
        self.env = dict(getattr(cmd, "environ", {}) or {})
        self.builtins = self._make_builtins()
        self.globals: dict[str, Any] = {
            "__name__": "__main__",
            "__builtins__": Module("builtins", {}, "built-in"),
            "__doc__": None,
        }
        if not filename.startswith("<"):
            self.globals["__file__"] = filename

    # ---- budget -------------------------------------------------------

    def tick(self, n: int = 1) -> None:
        self.steps += n
        if self.steps > MAX_STEPS:
            raise Unsupported("steps")
        if self.steps & 0x3FF == 0 and time.monotonic() - self.started > MAX_WALL:
            raise Unsupported("time")

    def charge(self, v: Any) -> Any:
        if isinstance(v, (str, bytes)):
            if len(v) > MAX_SEQ * 16:
                self.raise_exc("MemoryError")
            self.alloc += len(v)
        elif isinstance(v, (list, tuple, dict, set)):
            if len(v) > MAX_CONTAINER:
                self.raise_exc("MemoryError")
            self.alloc += 8 * len(v)
        elif isinstance(v, int) and not isinstance(v, bool) and v.bit_length() > MAX_INT_BITS:
            raise Unsupported("int")
        if self.alloc > MAX_ALLOC:
            self.raise_exc("MemoryError")
        return v

    def raise_exc(self, name: str, *args: Any) -> Any:
        raise PyRaise(ExcInstance(EXC[name], args))

    def oserror(self, name: str, errno_: int, msg: str, shown: Any) -> Any:
        raise PyRaise(ExcInstance(EXC[name], (errno_, msg, shown)))

    # ---- output -------------------------------------------------------

    def out(self, text: str, err: bool = False) -> None:
        self.out_bytes += len(text)
        if self.out_bytes > MAX_OUTPUT:
            raise Unsupported("output")
        if err:
            self.cmd.errorWrite(text)
        else:
            self.cmd.write(text)

    # ---- running ------------------------------------------------------

    def run(self) -> int:
        """Execute the program; returns the exit status."""
        try:
            tree = ast.parse("\n".join(self.lines) + "\n", filename=self.filename, feature_version=(3, 10))
        except SyntaxError as e:
            self._syntax_error(e)
            return 1
        except (ValueError, RecursionError, MemoryError):
            return 0
        self.frames.append([self.filename, "<module>", 1, self.lines])
        try:
            self.exec_block(tree.body, self.globals, None)
        except SysExit as e:
            return e.code
        except PyRaise as e:
            if e.exc.cls.name == "SystemExit":
                return self._exit_code(e.exc.args[0] if e.exc.args else None)
            self._traceback(e.exc)
            return 1
        except Unsupported as e:
            self._gave_up(str(e) or "unsupported")
            return 0
        except RecursionError:
            self._gave_up("recursion")
            return 0
        return 0

    def _gave_up(self, reason: str) -> None:
        """Remember where the emulation stopped, for run_program to log."""
        line = self.frames[-1][2] if self.frames else 0
        self.unsupported = (reason, int(line or 0))

    def _exit_code(self, code: Any) -> int:
        if code is None:
            return 0
        if isinstance(code, bool):
            return int(code)
        if isinstance(code, int):
            return code & 0xFF
        self.out(_str(code) + "\n", err=True)
        return 1

    def _syntax_error(self, e: SyntaxError) -> None:
        lineno = e.lineno or 1
        text = (e.text or "").rstrip("\n")
        stripped = text.lstrip()
        caret = max((e.offset or 1) - (len(text) - len(stripped)), 1)
        self.out(f'  File "{self.filename}", line {lineno}\n', err=True)
        if stripped:
            self.out(f"    {stripped}\n    {' ' * (caret - 1)}^\n", err=True)
        kind = type(e).__name__
        self.out(f"{kind}: {e.msg}\n", err=True)

    def _traceback(self, exc: ExcInstance) -> None:
        lines = ["Traceback (most recent call last):\n"]
        for fname, func, lineno, src in exc.tb or [(self.filename, "<module>", 1, self.lines)]:
            lines.append(f'  File "{fname}", line {lineno}, in {func}\n')
            if not fname.startswith("<") and src and 0 < lineno <= len(src):
                code = src[lineno - 1].strip()
                if code:
                    lines.append(f"    {code}\n")
        msg = exc.message()
        name = exc.cls.name
        if name == "JSONDecodeError":
            name = "json.decoder.JSONDecodeError"
        lines.append(f"{name}: {msg}\n" if msg else f"{name}\n")
        self.out("".join(lines), err=True)

    # ---- statements ---------------------------------------------------

    def exec_block(self, body: list[ast.stmt], g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        for stmt in body:
            self.exec_stmt(stmt, g, loc)

    def exec_stmt(self, s: ast.stmt, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        self.tick()
        self.frames[-1][2] = s.lineno
        try:
            self._exec(s, g, loc)
        except PyRaise as e:
            if not e.exc.tb:
                e.exc.tb = [tuple(f) for f in self.frames]  # type: ignore[misc]
            raise
        except (_Break, _Continue, _Return, SysExit, Unsupported):
            raise
        except ZeroDivisionError as e:
            self._native(s, "ZeroDivisionError", str(e))
        except AttributeError:
            raise Unsupported("internal attribute") from None
        except (TypeError, ValueError, KeyError, IndexError, OverflowError, UnicodeError) as e:
            name = type(e).__name__
            if name not in EXC:
                name = "ValueError" if isinstance(e, ValueError) else "TypeError"
            if isinstance(e, KeyError):
                self._native(s, "KeyError", *e.args)
            else:
                self._native(s, name, str(e))

    def _native(self, s: ast.stmt, name: str, *args: Any) -> None:
        exc = ExcInstance(EXC[name], args)
        exc.tb = [tuple(f) for f in self.frames]  # type: ignore[misc]
        raise PyRaise(exc)

    def _exec(self, s: ast.stmt, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if isinstance(s, ast.Expr):
            self.eval(s.value, g, loc)
        elif isinstance(s, ast.Assign):
            val = self.eval(s.value, g, loc)
            for t in s.targets:
                self.assign(t, val, g, loc)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.eval(s.value, g, loc), g, loc)
        elif isinstance(s, ast.AugAssign):
            cur = self.eval(_load(s.target), g, loc)
            val = self.binop(s.op, cur, self.eval(s.value, g, loc), inplace=True)
            self.assign(s.target, val, g, loc)
        elif isinstance(s, ast.If):
            if self.truth(self.eval(s.test, g, loc)):
                self.exec_block(s.body, g, loc)
            else:
                self.exec_block(s.orelse, g, loc)
        elif isinstance(s, ast.For):
            it = self.iterate(self.eval(s.iter, g, loc))
            broke = False
            for item in it:
                self.tick()
                self.assign(s.target, item, g, loc)
                try:
                    self.exec_block(s.body, g, loc)
                except _Break:
                    broke = True
                    break
                except _Continue:
                    continue
            if not broke:
                self.exec_block(s.orelse, g, loc)
        elif isinstance(s, ast.While):
            broke = False
            while self.truth(self.eval(s.test, g, loc)):
                self.tick()
                try:
                    self.exec_block(s.body, g, loc)
                except _Break:
                    broke = True
                    break
                except _Continue:
                    continue
            if not broke:
                self.exec_block(s.orelse, g, loc)
        elif isinstance(s, ast.Break):
            raise _Break
        elif isinstance(s, ast.Continue):
            raise _Continue
        elif isinstance(s, ast.Pass):
            return
        elif isinstance(s, ast.Return):
            raise _Return(self.eval(s.value, g, loc) if s.value is not None else None)
        elif isinstance(s, ast.FunctionDef):
            if s.decorator_list or any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in ast.walk(s)):
                raise Unsupported("generator/decorator")
            fn = self.make_function(s, g, loc)
            self.store(s.name, fn, g, loc)
        elif isinstance(s, (ast.Import, ast.ImportFrom)):
            self.do_import(s, g, loc)
        elif isinstance(s, ast.Try):
            self.do_try(s, g, loc)
        elif isinstance(s, ast.With):
            self.do_with(s, g, loc)
        elif isinstance(s, ast.Raise):
            self.do_raise(s, g, loc)
        elif isinstance(s, ast.Assert):
            if not self.truth(self.eval(s.test, g, loc)):
                args = (self.eval(s.msg, g, loc),) if s.msg is not None else ()
                self.raise_exc("AssertionError", *args)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                self.delete(t, g, loc)
        elif isinstance(s, ast.Global):
            if loc is not None:
                loc.setdefault("__globals__", set()).update(s.names)
        elif isinstance(s, ast.Nonlocal):
            if loc is not None:
                loc.setdefault("__nonlocals__", set()).update(s.names)
        else:
            raise Unsupported(type(s).__name__)

    def do_try(self, s: ast.Try, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        try:
            try:
                self.exec_block(s.body, g, loc)
            except PyRaise as e:
                for h in s.handlers:
                    if h.type is None or self.exc_matches(e.exc, self.eval(h.type, g, loc)):
                        if h.name:
                            self.store(h.name, e.exc, g, loc)
                        self._handling = getattr(self, "_handling", [])
                        self._handling.append(e)
                        try:
                            self.exec_block(h.body, g, loc)
                        finally:
                            self._handling.pop()
                        break
                else:
                    raise
            else:
                self.exec_block(s.orelse, g, loc)
        finally:
            if s.finalbody:
                self.exec_block(s.finalbody, g, loc)

    def exc_matches(self, exc: ExcInstance, spec: Any) -> bool:
        specs = spec if isinstance(spec, tuple) else (spec,)
        for sp in specs:
            if isinstance(sp, ExcClass) and exc.cls.is_sub(sp):
                return True
            if not isinstance(sp, ExcClass):
                self.raise_exc("TypeError", "catching classes that do not inherit from BaseException is not allowed")
        return False

    def do_raise(self, s: ast.Raise, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if s.exc is None:
            handling = getattr(self, "_handling", [])
            if handling:
                raise handling[-1]
            self.raise_exc("RuntimeError", "No active exception to reraise")
        v = self.eval(s.exc, g, loc)
        if isinstance(v, ExcClass):
            v = ExcInstance(v)
        if not isinstance(v, ExcInstance):
            self.raise_exc("TypeError", "exceptions must derive from BaseException")
        v.tb = []
        if v.cls.name == "SystemExit":
            raise SysExit(self._exit_code(v.args[0] if v.args else None))
        raise PyRaise(v)

    def do_with(self, s: ast.With, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        opened: list[Any] = []
        try:
            for item in s.items:
                v = self.eval(item.context_expr, g, loc)
                if not isinstance(v, (File, Stream)):
                    raise Unsupported("context manager")
                opened.append(v)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, v, g, loc)
            self.exec_block(s.body, g, loc)
        finally:
            for v in reversed(opened):
                if isinstance(v, File):
                    self.file_close(v)

    # ---- names --------------------------------------------------------

    def store(self, name: str, val: Any, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if loc is None or name in loc.get("__globals__", ()):
            g[name] = val
            return
        if name in loc.get("__nonlocals__", ()):
            for scope in loc.get("__closure__", []):
                if name in scope:
                    scope[name] = val
                    return
        loc[name] = val

    def lookup(self, name: str, g: dict[str, Any], loc: dict[str, Any] | None) -> Any:
        if loc is not None:
            if name in loc and name not in _SCOPE_KEYS:
                return loc[name]
            for scope in loc.get("__closure__", []):
                if name in scope:
                    return scope[name]
        if name in g:
            return g[name]
        if name in self.builtins:
            return self.builtins[name]
        if name in EXC:
            return EXC[name]
        return self.raise_exc("NameError", f"name '{name}' is not defined")

    def assign(self, t: ast.expr, val: Any, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if isinstance(t, ast.Name):
            self.store(t.id, val, g, loc)
        elif isinstance(t, (ast.Tuple, ast.List)):
            items = list(self.iterate(val))
            star = [i for i, e in enumerate(t.elts) if isinstance(e, ast.Starred)]
            if star:
                i = star[0]
                after = len(t.elts) - i - 1
                if len(items) < len(t.elts) - 1:
                    self.raise_exc("ValueError", f"not enough values to unpack (expected at least {len(t.elts) - 1}, got {len(items)})")
                for e, v in zip(t.elts[:i], items[:i]):
                    self.assign(e, v, g, loc)
                self.assign(t.elts[i].value, items[i: len(items) - after], g, loc)  # type: ignore[attr-defined]
                for e, v in zip(t.elts[i + 1:], items[len(items) - after:]):
                    self.assign(e, v, g, loc)
                return
            if len(items) > len(t.elts):
                self.raise_exc("ValueError", f"too many values to unpack (expected {len(t.elts)})")
            if len(items) < len(t.elts):
                self.raise_exc("ValueError", f"not enough values to unpack (expected {len(t.elts)}, got {len(items)})")
            for e, v in zip(t.elts, items):
                self.assign(e, v, g, loc)
        elif isinstance(t, ast.Subscript):
            obj = self.eval(t.value, g, loc)
            key = self.eval(t.slice, g, loc)
            if isinstance(obj, (list, dict)):
                obj[key] = val
                self.charge(obj)
            else:
                self.raise_exc("TypeError", f"'{_type_name(obj)}' object does not support item assignment")
        elif isinstance(t, ast.Attribute):
            raise Unsupported("attribute assignment")
        else:
            raise Unsupported("assign target")

    def delete(self, t: ast.expr, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if isinstance(t, ast.Name):
            scope = loc if loc is not None and t.id in loc else g
            if t.id not in scope:
                self.raise_exc("NameError", f"name '{t.id}' is not defined")
            del scope[t.id]
        elif isinstance(t, ast.Subscript):
            obj = self.eval(t.value, g, loc)
            key = self.eval(t.slice, g, loc)
            if not isinstance(obj, (list, dict)):
                self.raise_exc("TypeError", f"'{_type_name(obj)}' object doesn't support item deletion")
            del obj[key]
        else:
            raise Unsupported("del target")

    # ---- functions ----------------------------------------------------

    def make_function(self, node: Any, g: dict[str, Any], loc: dict[str, Any] | None) -> Function:
        a = node.args
        if a.posonlyargs:
            raise Unsupported("posonly")
        defaults = [self.eval(d, g, loc) for d in a.defaults]
        kw_defaults = [self.eval(d, g, loc) if d is not None else _MISSING for d in a.kw_defaults]
        closure = []
        if loc is not None:
            closure = [loc] + loc.get("__closure__", [])
        return Function(self, node, closure, defaults, kw_defaults)

    def call_function(self, fn: Function, args: list[Any], kwargs: dict[str, Any]) -> Any:
        if len(self.frames) >= MAX_DEPTH:
            self.raise_exc("RecursionError", "maximum recursion depth exceeded")
        node = fn.node
        a = node.args
        loc: dict[str, Any] = {"__closure__": fn.closure}
        names = [p.arg for p in a.args]
        if len(args) > len(names) and a.vararg is None:
            self.raise_exc("TypeError", f"{fn.name}() takes {len(names)} positional argument{'s' if len(names) != 1 else ''} but {len(args)} were given")
        for n, v in zip(names, args):
            loc[n] = v
        if a.vararg is not None:
            loc[a.vararg.arg] = tuple(args[len(names):])
        extra: dict[str, Any] = {}
        kwonly = [p.arg for p in a.kwonlyargs]
        for k, v in kwargs.items():
            if k in names or k in kwonly:
                if k in loc:
                    self.raise_exc("TypeError", f"{fn.name}() got multiple values for argument '{k}'")
                loc[k] = v
            elif a.kwarg is not None:
                extra[k] = v
            else:
                self.raise_exc("TypeError", f"{fn.name}() got an unexpected keyword argument '{k}'")
        first_default = len(names) - len(fn.defaults)
        missing = []
        for i, n in enumerate(names):
            if n not in loc:
                if i >= first_default:
                    loc[n] = fn.defaults[i - first_default]
                else:
                    missing.append(n)
        if missing:
            q = " and ".join(f"'{m}'" for m in missing) if len(missing) <= 2 else ", ".join(f"'{m}'" for m in missing)
            self.raise_exc("TypeError", f"{fn.name}() missing {len(missing)} required positional argument{'s' if len(missing) != 1 else ''}: {q}")
        for n, d in zip(kwonly, fn.kw_defaults):
            if n not in loc:
                if d is _MISSING:
                    self.raise_exc("TypeError", f"{fn.name}() missing 1 required keyword-only argument: '{n}'")
                loc[n] = d
        if a.kwarg is not None:
            loc[a.kwarg.arg] = extra
        if isinstance(node, ast.Lambda):
            return self.eval(node.body, self._fn_globals(fn), loc)
        self.frames.append([fn.filename, fn.name, node.lineno, fn.lines])
        try:
            self.exec_block(node.body, self._fn_globals(fn), loc)
        except _Return as r:
            return r.value
        finally:
            self.frames.pop()
        return None

    def _fn_globals(self, fn: Function) -> dict[str, Any]:
        return self.globals

    def call(self, f: Any, args: list[Any], kwargs: dict[str, Any]) -> Any:
        self.tick()
        if isinstance(f, Function):
            return self.call_function(f, args, kwargs)
        if isinstance(f, (Builtin, TypeObj)):
            fn = f.fn if isinstance(f, Builtin) else f.ctor
            if fn is None:
                return self.raise_exc("TypeError", f"cannot create '{f.name}' instances")
            try:
                return self.charge(fn(*args, **kwargs))
            except TypeError as e:
                # Name our function as Python would, not the helper behind it.
                msg = re.sub(r"^[\w.<>]+\(\)", f"{f.name}()", str(e))
                return self.raise_exc("TypeError", msg)
        if isinstance(f, ExcClass):
            if kwargs:
                self.raise_exc("TypeError", f"{f.name}() takes no keyword arguments")
            return ExcInstance(f, tuple(args))
        return self.raise_exc("TypeError", f"'{_type_name(f)}' object is not callable")

    # ---- expressions --------------------------------------------------

    def truth(self, v: Any) -> bool:
        if isinstance(v, (Module, Builtin, Function, TypeObj, ExcClass, ExcInstance, File, Stream, Hash)):
            return True
        return bool(v)

    def iterate(self, v: Any) -> Any:
        if isinstance(v, (str, bytes, list, tuple, range, set, Record)):
            return v
        if isinstance(v, dict):
            return list(v.keys())
        if isinstance(v, File):
            return self.file_lines(v)
        if isinstance(v, Stream) and v.sname == "<stdin>":
            rest = self.stdin[self.stdin_pos:]
            self.stdin_pos = len(self.stdin)
            return rest.splitlines(keepends=True)
        return self.raise_exc("TypeError", f"'{_type_name(v)}' object is not iterable")

    def eval(self, n: ast.expr, g: dict[str, Any], loc: dict[str, Any] | None) -> Any:
        self.tick()
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            return self.lookup(n.id, g, loc)
        if isinstance(n, ast.BinOp):
            return self.binop(n.op, self.eval(n.left, g, loc), self.eval(n.right, g, loc))
        if isinstance(n, ast.UnaryOp):
            v = self.eval(n.operand, g, loc)
            if isinstance(n.op, ast.Not):
                return not self.truth(v)
            if isinstance(n.op, ast.USub):
                return -v
            if isinstance(n.op, ast.UAdd):
                return +v
            if isinstance(n.op, ast.Invert):
                return ~v
        if isinstance(n, ast.BoolOp):
            val: Any = None
            for e in n.values:
                val = self.eval(e, g, loc)
                if isinstance(n.op, ast.And) and not self.truth(val):
                    return val
                if isinstance(n.op, ast.Or) and self.truth(val):
                    return val
            return val
        if isinstance(n, ast.Compare):
            left = self.eval(n.left, g, loc)
            for op, comp in zip(n.ops, n.comparators):
                right = self.eval(comp, g, loc)
                if not self.compare(op, left, right):
                    return False
                left = right
            return True
        if isinstance(n, ast.IfExp):
            return self.eval(n.body if self.truth(self.eval(n.test, g, loc)) else n.orelse, g, loc)
        if isinstance(n, ast.Call):
            return self.eval_call(n, g, loc)
        if isinstance(n, ast.Attribute):
            return self.getattr(self.eval(n.value, g, loc), n.attr)
        if isinstance(n, ast.Subscript):
            obj = self.eval(n.value, g, loc)
            key = self.eval(n.slice, g, loc)
            if isinstance(obj, (str, bytes, list, tuple, dict, range, Record)):
                if isinstance(obj, dict) and key not in obj:
                    self.raise_exc("KeyError", key)
                if isinstance(obj, (list, tuple, str, bytes, range)) and isinstance(key, int) and not -len(obj) <= key < len(obj):
                    kind = {str: "string", bytes: "index", tuple: "tuple", range: "range object"}.get(type(obj), "list")
                    self.raise_exc("IndexError", f"{kind} index out of range")
                return self.charge(obj[key])
            return self.raise_exc("TypeError", f"'{_type_name(obj)}' object is not subscriptable")
        if isinstance(n, ast.Slice):
            return slice(
                self.eval(n.lower, g, loc) if n.lower else None,
                self.eval(n.upper, g, loc) if n.upper else None,
                self.eval(n.step, g, loc) if n.step else None,
            )
        if isinstance(n, ast.List):
            return self.charge(self.elts(n.elts, g, loc))
        if isinstance(n, ast.Tuple):
            return self.charge(tuple(self.elts(n.elts, g, loc)))
        if isinstance(n, ast.Set):
            return self.charge(set(self.elts(n.elts, g, loc)))
        if isinstance(n, ast.Dict):
            d: dict[Any, Any] = {}
            for k, v in zip(n.keys, n.values):
                if k is None:
                    d.update(self.eval(v, g, loc))
                else:
                    d[self.eval(k, g, loc)] = self.eval(v, g, loc)
            return self.charge(d)
        if isinstance(n, ast.JoinedStr):
            parts = []
            for v in n.values:
                if isinstance(v, ast.Constant):
                    parts.append(v.value)
                else:
                    parts.append(self.formatted(v, g, loc))  # type: ignore[arg-type]
            return self.charge("".join(parts))
        if isinstance(n, ast.FormattedValue):
            return self.formatted(n, g, loc)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            return self.comprehension(n, g, loc)
        if isinstance(n, ast.Lambda):
            return self.make_function(n, g, loc)
        if isinstance(n, ast.Starred):
            raise Unsupported("starred")
        if isinstance(n, ast.NamedExpr):
            v = self.eval(n.value, g, loc)
            self.store(n.target.id, v, g, loc)
            return v
        raise Unsupported(type(n).__name__)

    def elts(self, elts: list[ast.expr], g: dict[str, Any], loc: dict[str, Any] | None) -> list[Any]:
        out: list[Any] = []
        for e in elts:
            if isinstance(e, ast.Starred):
                out.extend(self.iterate(self.eval(e.value, g, loc)))
            else:
                out.append(self.eval(e, g, loc))
        return out

    def formatted(self, v: ast.FormattedValue, g: dict[str, Any], loc: dict[str, Any] | None) -> str:
        val = self.eval(v.value, g, loc)
        if v.conversion == ord("r"):
            val = repr(val)
        elif v.conversion in (ord("s"), ord("a")):
            val = _str(val) if v.conversion == ord("s") else ascii(val)
        spec = ""
        if v.format_spec is not None:
            spec = self.eval(v.format_spec, g, loc)
        return self.format_value(val, spec)

    def format_value(self, val: Any, spec: str) -> str:
        if any(len(run) >= 5 for run in "".join(c if c.isdigit() else " " for c in spec).split()):
            raise Unsupported("format width")
        if not spec:
            return _str(val)
        if isinstance(val, (int, float, str)):
            return format(val, spec)
        return format(_str(val), spec)

    def comprehension(self, n: Any, g: dict[str, Any], loc: dict[str, Any] | None) -> Any:
        scope: dict[str, Any] = {"__closure__": ([loc] + loc.get("__closure__", [])) if loc is not None else []}
        out: list[Any] = []
        dout: dict[Any, Any] = {}

        def rec(i: int) -> None:
            if i == len(n.generators):
                if isinstance(n, ast.DictComp):
                    dout[self.eval(n.key, g, scope)] = self.eval(n.value, g, scope)
                else:
                    out.append(self.eval(n.elt, g, scope))
                if len(out) + len(dout) > MAX_CONTAINER:
                    self.raise_exc("MemoryError")
                return
            gen = n.generators[i]
            src = self.eval(gen.iter, g, scope if i else loc)
            for item in self.iterate(src):
                self.tick()
                self.assign(gen.target, item, g, scope)
                if all(self.truth(self.eval(c, g, scope)) for c in gen.ifs):
                    rec(i + 1)

        rec(0)
        if isinstance(n, ast.DictComp):
            return self.charge(dout)
        if isinstance(n, ast.SetComp):
            return self.charge(set(out))
        return self.charge(out)

    def eval_call(self, n: ast.Call, g: dict[str, Any], loc: dict[str, Any] | None) -> Any:
        f = self.eval(n.func, g, loc)
        args = self.elts(n.args, g, loc)
        kwargs: dict[str, Any] = {}
        for kw in n.keywords:
            if kw.arg is None:
                kwargs.update(self.eval(kw.value, g, loc))
            else:
                kwargs[kw.arg] = self.eval(kw.value, g, loc)
        if isinstance(f, Builtin) and f.name in ("exec", "eval"):
            return f.fn(*args, _g=g, _loc=loc, **kwargs)
        return self.call(f, args, kwargs)

    def binop(self, op: ast.operator, a: Any, b: Any, inplace: bool = False) -> Any:
        for v in (a, b):
            if isinstance(v, (Module, Builtin, Function, TypeObj, ExcClass, ExcInstance, File, Stream, Hash, Record)):
                sym = _OPSYM.get(type(op), "?")
                return self.raise_exc("TypeError", f"unsupported operand type(s) for {sym}: '{_type_name(a)}' and '{_type_name(b)}'")
        if isinstance(op, ast.Mult):
            for seq, k in ((a, b), (b, a)):
                if isinstance(seq, (str, bytes, list, tuple)) and isinstance(k, int):
                    if len(seq) * max(k, 0) > MAX_SEQ * 16:
                        self.raise_exc("MemoryError")
            if isinstance(a, int) and isinstance(b, int) and a.bit_length() + b.bit_length() > MAX_INT_BITS:
                raise Unsupported("int")
        elif isinstance(op, ast.Pow):
            if isinstance(a, int) and isinstance(b, int) and b > 0 and a not in (0, 1, -1) and max(a.bit_length(), 1) * b > MAX_INT_BITS:
                raise Unsupported("int")
            if isinstance(b, (int, float)) and abs(b) > 10_000:
                raise Unsupported("pow")
        elif isinstance(op, ast.LShift):
            if isinstance(b, int) and b > MAX_INT_BITS:
                raise Unsupported("shift")
        elif isinstance(op, ast.Mod) and isinstance(a, (str, bytes)):
            fmt = a if isinstance(a, str) else a.decode("latin-1")
            if any(len(run) >= 5 for run in "".join(c if c.isdigit() else " " for c in fmt).split()):
                raise Unsupported("format width")
            for v in (b if isinstance(b, tuple) else (b,)):
                if not isinstance(v, (str, bytes, int, float, bool, type(None), list, tuple, dict)):
                    b = tuple(_str(x) for x in (b if isinstance(b, tuple) else (b,)))
                    break
        elif isinstance(op, ast.Add) and isinstance(a, list) and inplace:
            a.extend(self.iterate(b))
            return self.charge(a)
        fn = _BINOPS.get(type(op))
        if fn is None:
            raise Unsupported("binop")
        return self.charge(fn(a, b))

    def compare(self, op: ast.cmpop, a: Any, b: Any) -> bool:
        if isinstance(op, ast.Is):
            return a is b
        if isinstance(op, ast.IsNot):
            return a is not b
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(b, dict):
                r = a in b
            elif isinstance(b, (str, bytes, list, tuple, set, range)):
                r = a in b
            else:
                return self.raise_exc("TypeError", f"argument of type '{_type_name(b)}' is not iterable")
            return r if isinstance(op, ast.In) else not r
        if isinstance(op, ast.Eq):
            return bool(a == b)
        if isinstance(op, ast.NotEq):
            return bool(a != b)
        fn = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}[type(op)]
        try:
            return bool(fn(a, b))
        except TypeError:
            sym = {ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">="}[type(op)]
            return self.raise_exc("TypeError", f"'{sym}' not supported between instances of '{_type_name(a)}' and '{_type_name(b)}'")

    # ---- attributes ---------------------------------------------------

    def getattr(self, obj: Any, name: str) -> Any:
        if name == "__class__":
            return self.builtins["type"].ctor(obj)
        if name.startswith("__") and name not in ("__name__", "__version__", "__file__", "__doc__"):
            return self.raise_exc("AttributeError", f"'{_type_name(obj)}' object has no attribute '{name}'")
        if isinstance(obj, Module):
            if name in obj.attrs:
                return obj.attrs[name]
            if name == "__name__":
                return obj.name
            if name == "__file__" and obj.path != "built-in":
                return obj.path
            if name in obj.stub:
                raise Unsupported(f"{obj.name}.{name}")
            return self.raise_exc("AttributeError", f"module '{obj.name}' has no attribute '{name}'")
        if isinstance(obj, ExcInstance):
            if name == "args":
                return obj.args
            if name in ("errno", "strerror", "filename"):
                return getattr(obj, name)
        if isinstance(obj, Record):
            try:
                return obj.get(name)
            except KeyError:
                pass
        if isinstance(obj, (File, Stream)):
            m = self.io_method(obj, name)
            if m is not None:
                return m
        if isinstance(obj, Hash):
            if name in ("hexdigest", "digest"):
                return Builtin(name, lambda: getattr(obj.h, name)(), "_hashlib.HASH")
            if name == "update":
                return Builtin(name, lambda data: obj.h.update(_bytes_arg(self, data)), "_hashlib.HASH")
            if name in ("name", "digest_size"):
                return getattr(obj.h, name)
        if isinstance(obj, (TypeObj, ExcClass)) and name == "__name__":
            return obj.name
        if isinstance(obj, Function) and name == "__name__":
            return obj.name
        tp = type(obj)
        if tp in _SAFE_METHODS and name in _SAFE_METHODS[tp]:
            return self.native_method(obj, name)
        if tp is str and name in ("join", "replace", "format", "center", "ljust", "rjust", "zfill", "expandtabs"):
            return self.native_method(obj, name)
        if tp is bytes and name in ("join", "replace"):
            return self.native_method(obj, name)
        if tp is list and name == "sort":
            return Builtin("sort", lambda key=None, reverse=False: self._sort(obj, key, reverse), "list")
        if tp is dict and name == "fromkeys":
            return Builtin("fromkeys", lambda it, v=None: dict.fromkeys(self.iterate(it), v), "dict")
        if tp in (int, float) and name in ("real", "imag"):
            return getattr(obj, name)
        return self.raise_exc("AttributeError", f"'{_type_name(obj)}' object has no attribute '{name}'")

    def _sort(self, lst: list[Any], key: Any, reverse: bool) -> None:
        if key is None:
            lst.sort(reverse=bool(reverse))
            return
        keyed = [(self.call(key, [x], {}), i, x) for i, x in enumerate(lst)]
        keyed.sort(key=lambda t: (t[0], t[1]), reverse=bool(reverse))
        lst[:] = [x for _k, _i, x in keyed]

    def native_method(self, obj: Any, name: str) -> Builtin:
        meth = getattr(obj, name)
        tname = _type_name(obj)

        def bound(*args: Any, **kwargs: Any) -> Any:
            if name == "join":
                items = list(self.iterate(args[0])) if args else []
                total = sum(len(x) for x in items if isinstance(x, (str, bytes))) + len(obj) * len(items)
                if total > MAX_SEQ * 16:
                    self.raise_exc("MemoryError")
                for x in items:
                    if not isinstance(x, type(obj)):
                        self.raise_exc("TypeError", f"sequence item {items.index(x)}: expected {'str' if isinstance(obj, str) else 'a bytes-like object'} instance, {_type_name(x)} found")
                return meth(items)
            if name == "replace" and len(args) >= 2:
                old, new = args[0], args[1]
                cnt = obj.count(old) if old else len(obj) + 1
                if len(obj) + cnt * max(len(new) - len(old), 0) > MAX_SEQ * 16:
                    self.raise_exc("MemoryError")
            if name in ("center", "ljust", "rjust", "zfill") and args and isinstance(args[0], int) and args[0] > MAX_SEQ * 16:
                self.raise_exc("MemoryError")
            if name == "expandtabs" and (args and isinstance(args[0], int) and args[0] > 64):
                raise Unsupported("expandtabs")
            if name == "format":
                return self.str_format(obj, args, kwargs)
            if name in ("extend", "update", "union", "intersection", "difference", "symmetric_difference", "issubset", "issuperset", "isdisjoint"):
                args = tuple(list(self.iterate(a)) if not isinstance(a, (dict, set)) else a for a in args)
            if name in ("append", "extend", "insert", "add", "update") and len(obj) > MAX_CONTAINER:
                self.raise_exc("MemoryError")
            if name == "encode" and args and str(args[0]).lower().replace("_", "-") not in ("utf-8", "utf8", "ascii", "latin-1", "latin1", "utf-16", "base64"):
                raise Unsupported("codec")
            if name == "decode" and args and str(args[0]).lower().replace("_", "-") not in ("utf-8", "utf8", "ascii", "latin-1", "latin1", "utf-16"):
                raise Unsupported("codec")
            res = meth(*args, **kwargs)
            if isinstance(res, (type({}.keys()), type({}.values()), type({}.items()))):
                return list(res)
            return res

        return Builtin(name, bound, tname)

    def str_format(self, fmt: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
        out = []
        auto = 0
        for literal, field, spec, conv in string.Formatter().parse(fmt):
            out.append(literal)
            if field is None:
                continue
            if "." in field or "[" in field:
                raise Unsupported("format field")
            if field == "":
                if auto >= len(args):
                    self.raise_exc("IndexError", f"Replacement index {auto} out of range for positional args tuple")
                val = args[auto]
                auto += 1
            elif field.isdigit():
                i = int(field)
                if i >= len(args):
                    self.raise_exc("IndexError", f"Replacement index {i} out of range for positional args tuple")
                val = args[i]
            else:
                if field not in kwargs:
                    self.raise_exc("KeyError", field)
                val = kwargs[field]
            if conv == "r":
                val = repr(val)
            elif conv == "s":
                val = _str(val)
            out.append(self.format_value(val, spec or ""))
        return self.charge("".join(out))

    # ---- files --------------------------------------------------------

    def resolve(self, p: Any) -> str:
        if not isinstance(p, (str, bytes)):
            self.raise_exc("TypeError", f"expected str, bytes or os.PathLike object, not {_type_name(p)}")
        s = p.decode() if isinstance(p, bytes) else p
        if s.startswith("~"):
            s = self.cmd.user.get("home", "/root") + s[1:]
        return self.fs.resolve_path(s, self.cmd.cwd)

    def open_file(self, path: Any, mode: str = "r", *args: Any, **kwargs: Any) -> File:
        if isinstance(path, int):
            raise Unsupported("open fd")
        full = self.resolve(path)
        if not isinstance(mode, str) or not mode or any(c not in "rwxabt+" for c in mode):
            self.raise_exc("ValueError", f"invalid mode: '{mode}'")
        f = File(self, path if isinstance(path, str) else path.decode(), full, mode)
        uid, gid = int(self.cmd.user["uid"]), int(self.cmd.user["gid"])
        node = self.fs.getfile(full)
        if node is not None and node[fsmod.A_TYPE] == fsmod.T_DIR:
            self.oserror("IsADirectoryError", 21, "Is a directory", f.shown)
        if f.writing:
            from cowrie.shell import procwrite

            if procwrite.writable(self.cmd.protocol, full, uid):
                f.proc = True
                return f
            if "x" in mode and node is not None:
                self.oserror("FileExistsError", 17, "File exists", f.shown)
            parent = posixpath.dirname(full)
            pnode = self.fs.getfile(parent)
            if pnode is None:
                self.oserror("FileNotFoundError", 2, "No such file or directory", f.shown)
            if any(parent == sp or parent.startswith(sp + "/") for sp in fsmod.SPECIAL_PATHS):
                self.oserror("PermissionError", 13, "Permission denied", f.shown)
            if uid != 0 and node is not None and not (node[fsmod.A_UID] == uid and node[fsmod.A_MODE] & 0o200 or node[fsmod.A_MODE] & 0o002):
                self.oserror("PermissionError", 13, "Permission denied", f.shown)
            if uid != 0 and node is None and not (pnode[fsmod.A_UID] == uid or pnode[fsmod.A_MODE] & 0o002):
                self.oserror("PermissionError", 13, "Permission denied", f.shown)
            if "a" in mode or "+" in mode and "w" not in mode:
                try:
                    f.buf = self.fs.file_contents(full) if node is not None else b""
                except Exception:
                    f.buf = b""
                f.pos = len(f.buf) if "a" in mode else 0
            if "w" in mode or node is None:
                self._flush(f, create=True)
            return f
        if node is None:
            self.oserror("FileNotFoundError", 2, "No such file or directory", f.shown)
        if not self.fs.is_readable(full, uid, gid):
            self.oserror("PermissionError", 13, "Permission denied", f.shown)
        try:
            f.buf = self.fs.file_contents(full)[: 4 << 20]
        except fsmod.FileNotFound:
            self.oserror("FileNotFoundError", 2, "No such file or directory", f.shown)
        except IsADirectoryError:
            self.oserror("IsADirectoryError", 21, "Is a directory", f.shown)
        self.alloc += len(f.buf)
        return f

    def _flush(self, f: File, create: bool = False) -> None:
        if f.proc:
            return
        try:
            node = self.fs.getfile(f.path)
            if node is None or create and "w" in f.mode:
                if node is None or node[fsmod.A_REALFILE]:
                    self.fs.mkfile(f.path, int(self.cmd.user["uid"]), int(self.cmd.user["gid"]), len(f.buf), 0o100644)
                node = self.fs.getfile(f.path)
            if node is not None:
                node[fsmod.A_CONTENTS] = bytes(f.buf)
                node[fsmod.A_SIZE] = len(f.buf)
                node[fsmod.A_REALFILE] = None
        except fsmod.PermissionDenied:
            self.oserror("PermissionError", 13, "Permission denied", f.shown)
        except fsmod.OperationNotPermitted:
            self.oserror("PermissionError", 1, "Operation not permitted", f.shown)

    def file_close(self, f: File) -> None:
        if not f.closed and f.writing and not f.proc:
            self._flush(f)
        f.closed = True

    def _check_open(self, f: File) -> None:
        if f.closed:
            self.raise_exc("ValueError", "I/O operation on closed file.")

    def file_lines(self, f: File) -> list[Any]:
        self._check_open(f)
        rest = f.buf[f.pos:]
        f.pos = len(f.buf)
        lines = rest.splitlines(keepends=True)
        return lines if f.binary else [ln.decode("utf-8", "replace") for ln in lines]

    def io_method(self, obj: Any, name: str) -> Builtin | None:
        if isinstance(obj, Stream):
            if obj.sname in ("<stdout>", "<stderr>"):
                err = obj.sname == "<stderr>"
                if name == "write":
                    def w(s: Any) -> int:
                        if not isinstance(s, str):
                            self.raise_exc("TypeError", f"write() argument must be str, not {_type_name(s)}")
                        self.out(s, err)
                        return len(s)
                    return Builtin("write", w, "_io.TextIOWrapper")
                if name in ("flush", "close"):
                    return Builtin(name, lambda: None, "_io.TextIOWrapper")
                if name == "isatty":
                    return Builtin(name, lambda: bool(getattr(self.cmd.protocol, "terminal", None)) and not err, "_io.TextIOWrapper")
                if name == "buffer":
                    raise Unsupported("buffer")
            else:
                if name == "read":
                    def r(n: int = -1) -> str:
                        rest = self.stdin[self.stdin_pos:]
                        take = rest if n is None or n < 0 else rest[:n]
                        self.stdin_pos += len(take)
                        return take
                    return Builtin("read", r, "_io.TextIOWrapper")
                if name == "readline":
                    return Builtin("readline", self._stdin_readline, "_io.TextIOWrapper")
                if name == "readlines":
                    return Builtin("readlines", lambda: list(self.iterate(obj)), "_io.TextIOWrapper")
                if name == "isatty":
                    return Builtin(name, lambda: False, "_io.TextIOWrapper")
            return None
        f: File = obj
        if name == "read":
            def read(n: int = -1) -> Any:
                self._check_open(f)
                if f.writing and "+" not in f.mode:
                    raise PyRaise(ExcInstance(EXC["OSError"], ("not readable",)))
                data = f.buf[f.pos:] if n is None or n < 0 else f.buf[f.pos: f.pos + n]
                f.pos += len(data)
                return data if f.binary else data.decode("utf-8", "replace")
            return Builtin("read", read, "_io.TextIOWrapper")
        if name == "readline":
            def readline(*_a: Any) -> Any:
                self._check_open(f)
                i = f.buf.find(b"\n", f.pos)
                end = len(f.buf) if i < 0 else i + 1
                data = f.buf[f.pos: end]
                f.pos = end
                return data if f.binary else data.decode("utf-8", "replace")
            return Builtin("readline", readline, "_io.TextIOWrapper")
        if name == "readlines":
            return Builtin("readlines", lambda *_a: self.file_lines(f), "_io.TextIOWrapper")
        if name == "write":
            def write(s: Any) -> int:
                self._check_open(f)
                if not f.writing:
                    raise PyRaise(ExcInstance(EXC["OSError"], ("not writable",)))
                if f.binary and not isinstance(s, (bytes, bytearray)):
                    self.raise_exc("TypeError", f"a bytes-like object is required, not '{_type_name(s)}'")
                if not f.binary and not isinstance(s, str):
                    self.raise_exc("TypeError", f"write() argument must be str, not {_type_name(s)}")
                data = bytes(s) if f.binary else s.encode("utf-8")
                if f.proc:
                    from cowrie.shell import procwrite

                    procwrite.write(self.cmd.protocol, f.path, data)
                    return len(s)
                if len(f.buf) + len(data) > 4 << 20:
                    self.oserror("OSError", 28, "No space left on device", f.shown)
                f.buf = f.buf[: f.pos] + data + f.buf[f.pos + len(data):]
                f.pos += len(data)
                self.alloc += len(data)
                self._flush(f)
                return len(s)
            return Builtin("write", write, "_io.TextIOWrapper")
        if name == "writelines":
            return Builtin("writelines", lambda lines: [self.io_method(f, "write").fn(x) for x in self.iterate(lines)] and None, "_io.TextIOWrapper")  # type: ignore[union-attr]
        if name == "close":
            return Builtin("close", lambda: self.file_close(f), "_io.TextIOWrapper")
        if name in ("flush",):
            return Builtin(name, lambda: None, "_io.TextIOWrapper")
        if name == "seek":
            def seek(off: int, whence: int = 0) -> int:
                f.pos = max(0, off if whence == 0 else (f.pos + off if whence == 1 else len(f.buf) + off))
                return f.pos
            return Builtin("seek", seek, "_io.TextIOWrapper")
        if name == "tell":
            return Builtin("tell", lambda: f.pos, "_io.TextIOWrapper")
        if name == "name":
            return f.shown  # type: ignore[return-value]
        if name == "mode":
            return f.mode  # type: ignore[return-value]
        if name == "closed":
            return f.closed  # type: ignore[return-value]
        if name == "fileno":
            return Builtin("fileno", lambda: 3, "_io.TextIOWrapper")
        return None

    def _stdin_readline(self, *_a: Any) -> str:
        rest = self.stdin[self.stdin_pos:]
        i = rest.find("\n")
        line = rest if i < 0 else rest[: i + 1]
        self.stdin_pos += len(line)
        return line

    # ---- imports ------------------------------------------------------

    def do_import(self, s: Any, g: dict[str, Any], loc: dict[str, Any] | None) -> None:
        if isinstance(s, ast.Import):
            for alias in s.names:
                mod = self.import_module(alias.name)
                if alias.asname:
                    self.store(alias.asname, mod, g, loc)
                else:
                    top = alias.name.split(".")[0]
                    self.store(top, self.import_module(top), g, loc)
            return
        if s.level:
            self.raise_exc("ImportError", "attempted relative import with no known parent package")
        mod = self.import_module(s.module or "")
        for alias in s.names:
            if alias.name == "*":
                for k, v in mod.attrs.items():
                    if not k.startswith("_"):
                        self.store(k, v, g, loc)
                continue
            if alias.name in mod.attrs:
                val = mod.attrs[alias.name]
            elif f"{mod.name}.{alias.name}" in _MODULES:
                val = self.import_module(f"{mod.name}.{alias.name}")
            elif alias.name in mod.stub:
                raise Unsupported(f"from {mod.name} import {alias.name}")
            else:
                self.raise_exc("ImportError", f"cannot import name '{alias.name}' from '{mod.name}' ({mod.path})")
            self.store(alias.asname or alias.name, val, g, loc)

    def import_module(self, name: str) -> Module:
        if name in self.modules:
            return self.modules[name]
        if name in _MODULES:
            mod = _MODULES[name](self)
            self.modules[name] = mod
            if "." in name:
                parent = self.import_module(name.rsplit(".", 1)[0])
                parent.attrs.setdefault(name.rsplit(".", 1)[1], mod)
            return mod
        top = name.split(".")[0]
        if top in _INSTALLED_UNEMULATED:
            raise Unsupported(f"import {name}")
        if top in _MODULES:
            self.raise_exc("ModuleNotFoundError", f"No module named '{name}'; '{top}' is not a package" if top != name and not _MODULES[top](self).attrs.get(name.split('.')[1]) else f"No module named '{name}'")
        return self.raise_exc("ModuleNotFoundError", f"No module named '{top}'" if top != name and top not in _MODULES else f"No module named '{name}'")

    # ---- builtins -----------------------------------------------------

    def _make_builtins(self) -> dict[str, Any]:
        I = self  # noqa: N806

        def _print(*args: Any, sep: Any = " ", end: Any = "\n", file: Any = None, flush: bool = False) -> None:
            sep = " " if sep is None else sep
            end = "\n" if end is None else end
            if not isinstance(sep, str):
                I.raise_exc("TypeError", f"sep must be None or a string, not {_type_name(sep)}")
            text = sep.join(_str(a) for a in args) + end
            I.charge(text)
            if file is None or isinstance(file, Stream):
                I.out(text, err=isinstance(file, Stream) and file.sname == "<stderr>")
            elif isinstance(file, File):
                I.io_method(file, "write").fn(text)  # type: ignore[union-attr]
            else:
                I.raise_exc("AttributeError", f"'{_type_name(file)}' object has no attribute 'write'")

        def _len(v: Any) -> int:
            if isinstance(v, (str, bytes, list, tuple, dict, set, range, Record)):
                return len(v)
            return I.raise_exc("TypeError", f"object of type '{_type_name(v)}' has no len()")

        def _range(*a: Any) -> range:
            for x in a:
                if not isinstance(x, int):
                    I.raise_exc("TypeError", f"'{_type_name(x)}' object cannot be interpreted as an integer")
            return range(*a)

        def _seq(ctor: Any) -> Any:
            def make(v: Any = _MISSING) -> Any:
                if v is _MISSING:
                    return ctor()
                items = I.iterate(v)
                if isinstance(items, range) and len(items) > MAX_CONTAINER:
                    I.raise_exc("MemoryError")
                if isinstance(v, dict) and ctor is dict:
                    return dict(v)
                if ctor is dict:
                    return dict(list(items))
                return ctor(items)
            return make

        def _str_ctor(v: Any = "", encoding: Any = None, errors: Any = "strict") -> str:
            if isinstance(v, bytes) and encoding is not None:
                return v.decode(encoding, errors)
            return _str(v)

        def _int(v: Any = 0, base: Any = _MISSING) -> int:
            if base is not _MISSING:
                return int(v, base)
            if isinstance(v, (int, float, str, bytes, bool)):
                if isinstance(v, (str, bytes)) and len(v) > 4300:
                    I.raise_exc("ValueError", "Exceeds the limit (4300) for integer string conversion")
                return int(v)
            return I.raise_exc("TypeError", f"int() argument must be a string, a bytes-like object or a real number, not '{_type_name(v)}'")

        def _float(v: Any = 0.0) -> float:
            if isinstance(v, (int, float, str, bytes, bool)):
                return float(v)
            return I.raise_exc("TypeError", f"float() argument must be a string or a real number, not '{_type_name(v)}'")

        def _bytes(v: Any = b"", encoding: Any = None, errors: Any = "strict") -> bytes:
            if isinstance(v, str):
                if encoding is None:
                    I.raise_exc("TypeError", "string argument without an encoding")
                return v.encode(encoding, errors)
            if isinstance(v, int):
                if v > MAX_SEQ * 16:
                    I.raise_exc("MemoryError")
                return bytes(v)
            return bytes(list(I.iterate(v)))

        def _sorted(it: Any, key: Any = None, reverse: bool = False) -> list[Any]:
            lst = list(I.iterate(it))
            I._sort(lst, key, reverse)
            return lst

        def _minmax(fn: Any) -> Any:
            def mm(*args: Any, key: Any = None, default: Any = _MISSING) -> Any:
                items = list(I.iterate(args[0])) if len(args) == 1 else list(args)
                if not items:
                    if default is not _MISSING:
                        return default
                    I.raise_exc("ValueError", f"{fn.__name__}() arg is an empty sequence")
                if key is None:
                    return fn(items)
                keyed = [(I.call(key, [x], {}), x) for x in items]
                return fn(keyed, key=lambda t: t[0])[1]
            return mm

        def _sum(it: Any, start: Any = 0) -> Any:
            total = start
            for x in I.iterate(it):
                I.tick()
                total = I.binop(ast.Add(), total, x)
            return total

        def _map(f: Any, *its: Any) -> list[Any]:
            seqs = [list(I.iterate(i)) for i in its]
            return [I.call(f, list(t), {}) for t in zip(*seqs)]

        def _filter(f: Any, it: Any) -> list[Any]:
            return [x for x in I.iterate(it) if (I.truth(x) if f is None else I.truth(I.call(f, [x], {})))]

        def _isinstance(v: Any, t: Any) -> bool:
            specs = t if isinstance(t, tuple) else (t,)
            for sp in specs:
                if isinstance(sp, TypeObj):
                    if sp.pytype is object or isinstance(v, sp.pytype):
                        return True
                elif isinstance(sp, ExcClass):
                    if isinstance(v, ExcInstance) and v.cls.is_sub(sp):
                        return True
                else:
                    I.raise_exc("TypeError", "isinstance() arg 2 must be a type, a tuple of types, or a union")
            return False

        def _type(v: Any) -> Any:
            if isinstance(v, ExcInstance):
                return v.cls
            name = _type_name(v)
            return TYPES.get(name) or TypeObj(name, object, None)

        def _input(prompt: Any = "") -> str:
            if prompt:
                I.out(_str(prompt))
            if I.stdin_pos >= len(I.stdin):
                I.raise_exc("EOFError", "EOF when reading a line")
            return I._stdin_readline().rstrip("\n")

        def _exit(code: Any = None) -> None:
            raise SysExit(I._exit_code(code))

        def _exec(src: Any, g2: Any = None, l2: Any = None, *, _g: Any = None, _loc: Any = None) -> Any:
            if isinstance(src, bytes):
                src = src.decode("utf-8", "replace")
            if not isinstance(src, str):
                raise Unsupported("exec code object")
            if I.exec_nesting >= MAX_EXEC_NESTING:
                raise Unsupported("exec nesting")
            try:
                tree = ast.parse(src, filename="<string>", mode="exec", feature_version=(3, 10))
            except SyntaxError as e:
                raise PyRaise(ExcInstance(EXC["SyntaxError"], (f"{e.msg} (<string>, line {e.lineno})",))) from None
            gscope = g2 if isinstance(g2, dict) else _g
            I.exec_nesting += 1
            I.frames.append(["<string>", "<module>", 1, src.splitlines()])
            try:
                I.exec_block(tree.body, gscope, _loc if gscope is _g else None)
            finally:
                I.frames.pop()
                I.exec_nesting -= 1
            return None

        def _eval(src: Any, g2: Any = None, l2: Any = None, *, _g: Any = None, _loc: Any = None) -> Any:
            if not isinstance(src, str):
                raise Unsupported("eval code object")
            try:
                tree = ast.parse(src.strip(), mode="eval", feature_version=(3, 10))
            except SyntaxError as e:
                raise PyRaise(ExcInstance(EXC["SyntaxError"], (f"{e.msg} (<string>, line {e.lineno})",))) from None
            return I.eval(tree.body, g2 if isinstance(g2, dict) else _g, _loc)

        def _getattr(obj: Any, name: Any, *default: Any) -> Any:
            if not isinstance(name, str):
                I.raise_exc("TypeError", "attribute name must be string")
            try:
                return I.getattr(obj, name)
            except PyRaise as e:
                if default and e.exc.cls.name == "AttributeError":
                    return default[0]
                raise

        def _hasattr(obj: Any, name: Any) -> bool:
            try:
                I.getattr(obj, name)
                return True
            except PyRaise:
                return False

        def _repr(v: Any) -> str:
            return repr(v)

        def _round(v: Any, nd: Any = None) -> Any:
            return round(v) if nd is None else round(v, nd)

        def _pow(a: Any, b: Any, m: Any = None) -> Any:
            if m is not None:
                return pow(a, b, m)
            return I.binop(ast.Pow(), a, b)

        def _chr(i: Any) -> str:
            return chr(i)

        b: dict[str, Any] = {
            "print": Builtin("print", _print),
            "len": Builtin("len", _len),
            "range": TypeObj("range", range, _range),
            "repr": Builtin("repr", _repr),
            "sorted": Builtin("sorted", _sorted),
            "reversed": Builtin("reversed", lambda it: list(reversed(list(I.iterate(it))))),
            "enumerate": TypeObj("enumerate", _Never, lambda it, start=0: list(enumerate(I.iterate(it), start))),
            "zip": TypeObj("zip", _Never, lambda *its: list(zip(*[list(I.iterate(i)) for i in its]))),
            "min": Builtin("min", _minmax(min)),
            "max": Builtin("max", _minmax(max)),
            "sum": Builtin("sum", _sum),
            "abs": Builtin("abs", abs),
            "round": Builtin("round", _round),
            "divmod": Builtin("divmod", divmod),
            "pow": Builtin("pow", _pow),
            "hex": Builtin("hex", hex),
            "oct": Builtin("oct", oct),
            "bin": Builtin("bin", bin),
            "ord": Builtin("ord", ord),
            "chr": Builtin("chr", _chr),
            "any": Builtin("any", lambda it: any(I.truth(x) for x in I.iterate(it))),
            "all": Builtin("all", lambda it: all(I.truth(x) for x in I.iterate(it))),
            "map": TypeObj("map", _Never, _map),
            "filter": TypeObj("filter", _Never, _filter),
            "isinstance": Builtin("isinstance", _isinstance),
            "type": TypeObj("type", type, _type),
            "input": Builtin("input", _input),
            "open": Builtin("open", self.open_file),
            "exit": Builtin("exit", _exit),
            "quit": Builtin("quit", _exit),
            "exec": Builtin("exec", _exec),
            "eval": Builtin("eval", _eval),
            "getattr": Builtin("getattr", _getattr),
            "hasattr": Builtin("hasattr", _hasattr),
            "callable": Builtin("callable", lambda v: isinstance(v, (Function, Builtin, TypeObj, ExcClass))),
            "id": Builtin("id", lambda v: 0x7F3C00000000 + (id(v) & 0xFFFFFF)),
            "hash": Builtin("hash", lambda v: zlib.crc32(repr(v).encode()) if isinstance(v, (str, bytes)) else hash(v)),
            "ascii": Builtin("ascii", ascii),
            "format": Builtin("format", lambda v, spec="": I.format_value(v, spec)),
            "__import__": Builtin("__import__", lambda name, *a, **k: I.import_module(name.split(".")[0])),
            "True": True,
            "False": False,
            "None": None,
        }
        b.update(TYPES_CTORS(self, _seq, _str_ctor, _int, _float, _bytes))
        return b


_MISSING = object()
_SCOPE_KEYS = frozenset({"__closure__", "__globals__", "__nonlocals__"})


class _Never:
    """isinstance() never matches the lazy iterator types emulated as lists."""
_OPSYM = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "** or pow()", ast.LShift: "<<", ast.RShift: ">>", ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^", ast.MatMult: "@"}
_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow,
    ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_, ast.BitXor: operator.xor,
}


def _load(t: ast.expr) -> ast.expr:
    """The load form of an augmented-assignment target."""
    if isinstance(t, ast.Name):
        return ast.Name(id=t.id, ctx=ast.Load())
    if isinstance(t, ast.Subscript):
        return ast.Subscript(value=t.value, slice=t.slice, ctx=ast.Load())
    if isinstance(t, ast.Attribute):
        return ast.Attribute(value=t.value, attr=t.attr, ctx=ast.Load())
    raise Unsupported("augassign target")


def _bytes_arg(interp: Interp, data: Any) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    if isinstance(data, str):
        interp.raise_exc("TypeError", "Strings must be encoded before hashing")
    return interp.raise_exc("TypeError", f"object supporting the buffer API required")


TYPES: dict[str, TypeObj] = {}


def TYPES_CTORS(interp: Interp, seq: Any, str_ctor: Any, int_ctor: Any, float_ctor: Any, bytes_ctor: Any) -> dict[str, TypeObj]:  # noqa: N802
    t = {
        "int": TypeObj("int", int, int_ctor),
        "float": TypeObj("float", float, float_ctor),
        "str": TypeObj("str", str, str_ctor),
        "bool": TypeObj("bool", bool, lambda v=False: interp.truth(v)),
        "bytes": TypeObj("bytes", bytes, bytes_ctor),
        "list": TypeObj("list", list, seq(list)),
        "tuple": TypeObj("tuple", tuple, seq(tuple)),
        "dict": TypeObj("dict", dict, lambda v=_MISSING, **kw: {**(seq(dict)(v) if v is not _MISSING else {}), **kw}),
        "set": TypeObj("set", set, seq(set)),
        "frozenset": TypeObj("frozenset", frozenset, seq(frozenset)),
        "object": TypeObj("object", object, lambda: None),
    }
    TYPES.update(t)
    TYPES["NoneType"] = TypeObj("NoneType", type(None), None)
    TYPES["range"] = TypeObj("range", range, None)
    return t


# --------------------------------------------------------------------------
# Modules

# Installed on an inference host but beyond this emulation: importing one
# stops quietly instead of claiming it is missing.
_INSTALLED_UNEMULATED = frozenset(
    "torch numpy requests urllib3 transformers vllm pandas yaml psutil pynvml nvidia cupy scipy "
    "tqdm aiohttp fastapi uvicorn pydantic huggingface_hub safetensors tokenizers ray triton "
    "jinja2 certifi idna charset_normalizer setuptools pip pkg_resources packaging typing_extensions "
    "six cryptography paramiko redis prometheus_client grpc google boto3 botocore openai accelerate "
    "sentencepiece xformers flash_attn einops PIL matplotlib sklearn".split()
)


def _stat_record(interp: Interp, path: Any, follow: bool = True) -> Record:
    full = interp.resolve(path)
    node = interp.fs.getfile(full, follow_symlinks=follow)
    if node is None:
        interp.oserror("FileNotFoundError", 2, "No such file or directory", path)
    size = int(node[fsmod.A_SIZE] or 0)
    try:
        if node[fsmod.A_TYPE] == fsmod.T_FILE and isinstance(node[fsmod.A_CONTENTS], (bytes, bytearray)):
            size = len(node[fsmod.A_CONTENTS])
    except Exception:
        pass
    mode = int(node[fsmod.A_MODE])
    if node[fsmod.A_TYPE] == fsmod.T_DIR:
        mode = (mode & 0o7777) | 0o040000
    elif node[fsmod.A_TYPE] == fsmod.T_LINK:
        mode = (mode & 0o7777) | 0o120000
    elif not mode & 0o170000:
        mode |= 0o100000
    mtime = int(node[fsmod.A_CTIME] or 0)
    ino = 2 + zlib.crc32(full.encode()) % 50_000_000
    fields = [
        ("st_mode", mode), ("st_ino", ino), ("st_dev", 2049), ("st_nlink", 2 if mode & 0o040000 else 1),
        ("st_uid", int(node[fsmod.A_UID])), ("st_gid", int(node[fsmod.A_GID])), ("st_size", size),
        ("st_atime", mtime), ("st_mtime", mtime), ("st_ctime", mtime),
    ]
    hidden = {"st_atime_ns": mtime * 10**9, "st_mtime_ns": mtime * 10**9, "st_blocks": (size + 511) // 512, "st_blksize": 4096}
    return Record("os.stat_result", fields, hidden)


def _kernel(interp: Interp) -> tuple[str, str]:
    """(release, version) as uname reports them on this persona."""
    gen = getattr(interp.fs, "generated_files", {})
    out = []
    for path, default in (("/proc/sys/kernel/osrelease", "5.15.0-122-generic"), ("/proc/sys/kernel/version", "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024")):
        try:
            out.append(gen[path]().decode().strip() or default)
        except Exception:
            out.append(default)
    return out[0], out[1]


def _mod_os(interp: Interp) -> Module:
    I = interp  # noqa: N806
    cmd = I.cmd
    proto = cmd.protocol

    def listdir(p: Any = ".") -> list[str]:
        full = I.resolve(p)
        node = I.fs.getfile(full)
        if node is None:
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        if node[fsmod.A_TYPE] != fsmod.T_DIR:
            I.oserror("NotADirectoryError", 20, "Not a directory", p)
        if not I.fs.is_readable(full, int(cmd.user["uid"]), int(cmd.user["gid"])):
            I.oserror("PermissionError", 13, "Permission denied", p)
        return [c[fsmod.A_NAME] for c in node[fsmod.A_CONTENTS] if c[fsmod.A_NAME] not in (".", "..")]

    def remove(p: Any) -> None:
        full = I.resolve(p)
        node = I.fs.getfile(full, follow_symlinks=False)
        if node is None:
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        if node[fsmod.A_TYPE] == fsmod.T_DIR:
            I.oserror("IsADirectoryError", 21, "Is a directory", p)
        try:
            I.fs.remove(full)
        except fsmod.OperationNotPermitted:
            I.oserror("PermissionError", 1, "Operation not permitted", p)
        except Exception:
            I.oserror("PermissionError", 13, "Permission denied", p)

    def mkdir(p: Any, mode: int = 0o777, exist_ok: bool = False) -> None:
        full = I.resolve(p)
        if I.fs.exists(full):
            if exist_ok:
                return
            I.oserror("FileExistsError", 17, "File exists", p)
        if not I.fs.exists(posixpath.dirname(full)):
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        try:
            I.fs.mkdir(full, int(cmd.user["uid"]), int(cmd.user["gid"]), 4096, 0o40000 | (mode & 0o755))
        except Exception:
            I.oserror("PermissionError", 13, "Permission denied", p)

    def makedirs(p: Any, mode: int = 0o777, exist_ok: bool = False) -> None:
        full = I.resolve(p)
        if I.fs.exists(full):
            if exist_ok:
                return
            I.oserror("FileExistsError", 17, "File exists", p)
        cur = ""
        for part in [x for x in full.split("/") if x]:
            cur += "/" + part
            if not I.fs.exists(cur):
                mkdir(cur, mode)

    def rmdir(p: Any) -> None:
        full = I.resolve(p)
        node = I.fs.getfile(full)
        if node is None:
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        if node[fsmod.A_TYPE] != fsmod.T_DIR:
            I.oserror("NotADirectoryError", 20, "Not a directory", p)
        if [c for c in node[fsmod.A_CONTENTS] if c[fsmod.A_NAME] not in (".", "..")]:
            I.oserror("OSError", 39, "Directory not empty", p)
        try:
            I.fs.rmdir(full)
        except Exception:
            I.oserror("PermissionError", 13, "Permission denied", p)

    def rename(a: Any, b: Any) -> None:
        fa, fb = I.resolve(a), I.resolve(b)
        if not I.fs.exists(fa):
            I.oserror("FileNotFoundError", 2, "No such file or directory", a)
        try:
            I.fs.rename(fa, fb)
        except Exception:
            I.oserror("PermissionError", 13, "Permission denied", a)

    def chmod(p: Any, mode: int) -> None:
        full = I.resolve(p)
        node = I.fs.getfile(full)
        if node is None:
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        node[fsmod.A_MODE] = (node[fsmod.A_MODE] & ~0o7777) | (int(mode) & 0o7777)

    def walk(top: Any, topdown: bool = True, **_k: Any) -> list[Any]:
        out: list[Any] = []
        stack = [I.resolve(top)]
        shown_top = top
        while stack and len(out) < 2000:
            I.tick()
            d = stack.pop(0)
            node = I.fs.getfile(d)
            if node is None or node[fsmod.A_TYPE] != fsmod.T_DIR:
                continue
            dirs, files = [], []
            for c in node[fsmod.A_CONTENTS]:
                n = c[fsmod.A_NAME]
                if n in (".", ".."):
                    continue
                (dirs if c[fsmod.A_TYPE] == fsmod.T_DIR else files).append(n)
            shown = d if not isinstance(shown_top, str) or shown_top.startswith("/") else posixpath.relpath(d, I.cmd.cwd) if d != I.resolve(shown_top) else shown_top
            out.append((shown, dirs, files))
            stack[0:0] = [posixpath.join(d, x) for x in dirs]
        return out

    fds = I.fds

    def os_open(p: Any, flags: int, mode: int = 0o777) -> int:
        full = I.resolve(p)
        from cowrie.shell import procwrite

        if flags & 3 and procwrite.writable(proto, full, int(cmd.user["uid"])):
            fd = I.next_fd
            I.next_fd += 1
            fds[fd] = (full, flags)
            return fd
        if flags & 3:
            raise Unsupported("os.open write")
        if I.fs.getfile(full) is None:
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)
        fd = I.next_fd
        I.next_fd += 1
        fds[fd] = (full, flags)
        return fd

    def os_write(fd: int, data: Any) -> int:
        if fd in (1, 2):
            I.out(_bytes_arg(I, data).decode("utf-8", "replace"), err=fd == 2)
            return len(data)
        if fd not in fds:
            I.oserror("OSError", 9, "Bad file descriptor", None)
        from cowrie.shell import procwrite

        procwrite.write(proto, fds[fd][0], _bytes_arg(I, data))
        return len(data)

    def os_close(fd: int) -> None:
        if fd not in fds and fd > 2:
            raise PyRaise(ExcInstance(EXC["OSError"], (9, "Bad file descriptor")))
        fds.pop(fd, None)

    def getpid() -> int:
        return 3000 + zlib.crc32(str(proto.logintime).encode()) % 60000

    def uname() -> Record:
        return Record("posix.uname_result", [
            ("sysname", "Linux"), ("nodename", proto.hostname), ("release", _kernel(I)[0]),
            ("version", _kernel(I)[1]), ("machine", "x86_64"),
        ])

    environ = dict(I.env)

    def getenv(k: str, default: Any = None) -> Any:
        return environ.get(k, default)

    def access(p: Any, mode: int) -> bool:
        full = I.resolve(p)
        if I.fs.getfile(full) is None:
            return False
        uid, gid = int(cmd.user["uid"]), int(cmd.user["gid"])
        if mode & 4 and not I.fs.is_readable(full, uid, gid):
            return False
        if mode & 1 and not I.fs.is_executable(full, uid, gid):
            return False
        return True

    attrs = {
        "name": "posix", "sep": "/", "linesep": "\n", "pathsep": ":", "curdir": ".", "pardir": "..", "devnull": "/dev/null",
        "getcwd": Builtin("getcwd", lambda: I.cmd.cwd),
        "listdir": Builtin("listdir", listdir),
        "remove": Builtin("remove", remove), "unlink": Builtin("unlink", remove),
        "mkdir": Builtin("mkdir", mkdir), "makedirs": Builtin("makedirs", makedirs), "rmdir": Builtin("rmdir", rmdir),
        "rename": Builtin("rename", rename), "replace": Builtin("replace", rename), "chmod": Builtin("chmod", chmod),
        "stat": Builtin("stat", lambda p, follow_symlinks=True: _stat_record(I, p, follow_symlinks)),
        "lstat": Builtin("lstat", lambda p: _stat_record(I, p, False)),
        "walk": Builtin("walk", walk),
        "environ": environ, "getenv": Builtin("getenv", getenv),
        "getpid": Builtin("getpid", getpid), "getppid": Builtin("getppid", lambda: getpid() - 17),
        "getuid": Builtin("getuid", lambda: int(cmd.user["uid"])), "geteuid": Builtin("geteuid", lambda: int(cmd.user["uid"])),
        "getgid": Builtin("getgid", lambda: int(cmd.user["gid"])), "getegid": Builtin("getegid", lambda: int(cmd.user["gid"])),
        "getlogin": Builtin("getlogin", lambda: cmd.user["username"]),
        "uname": Builtin("uname", uname),
        "cpu_count": Builtin("cpu_count", lambda: hwprofile.cpu_total()),
        "open": Builtin("open", os_open), "write": Builtin("write", os_write), "close": Builtin("close", os_close),
        "access": Builtin("access", access),
        "O_RDONLY": 0, "O_WRONLY": 1, "O_RDWR": 2, "O_CREAT": 64, "O_TRUNC": 512, "O_APPEND": 1024, "O_SYNC": 1052672,
        "F_OK": 0, "R_OK": 4, "W_OK": 2, "X_OK": 1,
    }
    mod = Module("os", attrs, stub=frozenset("system popen fork execv execve execvp spawnl kill killpg getloadavg symlink link chown chdir setsid dup2 pipe urandom scandir statvfs nice".split()))
    attrs["path"] = I.import_module("os.path") if "os.path" in I.modules else _mod_ospath(I)
    I.modules["os.path"] = attrs["path"]
    return mod


def _mod_ospath(interp: Interp) -> Module:
    I = interp  # noqa: N806

    def node(p: Any, follow: bool = True) -> Any:
        try:
            return I.fs.getfile(I.resolve(p), follow_symlinks=follow)
        except PyRaise:
            raise
        except Exception:
            return None

    def getsize(p: Any) -> int:
        return _stat_record(I, p).get("st_size")

    def expanduser(p: str) -> str:
        if p.startswith("~"):
            return I.cmd.user.get("home", "/root") + p[1:]
        return p

    def abspath(p: str) -> str:
        return posixpath.normpath(posixpath.join(I.cmd.cwd, p))

    attrs = {
        "exists": Builtin("exists", lambda p: node(p) is not None),
        "lexists": Builtin("lexists", lambda p: node(p, False) is not None),
        "isfile": Builtin("isfile", lambda p: (n := node(p)) is not None and n[fsmod.A_TYPE] == fsmod.T_FILE),
        "isdir": Builtin("isdir", lambda p: (n := node(p)) is not None and n[fsmod.A_TYPE] == fsmod.T_DIR),
        "islink": Builtin("islink", lambda p: (n := node(p, False)) is not None and n[fsmod.A_TYPE] == fsmod.T_LINK),
        "getsize": Builtin("getsize", getsize),
        "getmtime": Builtin("getmtime", lambda p: float(_stat_record(I, p).get("st_mtime"))),
        "join": Builtin("join", posixpath.join), "basename": Builtin("basename", posixpath.basename),
        "dirname": Builtin("dirname", posixpath.dirname), "split": Builtin("split", posixpath.split),
        "splitext": Builtin("splitext", posixpath.splitext), "normpath": Builtin("normpath", posixpath.normpath),
        "abspath": Builtin("abspath", abspath), "realpath": Builtin("realpath", lambda p, **_k: I.resolve(p)),
        "expanduser": Builtin("expanduser", expanduser), "isabs": Builtin("isabs", posixpath.isabs),
        "sep": "/",
    }
    return Module("os.path", attrs, "/usr/lib/python3.10/posixpath.py")


def _mod_sys(interp: Interp) -> Module:
    I = interp  # noqa: N806

    def _exit(code: Any = None) -> None:
        raise SysExit(I._exit_code(code))

    vi = Record("sys.version_info", [("major", 3), ("minor", 10), ("micro", 12), ("releaselevel", "final"), ("serial", 0)])
    return Module("sys", {
        "argv": list(I.argv), "version": PY_VERSION_FULL, "version_info": vi, "hexversion": 0x030A0CF0,
        "platform": "linux", "executable": "/usr/bin/python3", "byteorder": "little", "maxsize": 9223372036854775807,
        "path": ["", "/usr/lib/python310.zip", "/usr/lib/python3.10", "/usr/lib/python3.10/lib-dynload", "/usr/local/lib/python3.10/dist-packages", "/usr/lib/python3/dist-packages"],
        "prefix": "/usr", "exec_prefix": "/usr", "implementation": Record("namespace", [("name", "cpython"), ("cache_tag", "cpython-310")]),
        "stdout": Stream(I, "<stdout>"), "stderr": Stream(I, "<stderr>"), "stdin": Stream(I, "<stdin>"),
        "exit": Builtin("exit", _exit), "getdefaultencoding": Builtin("getdefaultencoding", lambda: "utf-8"),
        "getrecursionlimit": Builtin("getrecursionlimit", lambda: 1000),
        "modules": {}, "flags": Record("sys.flags", [("debug", 0), ("optimize", 0)]),
    }, "built-in", stub=frozenset("settrace setrecursionlimit _getframe getsizeof exc_info".split()))


def _mod_platform(interp: Interp) -> Module:
    proto = interp.cmd.protocol
    rel, kver = _kernel(interp)
    return Module("platform", {
        "system": Builtin("system", lambda: "Linux"), "node": Builtin("node", lambda: proto.hostname),
        "release": Builtin("release", lambda: rel), "machine": Builtin("machine", lambda: "x86_64"),
        "processor": Builtin("processor", lambda: "x86_64"), "architecture": Builtin("architecture", lambda *a: ("64bit", "ELF")),
        "python_version": Builtin("python_version", lambda: PY_VERSION),
        "python_implementation": Builtin("python_implementation", lambda: "CPython"),
        "platform": Builtin("platform", lambda *a, **k: f"Linux-{rel}-x86_64-with-glibc2.35"),
        "version": Builtin("version", lambda: kver),
        "uname": Builtin("uname", lambda: Record("uname_result", [("system", "Linux"), ("node", proto.hostname), ("release", rel), ("version", kver), ("machine", "x86_64")])),
        "freedesktop_os_release": Builtin("freedesktop_os_release", lambda: {"NAME": "Ubuntu", "ID": "ubuntu", "VERSION_ID": "22.04", "PRETTY_NAME": "Ubuntu 22.04.5 LTS", "VERSION_CODENAME": "jammy"}),
        "libc_ver": Builtin("libc_ver", lambda *a: ("glibc", "2.35")),
    })


def _mod_socket(interp: Interp) -> Module:
    proto = interp.cmd.protocol
    return Module("socket", {
        "gethostname": Builtin("gethostname", lambda: proto.hostname),
        "getfqdn": Builtin("getfqdn", lambda *a: proto.hostname),
        "AF_INET": 2, "AF_INET6": 10, "SOCK_STREAM": 1, "SOCK_DGRAM": 2,
    }, stub=frozenset("socket create_connection gethostbyname getaddrinfo gethostbyname_ex inet_aton inet_ntoa timeout error".split()))


def _mod_time(interp: Interp) -> Module:
    def sleep(s: Any) -> None:
        if not isinstance(s, (int, float)):
            interp.raise_exc("TypeError", "'str' object cannot be interpreted as an integer")
        if s < 0:
            interp.raise_exc("ValueError", "sleep length must be non-negative")

    return Module("time", {
        "time": Builtin("time", time.time), "time_ns": Builtin("time_ns", time.time_ns),
        "monotonic": Builtin("monotonic", lambda: interp.cmd.protocol.uptime()),
        "perf_counter": Builtin("perf_counter", time.perf_counter), "sleep": Builtin("sleep", sleep),
        "ctime": Builtin("ctime", lambda *a: time.ctime(*a)),
        "strftime": Builtin("strftime", lambda fmt, *a: time.strftime(str(fmt)[:200], time.localtime())),
        "asctime": Builtin("asctime", lambda *a: time.asctime()),
    }, "built-in", stub=frozenset("localtime gmtime mktime struct_time".split()))


def _mod_json(interp: Interp) -> Module:
    def dumps(obj: Any, indent: Any = None, sort_keys: bool = False, **_k: Any) -> str:
        try:
            return json.dumps(obj, indent=indent if isinstance(indent, (int, str, type(None))) and (not isinstance(indent, int) or indent < 16) else None, sort_keys=sort_keys)
        except TypeError:
            return interp.raise_exc("TypeError", f"Object of type {_type_name(obj)} is not JSON serializable")

    def loads(s: Any, **_k: Any) -> Any:
        if isinstance(s, bytes):
            s = s.decode("utf-8", "replace")
        if not isinstance(s, str):
            interp.raise_exc("TypeError", f"the JSON object must be str, bytes or bytearray, not {_type_name(s)}")
        if len(s) > 4 << 20:
            interp.raise_exc("MemoryError")
        try:
            return json.loads(s)
        except json.JSONDecodeError as e:
            return interp.raise_exc("JSONDecodeError", str(e))
        except RecursionError:
            raise Unsupported("json depth") from None

    return Module("json", {
        "dumps": Builtin("dumps", dumps), "loads": Builtin("loads", loads),
        "dump": Builtin("dump", lambda obj, fp, **k: interp.io_method(fp, "write").fn(dumps(obj, **k)) and None),  # type: ignore[union-attr]
        "load": Builtin("load", lambda fp, **k: loads(interp.io_method(fp, "read").fn())),  # type: ignore[union-attr]
        "JSONDecodeError": EXC["JSONDecodeError"],
    }, "/usr/lib/python3.10/json/__init__.py")


def _mod_math(interp: Interp) -> Module:
    def fact(n: int) -> int:
        if isinstance(n, int) and n > 1000:
            raise Unsupported("factorial")
        return math.factorial(n)

    attrs: dict[str, Any] = {"pi": math.pi, "e": math.e, "tau": math.tau, "inf": math.inf, "nan": math.nan, "factorial": Builtin("factorial", fact)}
    for n in "sqrt floor ceil log log2 log10 exp sin cos tan fabs isnan isinf trunc gcd hypot atan atan2 degrees radians isclose".split():
        attrs[n] = Builtin(n, getattr(math, n))
    return Module("math", attrs, "built-in")


def _mod_random(interp: Interp) -> Module:
    def randint(a: int, b: int) -> int:
        return random.randint(a, b)

    def choice(seq: Any) -> Any:
        items = list(interp.iterate(seq))
        if not items:
            interp.raise_exc("IndexError", "Cannot choose from an empty sequence")
        return random.choice(items)

    return Module("random", {
        "random": Builtin("random", random.random), "randint": Builtin("randint", randint),
        "choice": Builtin("choice", choice), "uniform": Builtin("uniform", random.uniform),
        "randrange": Builtin("randrange", random.randrange), "seed": Builtin("seed", lambda *a, **k: None),
        "shuffle": Builtin("shuffle", lambda lst: random.shuffle(lst) if isinstance(lst, list) else None),
    })


def _mod_base64(interp: Interp) -> Module:
    def dec(fn: Any) -> Any:
        def run(s: Any, *a: Any, **k: Any) -> bytes:
            if isinstance(s, str):
                s = s.encode("ascii", "ignore")
            if len(s) > 8 << 20:
                interp.raise_exc("MemoryError")
            try:
                return fn(s)
            except Exception as e:
                return interp.raise_exc("ValueError", str(e) or "Incorrect padding")
        return run

    def enc(fn: Any) -> Any:
        return lambda s, *a: fn(_bytes_arg(interp, s))

    return Module("base64", {
        "b64encode": Builtin("b64encode", enc(base64.b64encode)), "b64decode": Builtin("b64decode", dec(base64.b64decode)),
        "b32encode": Builtin("b32encode", enc(base64.b32encode)), "b32decode": Builtin("b32decode", dec(base64.b32decode)),
        "b16encode": Builtin("b16encode", enc(base64.b16encode)), "b16decode": Builtin("b16decode", dec(lambda s: base64.b16decode(s, casefold=True))),
        "urlsafe_b64encode": Builtin("urlsafe_b64encode", enc(base64.urlsafe_b64encode)),
        "urlsafe_b64decode": Builtin("urlsafe_b64decode", dec(base64.urlsafe_b64decode)),
        "standard_b64decode": Builtin("standard_b64decode", dec(base64.standard_b64decode)),
    })


def _mod_hashlib(interp: Interp) -> Module:
    def ctor(name: str) -> Builtin:
        return Builtin(name, lambda data=b"", **_k: Hash(name, _bytes_arg(interp, data)))

    attrs = {n: ctor(n) for n in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")}
    attrs["new"] = Builtin("new", lambda name, data=b"", **_k: Hash(str(name).lower(), _bytes_arg(interp, data)) if str(name).lower() in attrs else interp.raise_exc("ValueError", f"unsupported hash type {name}"))
    return Module("hashlib", attrs)


def _mod_shutil(interp: Interp) -> Module:
    I = interp  # noqa: N806

    def which(name: str, *a: Any, **k: Any) -> Any:
        if "/" in name:
            full = I.resolve(name)
            return name if I.fs.exists(full) else None
        for d in I.env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(":"):
            p = posixpath.join(d, name)
            if I.fs.exists(p) and I.fs.isfile(p) or p in I.cmd.protocol.commands:
                return p
        return None

    def rmtree(p: Any, ignore_errors: bool = False, *a: Any, **k: Any) -> None:
        full = I.resolve(p)
        if I.fs.getfile(full, follow_symlinks=False) is None:
            if ignore_errors:
                return
            I.oserror("FileNotFoundError", 2, "No such file or directory", p)

        def rec(path: str) -> None:
            I.tick()
            node = I.fs.getfile(path, follow_symlinks=False)
            if node is None:
                return
            if node[fsmod.A_TYPE] == fsmod.T_DIR:
                for child in list(node[fsmod.A_CONTENTS]):
                    if child[fsmod.A_NAME] not in (".", ".."):
                        rec(path.rstrip("/") + "/" + child[fsmod.A_NAME])
                I.fs.rmdir(path)
            else:
                I.fs.remove(path)

        try:
            rec(full)
        except Exception:
            if not ignore_errors:
                I.oserror("PermissionError", 1, "Operation not permitted", p)

    return Module("shutil", {"which": Builtin("which", which), "rmtree": Builtin("rmtree", rmtree)},
                  stub=frozenset("copy copy2 copyfile copytree move disk_usage chown make_archive unpack_archive".split()))


def _mod_getpass(interp: Interp) -> Module:
    return Module("getpass", {"getuser": Builtin("getuser", lambda: interp.cmd.user["username"])}, stub=frozenset({"getpass"}))


def _stub_module(name: str, path: str | None = None, attrs: dict[str, Any] | None = None) -> Any:
    def make(interp: Interp) -> Module:
        return Module(name, dict(attrs or {}), path, stub=_ANY)
    return make


class _AnyNames(frozenset):  # type: ignore[type-arg]
    def __contains__(self, item: object) -> bool:
        return True


_ANY = _AnyNames()

_MODULES: dict[str, Any] = {
    "os": _mod_os,
    "os.path": _mod_ospath,
    "sys": _mod_sys,
    "platform": _mod_platform,
    "socket": _mod_socket,
    "time": _mod_time,
    "json": _mod_json,
    "math": _mod_math,
    "random": _mod_random,
    "base64": _mod_base64,
    "hashlib": _mod_hashlib,
    "shutil": _mod_shutil,
    "getpass": _mod_getpass,
    # Real, importable, but not emulated beyond the import itself.
    "subprocess": _stub_module("subprocess"),
    "re": _stub_module("re", "/usr/lib/python3.10/re.py"),
    "urllib": _stub_module("urllib", "/usr/lib/python3.10/urllib/__init__.py"),
    "urllib.request": _stub_module("urllib.request"),
    "urllib.parse": _stub_module("urllib.parse"),
    "http": _stub_module("http", "/usr/lib/python3.10/http/__init__.py"),
    "http.client": _stub_module("http.client"),
    "http.server": _stub_module("http.server"),
    "ctypes": _stub_module("ctypes", "/usr/lib/python3.10/ctypes/__init__.py"),
    "threading": _stub_module("threading"),
    "multiprocessing": _stub_module("multiprocessing", "/usr/lib/python3.10/multiprocessing/__init__.py"),
    "signal": _stub_module("signal"),
    "struct": _stub_module("struct"),
    "zlib": _stub_module("zlib", "built-in"),
    "gzip": _stub_module("gzip"),
    "tarfile": _stub_module("tarfile"),
    "zipfile": _stub_module("zipfile"),
    "tempfile": _stub_module("tempfile"),
    "glob": _stub_module("glob"),
    "pathlib": _stub_module("pathlib"),
    "datetime": _stub_module("datetime"),
    "uuid": _stub_module("uuid"),
    "string": _stub_module("string"),
    "itertools": _stub_module("itertools", "built-in"),
    "collections": _stub_module("collections", "/usr/lib/python3.10/collections/__init__.py"),
    "functools": _stub_module("functools"),
    "pwd": _stub_module("pwd", "built-in"),
    "grp": _stub_module("grp", "built-in"),
    "fcntl": _stub_module("fcntl", "built-in"),
    "select": _stub_module("select", "built-in"),
    "ssl": _stub_module("ssl"),
    "binascii": _stub_module("binascii", "built-in"),
    "pty": _stub_module("pty"),
    "logging": _stub_module("logging", "/usr/lib/python3.10/logging/__init__.py"),
    "argparse": _stub_module("argparse"),
    "traceback": _stub_module("traceback"),
    "io": _stub_module("io"),
    "codecs": _stub_module("codecs"),
    "marshal": _stub_module("marshal", "built-in"),
    "pickle": _stub_module("pickle"),
    "typing": _stub_module("typing"),
    "dataclasses": _stub_module("dataclasses"),
    "asyncio": _stub_module("asyncio", "/usr/lib/python3.10/asyncio/__init__.py"),
    "concurrent": _stub_module("concurrent", "/usr/lib/python3.10/concurrent/__init__.py"),
    "secrets": _stub_module("secrets"),
    "copy": _stub_module("copy"),
    "textwrap": _stub_module("textwrap"),
    "shlex": _stub_module("shlex"),
    "resource": _stub_module("resource", "built-in"),
    "mmap": _stub_module("mmap", "built-in"),
    "errno": _stub_module("errno", "built-in"),
    "stat": _stub_module("stat"),
    "atexit": _stub_module("atexit", "built-in"),
    "importlib": _stub_module("importlib", "/usr/lib/python3.10/importlib/__init__.py"),
    "sqlite3": _stub_module("sqlite3", "/usr/lib/python3.10/sqlite3/__init__.py"),
    "csv": _stub_module("csv"),
    "configparser": _stub_module("configparser"),
    "hmac": _stub_module("hmac"),
    "ipaddress": _stub_module("ipaddress"),
    "telnetlib": _stub_module("telnetlib"),
    "ftplib": _stub_module("ftplib"),
    "smtplib": _stub_module("smtplib"),
    "email": _stub_module("email", "/usr/lib/python3.10/email/__init__.py"),
    "webbrowser": _stub_module("webbrowser"),
    "venv": _stub_module("venv", "/usr/lib/python3.10/venv/__init__.py"),
    "builtins": _stub_module("builtins", "built-in"),
}


def run_program(cmd: Any, source: str, filename: str, argv: list[str], stdin: bytes | None) -> int:
    """Run ``source`` for ``cmd`` (a HoneyPotCommand); returns the exit code."""
    interp = Interp(cmd, filename, source, argv, stdin)
    try:
        return interp.run()
    except Unsupported as e:
        interp._gave_up(str(e) or "unsupported")
        return 0
    except RecursionError:
        interp._gave_up("recursion")
        return 0
    finally:
        _log_unsupported(cmd, interp, source, filename)


def _log_unsupported(cmd: Any, interp: Any, source: str, filename: str) -> None:
    """A cowrie.python.unsupported event when the emulator stopped short, so
    `veneer audit` can rank what attackers' scripts need next."""
    gave_up = getattr(interp, "unsupported", None)
    if not gave_up:
        return
    import hashlib

    reason, line = gave_up
    lines = source.splitlines()
    snippet = lines[line - 1].strip()[:160] if 0 < line <= len(lines) else ""
    try:
        cmd.protocol.events.dispatch(
            "cowrie.python.unsupported",
            "Python emulation stopped at line %(line)d: %(reason)s",
            reason=str(reason)[:80],
            line=line,
            snippet=snippet,
            filename=str(filename)[:256],
            source_sha256=hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest(),
            source_len=len(source),
        )
    except AttributeError:
        pass
