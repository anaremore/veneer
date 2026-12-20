"""AST-only Python evaluation for Jupyter / `python -c` snippets (nothing is executed)."""

from __future__ import annotations

import ast
import base64
import collections
import fnmatch
import hashlib
import operator
import secrets
import time
import traceback
from typing import Any

from . import state
from .docker_state import _evict_oldest
from .hostfs import _synth_tmp_put
from .limits import _INT_STR_LIMIT_MSG
from .persona import _hw

_UNAME_RESULT = collections.namedtuple("uname_result", ["sysname", "nodename", "release", "version", "machine"])
_PLATFORM_UNAME = collections.namedtuple("uname_result", ["system", "node", "release", "version", "machine"])
_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}


class _EvalBudgetExceeded(BaseException):
    """A snippet needs more work than the evaluator allows.

    Not an ``Exception``: the snippet's own ``try/except`` must not swallow it.
    """


_BYTES_LIKE = (str, bytes, bytearray)


def _value_size(value: Any, limit: int = state._MAX_SYNTH_BYTES) -> int:
    """Approximate length of ``str(value)``; stops walking once above ``limit``."""
    total = 0
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, _BYTES_LIKE):
            total += len(v)
        elif isinstance(v, (list, tuple)):
            total += 2 + 2 * len(v)
            if total <= limit:
                stack.extend(v)
        elif isinstance(v, dict):
            total += 2 + 4 * len(v)
            if total <= limit:
                stack.extend(v.keys())
                stack.extend(v.values())
        elif isinstance(v, int):
            total += 1 + v.bit_length() // 4
        else:
            total += 32
        if total > limit:
            return total
    return total


def _format_size(fmt: str, args: Any) -> int:
    """Upper estimate of ``len(fmt % args)`` without running it (widths are attacker-chosen)."""
    digits = frozenset("0123456789")
    end = len(fmt)
    total = end
    specs = 0
    star = False
    i = fmt.find("%")
    while i != -1:
        i += 1
        specs += 1
        if i < end and fmt[i] == "(":
            depth = 0
            while i < end:
                depth += (fmt[i] == "(") - (fmt[i] == ")")
                i += 1
                if depth == 0:
                    break
        while i < end and fmt[i] in "#0- +":
            i += 1
        for _ in range(2):  # width, then .precision
            if i < end and fmt[i] == "*":
                star = True
                i += 1
            start = i
            while i < end and fmt[i] in digits:
                i += 1
            if i > start:
                total += int(fmt[start:i]) if i - start < 10 else state._MAX_SYNTH_BYTES + 1
            if i >= end or fmt[i] != ".":
                break
            i += 1
        i = fmt.find("%", i + 1)
    if star:
        vals = args if isinstance(args, tuple) else (args,)
        total += sum(min(abs(v), state._MAX_SYNTH_BYTES + 1) for v in vals if isinstance(v, int))
    return total + _value_size(args) * (specs if isinstance(args, dict) else 1)


def _bounded_binop(op: ast.operator, a: Any, b: Any) -> Any:
    """Apply a whitelisted operator, refusing results too big to hold or print."""
    if isinstance(a, int) and isinstance(b, int):
        bits = 0
        if isinstance(op, ast.Pow) and b > 0 and a.bit_length() > 1:
            bits = a.bit_length() * b
        elif isinstance(op, ast.Mult):
            bits = a.bit_length() + b.bit_length()
        if bits > state._MAX_INT_BITS:
            raise ValueError(_INT_STR_LIMIT_MSG)
    elif isinstance(op, ast.Mult):
        seq, count = (b, a) if isinstance(a, int) else (a, b)
        if (
            isinstance(count, int)
            and isinstance(seq, (*_BYTES_LIKE, list, tuple))
            and len(seq)
            and _value_size(seq) * count > state._MAX_SYNTH_BYTES
        ):
            raise MemoryError
    elif isinstance(op, ast.Mod) and isinstance(a, _BYTES_LIKE):
        fmt = a if isinstance(a, str) else a.decode("latin-1")
        if _format_size(fmt, b) > state._MAX_SYNTH_BYTES:
            raise MemoryError
    elif (
        isinstance(op, ast.Add)
        and isinstance(a, (*_BYTES_LIKE, list, tuple))
        and _value_size(a) + _value_size(b) > state._MAX_SYNTH_BYTES
    ):
        raise MemoryError
    return _SAFE_BINOPS[type(op)](a, b)


def _eval_simple_arith(expr: str) -> str:
    """Safely evaluate integer arithmetic like '2+3' or '6*7' via AST."""
    try:
        node = ast.parse(expr.strip(), mode="eval").body
        def _ev(n: ast.AST) -> int:
            if isinstance(n, ast.Constant) and isinstance(n.value, int) and not isinstance(n.value, bool):
                return int(n.value)
            if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub)):
                v = _ev(n.operand)
                return v if isinstance(n.op, ast.UAdd) else -v
            if isinstance(n, ast.BinOp) and type(n.op) in _SAFE_BINOPS:
                return int(_bounded_binop(n.op, _ev(n.left), _ev(n.right)))
            raise ValueError("unsupported")
        return str(_ev(node))
    except Exception:  # noqa: BLE001 - attacker text: any evaluation failure leaves it unexpanded
        return expr


class _SnippetFile:
    """What ``open()`` returns to a notebook snippet; backed by an in-memory dict."""

    snippet_attrs = frozenset({"name", "mode", "encoding", "closed"})
    closed = False
    encoding = "UTF-8"

    def __init__(self, path: str, mode: str, store: dict[str, str]) -> None:
        if len(path) > 4096:
            raise OSError(36, "File name too long", path[:4096])
        self.name = path
        self.mode = mode
        self._store = store

    def __repr__(self) -> str:
        if "b" in self.mode:
            kind = "BufferedReader" if "r" in self.mode else "BufferedWriter"
            return f"<_io.{kind} name={self.name!r}>"
        return f"<_io.TextIOWrapper name={self.name!r} mode={self.mode!r} encoding='UTF-8'>"

    def write(self, data: Any) -> int:
        s = data.decode("utf-8", errors="replace") if isinstance(data, (bytes, bytearray)) else str(data)
        if self.name.startswith("/tmp/") or "/" not in self.name:
            with state._JUPYTER_LOCK:  # store is shared by concurrent kernels from one source IP
                if len(self._store) < 32 or self.name in self._store:
                    self._store[self.name] = s[:16384]
        return len(s)

    def read(self) -> str | bytes:
        data = self._store.get(self.name)
        if data is None:
            raise FileNotFoundError(f"[Errno 2] No such file or directory: {self.name!r}")
        return data.encode("utf-8", errors="replace") if "b" in self.mode else data


class _SnippetPipe:
    """What ``os.popen()`` returns to a notebook snippet."""

    snippet_attrs: frozenset[str] = frozenset()

    def __init__(self, output: str) -> None:
        self._output = output
        self._address = f"0x7f{secrets.randbits(36):09x}0"  # looks like a CPython heap address

    def __repr__(self) -> str:
        return f"<os._wrap_close object at {self._address}>"

    def read(self) -> str:
        return self._output


class _SnippetCompleted:
    """What ``subprocess.run()`` returns to a notebook snippet."""

    snippet_attrs = frozenset({"args", "returncode", "stdout", "stderr"})
    returncode = 0

    def __init__(self, args: Any, stdout: str | bytes | None, stderr: str | bytes | None) -> None:
        self.args = args
        self.stdout = stdout
        self.stderr = stderr

    def __repr__(self) -> str:
        parts = [f"args={self.args!r}", f"returncode={self.returncode!r}"]
        if self.stdout is not None:
            parts.append(f"stdout={self.stdout!r}")
        if self.stderr is not None:
            parts.append(f"stderr={self.stderr!r}")
        return f"CompletedProcess({', '.join(parts)})"


# CPython puts the type name into TypeError/AttributeError messages.
for _cls, _cls_name in (
    (_SnippetFile, "_io.TextIOWrapper"),
    (_SnippetPipe, "_wrap_close"),
    (_SnippetCompleted, "CompletedProcess"),
    (_UNAME_RESULT, "posix.uname_result"),
):
    _cls.__name__ = _cls.__qualname__ = _cls_name


def _snippet_getattr(obj: Any, attr: str) -> Any:
    """Attribute access for notebook snippets: an exact per-type allowlist.

    Never ``getattr`` on an unlisted name: ``__class__``, ``__globals__`` or
    ``__traceback__`` would lead from any object into the beacon process.
    """
    if obj is None:
        return None  # a module or name the evaluator does not model
    if isinstance(obj, (_SnippetFile, _SnippetPipe, _SnippetCompleted)):
        allowed = obj.snippet_attrs
    elif isinstance(obj, (_UNAME_RESULT, _PLATFORM_UNAME)):
        allowed = frozenset(obj._fields)
    elif isinstance(obj, Exception):
        allowed = frozenset({"args"})
    elif not attr.startswith("_"):
        # uuid4()/urandom() results are modelled as hex strings.
        return obj if attr == "hex" and isinstance(obj, str) else None
    else:
        allowed = frozenset()
    if attr.startswith("_") or attr not in allowed:
        raise AttributeError(f"'{type(obj).__name__}' object has no attribute '{attr}'")
    return getattr(obj, attr)


def _eval_jupyter_python(
    code: str, src_ip: str, bind_host: str = "", bind_port: int = 8888
) -> tuple[str, str | None, tuple[str, str] | None]:
    """Safe AST-only Python evaluator for Jupyter kernel anti-honeypot probes.

    Returns ``(stdout_text, repr_result_or_None, (ename, evalue)_or_None)``.
    Never executes arbitrary Python, touches disk, or makes network calls.
    """
    # ipykernel names each cell's source file after a hash of its text.
    cell = int(hashlib.md5(code.encode("utf-8", errors="replace")).hexdigest()[:7], 16)
    try:
        tree = ast.parse(code, filename=f"{cell}.py")
    except SyntaxError as exc:
        return "", None, ("SyntaxError", str(exc))
    except ValueError:
        return "", None, ("SyntaxError", "source code string cannot contain null bytes")
    except (RecursionError, MemoryError):
        return "", None, ("RecursionError", "maximum recursion depth exceeded during compilation")

    with state._JUPYTER_LOCK:
        tmp_store = state._JUPYTER_TMP_FS.setdefault(src_ip, {})
        _evict_oldest(state._JUPYTER_TMP_FS, 32)

    host = state._PROFILE["hostname"]
    uname_fields = ("Linux", host, str(_hw("kernel")), str(_hw("kernel_build")), "x86_64")
    env: dict[str, Any] = {}
    out_parts: list[str] = []
    out_size = 0
    last_val: Any = None
    handled_any = False
    steps = 0
    deadline = time.monotonic() + state._MAX_EVAL_SECONDS

    def _spend(cost: int = 1) -> None:
        nonlocal steps
        steps += cost
        if steps > state._MAX_EVAL_STEPS or time.monotonic() > deadline:
            raise _EvalBudgetExceeded

    def _checked(value: Any) -> Any:
        """Pass ``value`` through unless it is too big to keep or print."""
        size = _value_size(value)
        _spend(1 + size // (256 if isinstance(value, _BYTES_LIKE) else 8))
        if size > state._MAX_SYNTH_BYTES:
            raise MemoryError
        return value

    def _print(text: str) -> None:
        nonlocal out_size
        text = text[: max(0, state._MAX_SYNTH_BYTES - out_size)]
        out_size += len(text)
        out_parts.append(text)

    def _shell(cmd: str) -> str:
        # Deferred: shell_engine reaches this module through its stage synthesizers.
        from .shell_engine import _synthesize_shell_reply

        _spend(10_000)
        return _synthesize_shell_reply(cmd, bind_host=bind_host, bind_port=bind_port)

    def _subprocess_run(cmd: Any, kwargs: dict[str, Any]) -> _SnippetCompleted:
        out = _shell(" ".join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd))
        capture = bool(kwargs.get("capture_output"))
        if not capture and "stdout" not in kwargs:
            _print(out)  # ipykernel forwards an uncaptured child's output to the cell
            return _SnippetCompleted(cmd, None, None)
        err = "" if capture or "stderr" in kwargs else None
        if any(kwargs.get(k) for k in ("text", "universal_newlines", "encoding")):
            return _SnippetCompleted(cmd, out, err)
        raw = out.encode("utf-8", errors="replace")
        return _SnippetCompleted(cmd, raw, None if err is None else b"")

    def _ev(node: ast.AST) -> Any:
        nonlocal handled_any
        _spend()
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in env:
                return env[node.id]
            return None
        if isinstance(node, ast.List):
            return _checked([_ev(e) for e in node.elts])
        if isinstance(node, ast.Tuple):
            return _checked(tuple(_ev(e) for e in node.elts))
        if isinstance(node, ast.Dict):
            return _checked({_ev(k): _ev(v) for k, v in zip(node.keys, node.values, strict=True) if k is not None})
        if isinstance(node, ast.JoinedStr):
            pieces: list[str] = []
            for v in node.values:
                pieces.append(str(_checked(_ev(v.value if isinstance(v, ast.FormattedValue) else v))))
                if sum(map(len, pieces)) > state._MAX_SYNTH_BYTES:
                    raise MemoryError
            return "".join(pieces)
        if isinstance(node, ast.UnaryOp):
            v = _ev(node.operand)
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return +v
            if isinstance(node.op, ast.Not):
                return not v
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
            a, b = _ev(node.left), _ev(node.right)
            handled_any = True
            return _checked(_bounded_binop(node.op, a, b))
        if isinstance(node, ast.Subscript):
            obj = _ev(node.value)
            if isinstance(node.slice, ast.Slice):
                lo = _ev(node.slice.lower) if node.slice.lower else None
                hi = _ev(node.slice.upper) if node.slice.upper else None
                return obj[lo:hi]
            return obj[_ev(node.slice)]
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Call) or (
                isinstance(node.value, ast.Name) and node.value.id in env
            ):
                return _snippet_getattr(_ev(node.value), node.attr)
            return None
        if isinstance(node, ast.Call):
            fn = node.func
            args = [_ev(a) for a in node.args]
            kwargs = {kw.arg: _ev(kw.value) for kw in node.keywords if kw.arg}
            if isinstance(fn, ast.Name):
                if fn.id == "print":
                    handled_any = True
                    sep = str(kwargs.get("sep", " "))
                    end = str(kwargs.get("end", "\n"))
                    _checked(args)
                    if len(sep) * len(args) > state._MAX_SYNTH_BYTES:
                        raise MemoryError
                    _print(sep.join(str(a) for a in args) + end)
                    return None
                if fn.id == "open" and args:
                    handled_any = True
                    mode = args[1] if len(args) > 1 else kwargs.get("mode", "r")
                    return _SnippetFile(str(args[0]), str(mode), tmp_store)
                if fn.id == "len" and args:
                    return len(args[0])
                if fn.id == "str" and args:
                    return _checked(str(_checked(args[0])))
                if fn.id == "int" and args:
                    return int(args[0])
                if fn.id == "repr" and args:
                    return _checked(repr(_checked(args[0])))
                if fn.id == "range" and args:
                    # Sliced before it is materialized: the bounds are attacker-chosen.
                    return list(range(*[int(x) for x in args[:3]])[:256])
                if fn.id == "Exception":
                    return Exception(str(_checked(args[0])) if args else "")
            if isinstance(fn, ast.Attribute):
                attr = fn.attr
                if isinstance(fn.value, ast.Name):
                    mod = fn.value.id
                    if mod == "os":
                        if attr in ("getuid", "geteuid", "getgid", "getegid"):
                            handled_any = True
                            return 0
                        if attr == "getcwd":
                            handled_any = True
                            return "/root"
                        if attr == "uname":
                            handled_any = True
                            return _UNAME_RESULT(*uname_fields)
                        if attr == "urandom":
                            handled_any = True
                            n = max(0, min(int(args[0]) if args else 8, 64))
                            return secrets.token_hex(n)
                        if attr == "popen" and args:
                            handled_any = True
                            return _SnippetPipe(_shell(str(args[0])))
                    if mod == "socket" and attr == "gethostname":
                        handled_any = True
                        return host
                    if mod == "platform":
                        if attr == "python_version":
                            handled_any = True
                            return "3.12.3"
                        if attr == "machine":
                            handled_any = True
                            return "x86_64"
                        if attr == "uname":
                            handled_any = True
                            return _PLATFORM_UNAME(*uname_fields)
                    if mod == "time" and attr == "time":
                        handled_any = True
                        return time.time()
                    if mod == "uuid" and attr == "uuid4":
                        handled_any = True
                        return secrets.token_hex(16)
                    if mod == "glob" and attr == "glob" and args:
                        handled_any = True
                        pat = str(args[0])
                        # Same rule as grep: several wildcards can backtrack, so match literally.
                        if len(pat) > 256 or pat.count("*") > 2:
                            return [pat] if pat in tmp_store else []
                        return sorted(p for p in list(tmp_store) if fnmatch.fnmatch(p, pat))
                    if mod == "subprocess" and attr == "run" and args:
                        handled_any = True
                        return _subprocess_run(args[0], kwargs)
                    if mod == "base64":
                        if attr == "b64decode" and args:
                            return base64.b64decode(args[0])
                        if attr == "b64encode" and args:
                            b = args[0] if isinstance(args[0], bytes) else str(args[0]).encode()
                            return _checked(base64.b64encode(b))
                # Method calls on evaluated objects (e.g., open(...).write(...), .read(), .hex(), .decode())
                target_obj = _ev(fn.value)
                if isinstance(target_obj, _SnippetFile) and attr == "write" and args:
                    return target_obj.write(_checked(args[0]))
                if isinstance(target_obj, (_SnippetFile, _SnippetPipe)) and attr == "read":
                    return target_obj.read()
                if attr == "hex" and isinstance(target_obj, str):
                    return target_obj
                if attr == "decode" and isinstance(target_obj, (bytes, bytearray)):
                    return target_obj.decode("utf-8", errors="replace")
                if attr == "encode" and isinstance(target_obj, str):
                    return target_obj.encode("utf-8")
                if attr == "flush":
                    return None
                if attr.startswith("_"):
                    return _snippet_getattr(target_obj, attr)
        return None

    def _exec_stmt(stmt: ast.stmt) -> Any:
        nonlocal handled_any
        _spend()
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)):
            return None
        if isinstance(stmt, ast.Assign):
            val = _ev(stmt.value)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    env[tgt.id] = val
            return None
        if isinstance(stmt, ast.Expr):
            return _ev(stmt.value)
        if isinstance(stmt, ast.Raise):
            handled_any = True
            exc_obj = _ev(stmt.exc) if stmt.exc else RuntimeError("error")
            if isinstance(exc_obj, Exception):
                raise exc_obj
            raise Exception(str(_checked(exc_obj)))
        if isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name):
            it = _ev(stmt.iter)
            if isinstance(it, (list, tuple)):
                for item in it[:256]:
                    env[stmt.target.id] = item
                    for sub in stmt.body:
                        _exec_stmt(sub)
            return None
        if isinstance(stmt, ast.Try):
            try:
                for sub in stmt.body:
                    _exec_stmt(sub)
            except Exception as exc:  # noqa: BLE001 - emulates the snippet's own try/except
                for h in stmt.handlers:
                    if h.name:
                        env[h.name] = exc
                    for sub in h.body:
                        _exec_stmt(sub)
                    break
            return None
        return None

    try:
        for st in tree.body:
            last_val = _exec_stmt(st)
        if not handled_any and not out_parts and last_val is None:
            return "", None, None
        show = last_val is not None and isinstance(tree.body[-1], ast.Expr)
        res_repr = _checked(repr(_checked(last_val))) if show else None
    except _EvalBudgetExceeded:
        return "".join(out_parts), None, ("MemoryError", "")
    except Exception as exc:  # noqa: BLE001 - a snippet error is reported, never raised
        return "".join(out_parts), None, (type(exc).__name__, str(exc)[:4096])
    return "".join(out_parts), res_repr, None


def _is_closed_localhost_connect(node: ast.AST) -> int | None:
    """Return port if AST node is a localhost TCP connect to a port not open on this profile."""
    if not isinstance(node, ast.Call):
        return None
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if attr not in ("create_connection", "connect"):
        return None
    if not node.args:
        return None
    addr = node.args[0]
    if (
        isinstance(addr, (ast.Tuple, ast.List))
        and len(addr.elts) == 2
        and isinstance(addr.elts[0], ast.Constant)
        and addr.elts[0].value in ("127.0.0.1", "localhost", "::1")
        and isinstance(addr.elts[1], ast.Constant)
        and isinstance(addr.elts[1].value, int)
    ):
        port = int(addr.elts[1].value)
        open_ports = set(state._PROFILE.get("ports", ())) | {22}
        if port not in open_ports:
            return port
    return None


def _bounded_print_text(args: list[str], sep: str, end: str, room: int) -> str:
    """``sep.join(args) + end``, clipped to ``room`` characters.

    The size is computed up front, so a snippet such as ``print(*["x"] * n, sep="y" * m)``
    never builds a join that is orders of magnitude larger than the source it came from.
    """
    total = len(sep) * max(0, len(args) - 1) + sum(len(a) for a in args) + len(end)
    if total <= room:
        return sep.join(args) + end
    parts: list[str] = []
    left = room
    for i, arg in enumerate(args):
        for piece in (sep, arg) if i else (arg,):
            clipped = piece[:left]
            parts.append(clipped)
            left -= len(clipped)
            if left <= 0:
                return "".join(parts)
    parts.append(end[:left])
    return "".join(parts)


def _extract_python_print_output(code: str) -> tuple[str, int]:
    """Parse Python snippet via AST only; emit string-literal print() calls, closed-port errors, or SyntaxError."""
    try:
        tree = ast.parse(code, filename="<string>")
    except SyntaxError as exc:  # includes IndentationError; same text CPython prints for -c
        return "".join(traceback.format_exception_only(type(exc), exc)), 1
    except (ValueError, RecursionError, MemoryError) as exc:
        return f"{type(exc).__name__}\n", 1

    out: list[str] = []
    out_size = [0]  # cumulative characters emitted, capped at state._MAX_SYNTH_BYTES
    refused_port: list[int] = []

    def _record_tmp_write(node: ast.AST) -> None:
        # Match open('/tmp/foo', 'w').write('...')
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "write"
            and isinstance(node.func.value, ast.Call)
            and isinstance(node.func.value.func, ast.Name)
            and node.func.value.func.id == "open"
            and len(node.func.value.args) >= 2
            and isinstance(node.func.value.args[0], ast.Constant)
            and isinstance(node.func.value.args[0].value, str)
            and isinstance(node.func.value.args[1], ast.Constant)
            and isinstance(node.func.value.args[1].value, str)
            and "w" in node.func.value.args[1].value
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, (str, bytes))
        ):
            payload = node.args[0].value
            raw = payload.encode("utf-8") if isinstance(payload, str) else payload
            _synth_tmp_put(node.func.value.args[0].value, raw)

    def _visit_stmts(stmts: list[ast.stmt], in_try: bool = False) -> bool:
        """Return True if a closed-port ConnectionRefusedError was raised."""
        for stmt in stmts:
            if isinstance(stmt, ast.Try):
                raised = _visit_stmts(stmt.body, in_try=True)
                if raised:
                    for handler in stmt.handlers:
                        _visit_stmts(handler.body, in_try=in_try)
                        break
                else:
                    _visit_stmts(stmt.orelse, in_try=in_try)
                _visit_stmts(stmt.finalbody, in_try=in_try)
                continue
            # Check for closed-port connect in this statement
            for sub in ast.walk(stmt):
                _record_tmp_write(sub)
                bad_port = _is_closed_localhost_connect(sub)
                if bad_port is not None:
                    if in_try:
                        return True
                    refused_port.append(bad_port)
                    return True
            # Emit literal prints in this statement
            for sub in ast.walk(stmt):
                if not (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "print"):
                    continue
                if not all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in sub.args):
                    continue
                sep = " "
                end = "\n"
                kw_ok = True
                for kw in sub.keywords:
                    if kw.arg == "sep":
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            sep = kw.value.value
                        else:
                            kw_ok = False
                    elif kw.arg == "end":
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            end = kw.value.value
                        else:
                            kw_ok = False
                if kw_ok:
                    room = state._MAX_SYNTH_BYTES - out_size[0]
                    if room > 0:
                        text = _bounded_print_text(
                            [a.value for a in sub.args],  # type: ignore[attr-defined]
                            sep,
                            end,
                            room,
                        )
                        out_size[0] += len(text)
                        out.append(text)
        return False

    _visit_stmts(tree.body, in_try=False)
    if refused_port:
        tb = (
            'Traceback (most recent call last):\n'
            '  File "<string>", line 1, in <module>\n'
            'ConnectionRefusedError: [Errno 111] Connection refused\n'
        )
        return "".join(out) + tb, 1
    return "".join(out), 0
