# SPDX-FileCopyrightText: 2025 Onder7994
# SPDX-FileCopyrightText: 2025-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU findutils 4.8.0 compatible find command.
"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import posixpath
import re
import stat
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import (
    A_CONTENTS,
    A_CTIME,
    A_GID,
    A_MODE,
    A_NAME,
    A_SIZE,
    A_TARGET,
    A_TYPE,
    A_UID,
    T_BLK,
    T_CHR,
    T_DIR,
    T_FIFO,
    T_FILE,
    T_LINK,
    T_SOCK,
    Node,
)
from cowrie.shell.pipe import PipeProtocol

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

MAX_EXEC_INVOCATIONS = 2000
# `find -exec find -exec ...` would multiply the cap per level, all on the
# reactor. Every level shares one budget, kept on the protocol, and nesting
# stops after this many levels.
MAX_EXEC_DEPTH = 4
_EXEC_PLUS_BATCH = 500

_TYPE_MAP: dict[str, int] = {
    "f": T_FILE,
    "d": T_DIR,
    "l": T_LINK,
    "b": T_BLK,
    "c": T_CHR,
    "p": T_FIFO,
    "s": T_SOCK,
}

_TYPE_CHAR: dict[int, str] = {v: k for k, v in _TYPE_MAP.items()}

_SIZE_UNITS: dict[str, int] = {
    "b": 512,
    "c": 1,
    "w": 2,
    "k": 1024,
    "M": 1024 * 1024,
    "G": 1024 * 1024 * 1024,
}

_GLOBAL_OPTIONS = frozenset(
    {"-maxdepth", "-mindepth", "-xdev", "-mount", "-depth", "-noleaf"}
)


class _ParseError(Exception):
    """Raised when find expression parsing fails."""


class _QuitTraversal(Exception):
    """Raised by -quit to stop traversal immediately."""


# -- Expression AST nodes ---------------------------------------------------


@dataclass
class _Expr:
    pass


@dataclass
class _Const(_Expr):
    value: bool


@dataclass
class _Not(_Expr):
    expr: _Expr


@dataclass
class _And(_Expr):
    left: _Expr
    right: _Expr


@dataclass
class _Or(_Expr):
    left: _Expr
    right: _Expr


@dataclass
class _Comma(_Expr):
    left: _Expr
    right: _Expr


@dataclass
class _Pred(_Expr):
    kind: str
    arg: Any = None


@dataclass
class _ExecNode(_Expr):
    kind: str  # "exec", "execdir", "ok", "okdir"
    template: list[str]
    plus: bool
    pending: list[tuple[str, str]] = field(default_factory=list)


# -- Parsing helpers --------------------------------------------------------


def _parse_num_cmp(spec: str) -> tuple[str, int]:
    """Parse GNU find numeric comparison '[+-]N' -> (cmp_op, value)."""
    if not spec:
        raise ValueError("empty")
    if spec[0] in ("+", "-"):
        op = spec[0]
        num_s = spec[1:]
    else:
        op = "="
        num_s = spec
    if not num_s.isdigit():
        raise ValueError(spec)
    return op, int(num_s)


def _match_num_cmp(actual: int, op: str, target: int) -> bool:
    if op == "+":
        return actual > target
    if op == "-":
        return actual < target
    return actual == target


def _parse_perm(spec: str) -> tuple[str, int]:
    """Parse GNU find -perm argument: MODE, -MODE, /MODE (octal or symbolic)."""
    if not spec:
        raise ValueError("empty")
    mode_kind = "="
    raw = spec
    if raw[0] in ("-", "/"):
        mode_kind = raw[0]
        raw = raw[1:]
    if not raw:
        raise ValueError(spec)

    if re.fullmatch(r"[0-7]+", raw):
        val = int(raw, 8)
        if val > 0o7777:
            raise ValueError(spec)
        return mode_kind, val

    # Symbolic mode: [ugoa]*([+-=][rwxXst]*)+ separated by commas
    bits = 0
    for clause in raw.split(","):
        m = re.fullmatch(r"([ugoa]*)([+-=])([rwxXst]*)", clause)
        if not m:
            raise ValueError(spec)
        who, op, perms = m.groups()
        if not who:
            who = "a"
        who_set = set("ugo") if "a" in who else set(who)
        clause_bits = 0
        for p in perms:
            if p == "r":
                if "u" in who_set:
                    clause_bits |= stat.S_IRUSR
                if "g" in who_set:
                    clause_bits |= stat.S_IRGRP
                if "o" in who_set:
                    clause_bits |= stat.S_IROTH
            elif p == "w":
                if "u" in who_set:
                    clause_bits |= stat.S_IWUSR
                if "g" in who_set:
                    clause_bits |= stat.S_IWGRP
                if "o" in who_set:
                    clause_bits |= stat.S_IWOTH
            elif p in ("x", "X"):
                if "u" in who_set:
                    clause_bits |= stat.S_IXUSR
                if "g" in who_set:
                    clause_bits |= stat.S_IXGRP
                if "o" in who_set:
                    clause_bits |= stat.S_IXOTH
            elif p == "s":
                if "u" in who_set:
                    clause_bits |= stat.S_ISUID
                if "g" in who_set:
                    clause_bits |= stat.S_ISGID
            elif p == "t":
                clause_bits |= stat.S_ISVTX
        if op == "+":
            bits |= clause_bits
        elif op == "=":
            clear_mask = 0
            if "u" in who_set:
                clear_mask |= stat.S_IRWXU | stat.S_ISUID
            if "g" in who_set:
                clear_mask |= stat.S_IRWXG | stat.S_ISGID
            if "o" in who_set:
                clear_mask |= stat.S_IRWXO | stat.S_ISVTX
            bits = (bits & ~clear_mask) | clause_bits
        elif op == "-":
            bits &= ~clause_bits
    return mode_kind, bits


def _emacs_to_python_regex(pattern: str) -> str:
    """Convert GNU find default emacs regex syntax to Python re syntax."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if in_class:
            out.append(ch)
            if ch == "]" and (i > 0 and pattern[i - 1] != "["):
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt in ("(", ")", "|"):
                out.append(nxt)
            else:
                out.append(ch)
                out.append(nxt)
            i += 2
            continue
        if ch in ("(", ")", "|"):
            out.append("\\" + ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


# -regex runs attacker-supplied patterns through Python's backtracking engine,
# so patterns that can backtrack catastrophically are refused up front and the
# matched path length is capped to bound polynomial blow-up.
_REGEX_MAX_PATTERN = 256
_REGEX_MAX_UNBOUNDED = 3
_REGEX_MAX_PATH = 512
# Upper bound on -printf field widths such as %999999999p.
_PRINTF_MAX_WIDTH = 4096


def _regex_is_dangerous(pattern: str) -> bool:
    """Return True for a Python regex that risks catastrophic backtracking:
    a quantified group containing a quantifier or alternation, or too many
    variable-length quantifiers / alternations."""
    if len(pattern) > _REGEX_MAX_PATTERN:
        return True
    branching = 0
    # Each open group tracks whether it contains a quantifier or alternation.
    stack: list[bool] = []
    last_group_risky = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            last_group_risky = False
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            i = j + 1
            last_group_risky = False
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            last_group_risky = False
            continue
        if ch == ")":
            risky = stack.pop() if stack else False
            if stack and risky:
                stack[-1] = True
            last_group_risky = risky
            i += 1
            continue
        if ch == "|":
            branching += 1
            if branching > _REGEX_MAX_UNBOUNDED:
                return True
            if stack:
                stack[-1] = True
            i += 1
            continue
        if ch in "*+?{":
            is_variable = ch in "*+?"
            if ch == "{":
                close = pattern.find("}", i)
                body = pattern[i + 1 : close] if close != -1 else ""
                if close == -1 or not re.fullmatch(r"\d*(,\d*)?", body):
                    i += 1
                    last_group_risky = False
                    continue
                if "," in body:
                    lo_s, hi_s = body.split(",", 1)
                    is_variable = (not hi_s) or (lo_s != hi_s)
                else:
                    is_variable = False
                i = close + 1
            else:
                i += 1
            if last_group_risky:
                return True
            if is_variable:
                branching += 1
                if branching > _REGEX_MAX_UNBOUNDED:
                    return True
            if stack:
                stack[-1] = True
            last_group_risky = False
            continue
        last_group_risky = False
        i += 1
    return False


def _parse_size(spec: str) -> tuple[str, int, int]:
    """Parse GNU find -size '[+-]N[cwbkMG]' -> (op, count, unit_bytes)."""
    if not spec:
        raise ValueError("empty")
    op = "="
    s = spec
    if s[0] in ("+", "-"):
        op = s[0]
        s = s[1:]
    if not s:
        raise ValueError(spec)
    unit = 512
    if s[-1] in _SIZE_UNITS:
        unit = _SIZE_UNITS[s[-1]]
        s = s[:-1]
    if not s or not s.isdigit():
        raise ValueError(spec)
    return op, int(s), unit


def _unescape_printf(fmt: str) -> str:
    """Decode backslash escapes in -printf format strings."""
    escapes = {
        "n": "\n",
        "t": "\t",
        "r": "\r",
        "0": "\0",
        "\\": "\\",
        "a": "\a",
        "b": "\b",
        "f": "\f",
        "v": "\v",
    }
    out: list[str] = []
    i = 0
    n = len(fmt)
    while i < n:
        ch = fmt[i]
        if ch == "\\" and i + 1 < n:
            nxt = fmt[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


class Command_find(HoneyPotCommand):
    """GNU findutils 4.8.0 compatible find command."""

    def start(self) -> None:
        self.maxdepth: int | None = None
        self.mindepth: int = 0
        self.depth_first: bool = False
        self.symlink_mode: str = "P"  # P, H, or L
        self.has_action: bool = False
        self.exec_nodes: list[_ExecNode] = []
        self.exec_count: int = 0
        if getattr(self.protocol, "_find_exec_depth", 0) == 0:
            # Not run from another find's -exec: start a fresh shared budget.
            self.protocol._find_exec_total = 0  # type: ignore[attr-defined]
        self.now: float = time.time()
        self._pruned: bool = False
        self.last_exit_code: int = 0

        # Lazy caches for /etc/passwd and /etc/group (only loaded if needed).
        self._uid_map: dict[int, str] | None = None
        self._user_map: dict[str, int] | None = None
        self._gid_map: dict[int, str] | None = None
        self._group_map: dict[str, int] | None = None

        args = list(self.args)
        idx = 0

        # Leading symlink options (-H, -L, -P) before paths.
        while idx < len(args) and args[idx] in ("-H", "-L", "-P"):
            self.symlink_mode = args[idx][1]
            idx += 1

        # Collect start paths.
        raw_start_paths: list[str] = []
        while idx < len(args):
            arg = args[idx]
            if (arg.startswith("-") and arg != "-") or arg in ("(", ")", "!", ","):
                break
            raw_start_paths.append(arg)
            idx += 1

        if not raw_start_paths:
            raw_start_paths = ["."]

        # Parse expression tokens.
        self._tokens = args[idx:]
        self._pos = 0
        self._first_non_global: str | None = None
        self._warned_globals: set[str] = set()

        try:
            if self._tokens:
                expr = self._parse_comma()
                if self._pos < len(self._tokens):
                    tok = self._tokens[self._pos]
                    if tok == ")":
                        raise _ParseError(
                            "find: you have too many ')'"
                        )
                    raise _ParseError(f"find: paths must precede expression: '{tok}'")
            else:
                expr = _Const(True)
        except _ParseError as err:
            self.errorWrite(f"{err}\n")
            self.exit_code = 1
            self.exit()
            return

        if not self.has_action:
            expr = _And(expr, _Pred("print"))

        self._expr = expr

        try:
            for raw_path in raw_start_paths:
                fs_path = self.fs.resolve_path(raw_path, self.cwd)
                follow_start = self.symlink_mode in ("H", "L")
                start = self.fs.getfile(fs_path, follow_symlinks=follow_start)
                if start is None:
                    self.errorWrite(f"find: '{raw_path}': No such file or directory\n")
                    self.exit_code = 1
                    continue
                visited: set[int] = set()
                if self.symlink_mode == "L":
                    visited.add(id(start))
                self._walk(raw_path, fs_path, start, 0, visited)
        except _QuitTraversal:
            pass

        # Flush any pending `-exec ... +` batches.
        try:
            for enode in self.exec_nodes:
                if enode.plus and enode.pending:
                    self._flush_exec_plus(enode)
        except _QuitTraversal:
            pass

        self.exit()

    # -- Recursive descent expression parser --------------------------------

    def _peek(self) -> str | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self) -> str:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def _expect_arg(self, pred: str) -> str:
        if self._pos >= len(self._tokens):
            raise _ParseError(f"find: missing argument to `{pred}'")
        return self._consume()

    def _parse_comma(self) -> _Expr:
        left = self._parse_or()
        while self._peek() == ",":
            self._consume()
            right = self._parse_or()
            left = _Comma(left, right)
        return left

    def _parse_or(self) -> _Expr:
        left = self._parse_and()
        while self._peek() in ("-o", "-or"):
            self._consume()
            right = self._parse_and()
            left = _Or(left, right)
        return left

    def _parse_and(self) -> _Expr:
        left = self._parse_unary()
        while True:
            tok = self._peek()
            if tok is None or tok in (")", "-o", "-or", ","):
                break
            if tok in ("-a", "-and"):
                self._consume()
                right = self._parse_unary()
                left = _And(left, right)
            else:
                right = self._parse_unary()
                left = _And(left, right)
        return left

    def _parse_unary(self) -> _Expr:
        tok = self._peek()
        if tok is None:
            raise _ParseError("find: expected an expression")
        if tok in ("!", "-not"):
            self._consume()
            if self._first_non_global is None:
                self._first_non_global = tok
            return _Not(self._parse_unary())
        if tok == "(":
            self._consume()
            if self._first_non_global is None:
                self._first_non_global = "("
            inner = self._parse_comma()
            if self._peek() != ")":
                raise _ParseError("find: invalid expression; you have used a binary operator with nothing before it.")
            self._consume()
            return inner
        return self._parse_primary()

    def _warn_global(self, opt: str) -> None:
        if self._first_non_global is not None and opt not in self._warned_globals:
            self._warned_globals.add(opt)
            self.errorWrite(
                f"find: warning: you have specified the global option {opt} after the "
                f"argument {self._first_non_global}, but global options are not positional, "
                f"i.e., {opt} affects tests specified before it as well as those specified "
                f"after it.  Please specify global options before other arguments.\n"
            )

    def _parse_primary(self) -> _Expr:
        tok = self._consume()
        if not tok.startswith("-"):
            raise _ParseError(f"find: paths must precede expression: '{tok}'")

        # Global options
        if tok in _GLOBAL_OPTIONS:
            self._warn_global(tok)
            if tok == "-maxdepth":
                val_s = self._expect_arg(tok)
                try:
                    val_int = int(val_s)
                    if val_int < 0:
                        raise ValueError
                except ValueError:
                    raise _ParseError(
                        f"find: Expected a positive decimal integer argument to -maxdepth, but got {val_s}"
                    ) from None
                self.maxdepth = val_int
                return _Const(True)
            if tok == "-mindepth":
                val_s = self._expect_arg(tok)
                try:
                    val_int = int(val_s)
                    if val_int < 0:
                        raise ValueError
                except ValueError:
                    raise _ParseError(
                        f"find: Expected a positive decimal integer argument to -mindepth, but got {val_s}"
                    ) from None
                self.mindepth = val_int
                return _Const(True)
            if tok == "-depth":
                self.depth_first = True
                return _Const(True)
            # -xdev, -mount, -noleaf
            return _Const(True)

        if self._first_non_global is None:
            self._first_non_global = tok

        # Tests
        if tok == "-name":
            return _Pred("name", self._expect_arg(tok))
        if tok == "-iname":
            return _Pred("iname", self._expect_arg(tok).lower())
        if tok in ("-path", "-wholename"):
            return _Pred("path", self._expect_arg(tok))
        if tok in ("-ipath", "-iwholename"):
            return _Pred("ipath", self._expect_arg(tok).lower())
        if tok in ("-regex", "-iregex"):
            pat = self._expect_arg(tok)
            flags = re.IGNORECASE if tok == "-iregex" else 0
            py_pat = _emacs_to_python_regex(pat)
            if _regex_is_dangerous(py_pat):
                raise _ParseError(
                    f"find: Invalid regular expression '{pat}': Regular expression too big"
                )
            try:
                compiled = re.compile(py_pat, flags)
            except re.error as err:
                raise _ParseError(f"find: Invalid regular expression '{pat}': {err}") from None
            return _Pred("regex", compiled)
        if tok == "-type":
            val = self._expect_arg(tok)
            types: set[int] = set()
            for part in val.split(","):
                if part not in _TYPE_MAP:
                    raise _ParseError(f"find: Unknown argument to -type: {val}")
                types.add(_TYPE_MAP[part])
            return _Pred("type", frozenset(types))
        if tok == "-perm":
            val = self._expect_arg(tok)
            try:
                parsed = _parse_perm(val)
            except ValueError:
                raise _ParseError(f"find: invalid mode '{val}'") from None
            return _Pred("perm", parsed)
        if tok == "-user":
            val = self._expect_arg(tok)
            self._ensure_passwd_loaded()
            assert self._user_map is not None
            if val in self._user_map:
                uid = self._user_map[val]
            elif val.isdigit():
                uid = int(val)
            else:
                raise _ParseError(f"find: '{val}' is not the name of a known user")
            return _Pred("uid", ("=", uid))
        if tok == "-group":
            val = self._expect_arg(tok)
            self._ensure_group_loaded()
            assert self._group_map is not None
            if val in self._group_map:
                gid = self._group_map[val]
            elif val.isdigit():
                gid = int(val)
            else:
                raise _ParseError(f"find: '{val}' is not the name of a known group")
            return _Pred("gid", ("=", gid))
        if tok == "-uid":
            val = self._expect_arg(tok)
            try:
                return _Pred("uid", _parse_num_cmp(val))
            except ValueError:
                raise _ParseError(f"find: invalid argument `{val}' to `-uid'") from None
        if tok == "-gid":
            val = self._expect_arg(tok)
            try:
                return _Pred("gid", _parse_num_cmp(val))
            except ValueError:
                raise _ParseError(f"find: invalid argument `{val}' to `-gid'") from None
        if tok == "-nouser":
            self._ensure_passwd_loaded()
            return _Pred("nouser")
        if tok == "-nogroup":
            self._ensure_group_loaded()
            return _Pred("nogroup")
        if tok == "-size":
            val = self._expect_arg(tok)
            try:
                return _Pred("size", _parse_size(val))
            except ValueError:
                raise _ParseError(f"find: invalid -size type `{val}'") from None
        if tok == "-empty":
            return _Pred("empty")
        if tok in ("-mtime", "-ctime", "-atime"):
            val = self._expect_arg(tok)
            try:
                return _Pred("days", _parse_num_cmp(val))
            except ValueError:
                raise _ParseError(f"find: invalid argument `{val}' to `{tok}'") from None
        if tok in ("-mmin", "-cmin", "-amin"):
            val = self._expect_arg(tok)
            try:
                return _Pred("mins", _parse_num_cmp(val))
            except ValueError:
                raise _ParseError(f"find: invalid argument `{val}' to `{tok}'") from None
        if tok == "-newer":
            val = self._expect_arg(tok)
            ref_path = self.fs.resolve_path(val, self.cwd)
            ref_node = self.fs.getfile(ref_path)
            if ref_node is None:
                raise _ParseError(f"find: '{val}': No such file or directory")
            return _Pred("newer", float(ref_node[A_CTIME]))
        if tok == "-executable":
            return _Pred("executable")
        if tok == "-readable":
            return _Pred("readable")
        if tok == "-writable":
            return _Pred("writable")
        if tok == "-true":
            return _Const(True)
        if tok == "-false":
            return _Const(False)

        # Actions
        if tok == "-print":
            self.has_action = True
            return _Pred("print")
        if tok == "-print0":
            self.has_action = True
            return _Pred("print0")
        if tok == "-printf":
            self.has_action = True
            return _Pred("printf", _unescape_printf(self._expect_arg(tok)))
        if tok == "-ls":
            self.has_action = True
            self._ensure_passwd_loaded()
            self._ensure_group_loaded()
            return _Pred("ls")
        if tok == "-delete":
            self.has_action = True
            self.depth_first = True
            return _Pred("delete")
        if tok == "-prune":
            return _Pred("prune")
        if tok == "-quit":
            self.has_action = True
            return _Pred("quit")
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            self.has_action = True
            kind = tok[1:]
            template: list[str] = []
            plus = False
            found_term = False
            while self._pos < len(self._tokens):
                t = self._consume()
                if t == ";":
                    found_term = True
                    break
                if t == "+" and kind in ("exec", "execdir"):
                    found_term = True
                    plus = True
                    break
                template.append(t)
            if not found_term or not template:
                raise _ParseError(f"find: missing argument to `{tok}'")
            enode = _ExecNode(kind=kind, template=template, plus=plus)
            self.exec_nodes.append(enode)
            return enode

        raise _ParseError(f"find: unknown predicate '{tok}'")

    # -- Passwd / group caches ----------------------------------------------

    def _ensure_passwd_loaded(self) -> None:
        if self._uid_map is not None:
            return
        self._uid_map = {}
        self._user_map = {}
        try:
            data = self.fs.file_contents("/etc/passwd").decode("utf-8", errors="replace")
        except Exception:
            data = ""
        for line in data.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                uid = int(parts[2])
                self._uid_map.setdefault(uid, parts[0])
                self._user_map.setdefault(parts[0], uid)

    def _ensure_group_loaded(self) -> None:
        if self._gid_map is not None:
            return
        self._gid_map = {}
        self._group_map = {}
        try:
            data = self.fs.file_contents("/etc/group").decode("utf-8", errors="replace")
        except Exception:
            data = ""
        for line in data.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                gid = int(parts[2])
                self._gid_map.setdefault(gid, parts[0])
                self._group_map.setdefault(parts[0], gid)

    # -- Tree walk ----------------------------------------------------------

    def _walk(
        self,
        display_path: str,
        fs_path: str,
        node: Node,
        depth: int,
        visited: set[int],
    ) -> None:
        if self.maxdepth is not None and depth > self.maxdepth:
            return

        self._pruned = False
        if not self.depth_first and depth >= self.mindepth:
            self._eval(self._expr, display_path, fs_path, node, depth)

        descend_node = node
        if depth == 0 and node[A_TYPE] == T_LINK and self.symlink_mode == "P":
            # A symlink given as the start path is followed for descending.
            target = self.fs.getfile(fs_path)
            if target is not None:
                descend_node = target

        if (
            not self._pruned
            and (self.maxdepth is None or depth < self.maxdepth)
            and descend_node[A_TYPE] == T_DIR
        ):
            # Snapshot children list so -delete can safely remove entries.
            for child in list(descend_node[A_CONTENTS]):
                cname = child[A_NAME]
                if cname in (".", ".."):
                    continue
                child_display = posixpath.join(display_path, cname)
                child_fs = posixpath.join(fs_path, cname)
                cnode = child
                if self.symlink_mode == "L" and child[A_TYPE] == T_LINK:
                    resolved = self.fs.getfile(child_fs, follow_symlinks=True)
                    if resolved is not None:
                        if id(resolved) in visited:
                            self.errorWrite(
                                f"find: File system loop detected; '{child_display}' is part of the same file system loop\n"
                            )
                            self.exit_code = 1
                            continue
                        cnode = resolved
                if self.symlink_mode == "L" and cnode[A_TYPE] == T_DIR:
                    visited.add(id(cnode))
                    try:
                        self._walk(child_display, child_fs, cnode, depth + 1, visited)
                    finally:
                        visited.discard(id(cnode))
                else:
                    self._walk(child_display, child_fs, cnode, depth + 1, visited)

        if self.depth_first and depth >= self.mindepth:
            self._eval(self._expr, display_path, fs_path, node, depth)

    # -- Expression evaluator -----------------------------------------------

    def _eval(
        self,
        expr: _Expr,
        display_path: str,
        fs_path: str,
        node: Node,
        depth: int,
    ) -> bool:
        if isinstance(expr, _Const):
            return expr.value
        if isinstance(expr, _Not):
            return not self._eval(expr.expr, display_path, fs_path, node, depth)
        if isinstance(expr, _And):
            if not self._eval(expr.left, display_path, fs_path, node, depth):
                return False
            return self._eval(expr.right, display_path, fs_path, node, depth)
        if isinstance(expr, _Or):
            if self._eval(expr.left, display_path, fs_path, node, depth):
                return True
            return self._eval(expr.right, display_path, fs_path, node, depth)
        if isinstance(expr, _Comma):
            self._eval(expr.left, display_path, fs_path, node, depth)
            return self._eval(expr.right, display_path, fs_path, node, depth)
        if isinstance(expr, _ExecNode):
            return self._eval_exec(expr, display_path, fs_path)

        assert isinstance(expr, _Pred)
        kind = expr.kind
        arg = expr.arg

        if kind == "name":
            base = "/" if display_path == "/" else posixpath.basename(display_path.rstrip("/"))
            return fnmatch.fnmatchcase(base, arg)
        if kind == "iname":
            base = "/" if display_path == "/" else posixpath.basename(display_path.rstrip("/"))
            return fnmatch.fnmatchcase(base.lower(), arg)
        if kind == "path":
            return fnmatch.fnmatchcase(display_path, arg)
        if kind == "ipath":
            return fnmatch.fnmatchcase(display_path.lower(), arg)
        if kind == "regex":
            if len(display_path) > _REGEX_MAX_PATH:
                return False
            return arg.fullmatch(display_path) is not None
        if kind == "type":
            return node[A_TYPE] in arg
        if kind == "perm":
            mode_kind, bits = arg
            actual = node[A_MODE] & 0o7777
            if mode_kind == "=":
                return actual == bits
            if mode_kind == "-":
                return (actual & bits) == bits
            # "/"
            return True if bits == 0 else bool(actual & bits)
        if kind == "uid":
            op, target = arg
            return _match_num_cmp(int(node[A_UID]), op, target)
        if kind == "gid":
            op, target = arg
            return _match_num_cmp(int(node[A_GID]), op, target)
        if kind == "nouser":
            assert self._uid_map is not None
            return int(node[A_UID]) not in self._uid_map
        if kind == "nogroup":
            assert self._gid_map is not None
            return int(node[A_GID]) not in self._gid_map
        if kind == "size":
            op, count, unit = arg
            size = int(node[A_SIZE])
            blocks = 0 if size == 0 else (size + unit - 1) // unit
            return _match_num_cmp(blocks, op, count)
        if kind == "empty":
            if node[A_TYPE] == T_FILE:
                return int(node[A_SIZE]) == 0
            if node[A_TYPE] == T_DIR:
                return not any(
                    c[A_NAME] not in (".", "..") for c in node[A_CONTENTS]
                )
            return False
        if kind == "days":
            op, target = arg
            days = int((self.now - float(node[A_CTIME])) // 86400)
            return _match_num_cmp(days, op, target)
        if kind == "mins":
            op, target = arg
            mins = int((self.now - float(node[A_CTIME])) // 60)
            return _match_num_cmp(mins, op, target)
        if kind == "newer":
            return float(node[A_CTIME]) > arg
        if kind == "executable":
            return self._check_access(node, "x")
        if kind == "readable":
            return self._check_access(node, "r")
        if kind == "writable":
            return self._check_access(node, "w")

        # Actions
        if kind == "print":
            self.write(f"{display_path}\n")
            return True
        if kind == "print0":
            self.write(f"{display_path}\0")
            return True
        if kind == "printf":
            self.write(self._format_printf(arg, display_path, node, depth))
            return True
        if kind == "ls":
            self.write(self._format_ls(display_path, fs_path, node))
            return True
        if kind == "prune":
            if not self.depth_first:
                self._pruned = True
            return True
        if kind == "quit":
            raise _QuitTraversal()
        if kind == "delete":
            return self._do_delete(display_path, fs_path, node)

        return False

    def _check_access(self, node: Node, perm: str) -> bool:
        uid = int(self.user["uid"])
        gid = int(self.user["gid"])
        mode = int(node[A_MODE])
        if perm == "w" and self.fs.is_immutable(node):
            return False
        if uid == 0:
            if perm == "x":
                return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            return True
        if perm == "r":
            u, g, o = stat.S_IRUSR, stat.S_IRGRP, stat.S_IROTH
        elif perm == "w":
            u, g, o = stat.S_IWUSR, stat.S_IWGRP, stat.S_IWOTH
        else:
            u, g, o = stat.S_IXUSR, stat.S_IXGRP, stat.S_IXOTH
        if int(node[A_UID]) == uid:
            return bool(mode & u)
        if int(node[A_GID]) == gid:
            return bool(mode & g)
        return bool(mode & o)

    def _format_printf(
        self, fmt: str, display_path: str, node: Node, depth: int
    ) -> str:
        out: list[str] = []
        i = 0
        n = len(fmt)
        while i < n:
            ch = fmt[i]
            if ch != "%" or i + 1 >= n:
                out.append(ch)
                i += 1
                continue
            i += 1
            if fmt[i] == "%":
                out.append("%")
                i += 1
                continue
            # Optional flags/width (e.g. %-10u, %04m)
            spec_start = i
            while i < n and fmt[i] in "-+ #0123456789.":
                i += 1
            if i >= n:
                out.append("%" + fmt[spec_start:])
                break
            width_spec = fmt[spec_start:i]
            code = fmt[i]
            i += 1
            if code == "T" and i < n:
                tcode = fmt[i]
                i += 1
                if tcode == "@":
                    val = f"{float(node[A_CTIME]):.10f}"
                else:
                    val = time.strftime(f"%{tcode}", time.localtime(float(node[A_CTIME])))
            elif code == "p":
                val = display_path
            elif code == "f":
                val = "/" if display_path == "/" else posixpath.basename(display_path.rstrip("/"))
            elif code == "h":
                if "/" not in display_path:
                    val = "."
                else:
                    val = posixpath.dirname(display_path) or "/"
            elif code == "s":
                val = str(int(node[A_SIZE]))
            elif code == "m":
                val = f"{int(node[A_MODE]) & 0o7777:o}"
            elif code == "M":
                val = stat.filemode(int(node[A_MODE]))
            elif code == "u":
                self._ensure_passwd_loaded()
                assert self._uid_map is not None
                uid = int(node[A_UID])
                val = self._uid_map.get(uid, str(uid))
            elif code == "g":
                self._ensure_group_loaded()
                assert self._gid_map is not None
                gid = int(node[A_GID])
                val = self._gid_map.get(gid, str(gid))
            elif code == "U":
                val = str(int(node[A_UID]))
            elif code == "G":
                val = str(int(node[A_GID]))
            elif code == "t":
                val = time.ctime(float(node[A_CTIME]))
            elif code == "y":
                val = _TYPE_CHAR.get(node[A_TYPE], "?")
            elif code == "l":
                val = str(node[A_TARGET] or "") if node[A_TYPE] == T_LINK else ""
            elif code == "d":
                val = str(depth)
            else:
                val = f"%{width_spec}{code}"
            if width_spec:
                try:
                    if width_spec.startswith("-"):
                        w = min(int(width_spec[1:]), _PRINTF_MAX_WIDTH)
                        val = val.ljust(w)
                    elif width_spec.startswith("0") and width_spec[1:].isdigit():
                        w = min(int(width_spec[1:]), _PRINTF_MAX_WIDTH)
                        val = val.zfill(w)
                    elif width_spec.isdigit():
                        w = min(int(width_spec), _PRINTF_MAX_WIDTH)
                        val = val.rjust(w)
                except ValueError:
                    pass
            out.append(val)
        return "".join(out)

    def _format_ls(self, display_path: str, fs_path: str, node: Node) -> str:
        assert self._uid_map is not None and self._gid_map is not None
        ino = (
            int.from_bytes(
                hashlib.blake2b(
                    display_path.encode("utf-8", "surrogateescape"), digest_size=4
                ).digest(),
                "big",
            )
            or 1
        )
        size = int(node[A_SIZE])
        blocks = fs.allocated_blocks_1k(node, fs_path)
        mode_s = stat.filemode(int(node[A_MODE]))
        nlink = 2 if node[A_TYPE] == T_DIR else 1
        uid = int(node[A_UID])
        gid = int(node[A_GID])
        user = self._uid_map.get(uid, str(uid))
        group = self._gid_map.get(gid, str(gid))
        from cowrie.commands.ls import format_ls_time

        mtime_s = format_ls_time(float(node[A_CTIME]), self.now, "locale")
        suffix = ""
        if node[A_TYPE] == T_LINK and node[A_TARGET]:
            suffix = f" -> {node[A_TARGET]}"
        return (
            f"{ino:>9} {blocks:>4} {mode_s:10} {nlink:>3} "
            f"{user:<8} {group:<8} {size:>8} {mtime_s} {display_path}{suffix}\n"
        )

    def _do_delete(self, display_path: str, fs_path: str, node: Node) -> bool:
        if fs_path == "/" or display_path in (".", ".."):
            return True
        if node[A_TYPE] == T_DIR:
            non_empty = any(c[A_NAME] not in (".", "..") for c in node[A_CONTENTS])
            if non_empty:
                self.errorWrite(
                    f"find: cannot delete '{display_path}': Directory not empty\n"
                )
                self.exit_code = 1
                return False
            try:
                self.fs.rmdir(fs_path)
            except fs.OperationNotPermitted:
                self.errorWrite(
                    f"find: cannot delete '{display_path}': Operation not permitted\n"
                )
                self.exit_code = 1
                return False
            except OSError as err:
                self.errorWrite(
                    f"find: cannot delete '{display_path}': {err.strerror}\n"
                )
                self.exit_code = 1
                return False
            return True
        try:
            self.fs.remove(fs_path)
        except fs.OperationNotPermitted:
            self.errorWrite(
                f"find: cannot delete '{display_path}': Operation not permitted\n"
            )
            self.exit_code = 1
            return False
        except OSError as err:
            self.errorWrite(f"find: cannot delete '{display_path}': {err.strerror}\n")
            self.exit_code = 1
            return False
        return True

    # -- -exec / -execdir / -ok / -okdir ------------------------------------

    def _eval_exec(self, enode: _ExecNode, display_path: str, fs_path: str) -> bool:
        if enode.kind in ("ok", "okdir"):
            # No interactive 'y' on stdin: deny as if EOF.
            return False

        if enode.kind == "execdir":
            parent_dir = posixpath.dirname(fs_path.rstrip("/")) or "/"
            arg_val = (
                "./" + posixpath.basename(display_path.rstrip("/"))
                if display_path != "/"
                else "/"
            )
        else:
            parent_dir = self.cwd
            arg_val = display_path

        if enode.plus:
            enode.pending.append((parent_dir, arg_val))
            if len(enode.pending) >= _EXEC_PLUS_BATCH:
                self._flush_exec_plus(enode)
            return True

        argv = [part.replace("{}", arg_val) for part in enode.template]
        rc = self._run_subcommand(argv, parent_dir)
        return rc == 0

    def _flush_exec_plus(self, enode: _ExecNode) -> None:
        items = enode.pending
        enode.pending = []
        if not items:
            return
        if enode.kind == "execdir":
            # Group contiguous items by directory.
            i = 0
            while i < len(items):
                cur_dir = items[i][0]
                batch: list[str] = []
                while i < len(items) and items[i][0] == cur_dir:
                    batch.append(items[i][1])
                    i += 1
                rc = self._run_plus_batch(enode.template, batch, cur_dir)
                if rc != 0:
                    self.exit_code = 1
        else:
            batch = [val for _, val in items]
            rc = self._run_plus_batch(enode.template, batch, self.cwd)
            if rc != 0:
                self.exit_code = 1

    def _run_plus_batch(
        self, template: list[str], batch: list[str], exec_cwd: str
    ) -> int:
        argv: list[str] = []
        for part in template:
            if part == "{}":
                argv.extend(batch)
            else:
                argv.append(part)
        return self._run_subcommand(argv, exec_cwd)

    def _run_subcommand(self, argv: list[str], exec_cwd: str) -> int:
        if not argv:
            return 1
        depth: int = getattr(self.protocol, "_find_exec_depth", 0)
        total: int = getattr(self.protocol, "_find_exec_total", 0)
        if (
            self.exec_count >= MAX_EXEC_INVOCATIONS
            or total >= MAX_EXEC_INVOCATIONS
            or depth >= MAX_EXEC_DEPTH
        ):
            # Honeypot-only safety cap. Real find has no such limit, so stop
            # quietly as if the walk had finished rather than printing a
            # message no Ubuntu box would ever show.
            raise _QuitTraversal()
        self.exec_count += 1
        self.protocol._find_exec_total = total + 1  # type: ignore[attr-defined]

        cmd = argv[0]
        cmd_args = argv[1:]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), exec_cwd
        )
        if not cmdclass:
            self.errorWrite(f"find: '{cmd}': No such file or directory\n")
            return 127

        saved_pp = getattr(self.protocol, "pp", None)
        saved_cwd = self.cwd
        self.last_exit_code = 0
        self.protocol._find_exec_depth = depth + 1  # type: ignore[attr-defined]
        try:
            self.cwd = exec_cwd
            pp = PipeProtocol(
                self.protocol,
                cmdclass,
                cmd_args,
                b"",
                self.pp.targets,
                cwd=exec_cwd,
                user=self.user,
            )
            pp.argv0 = cmd
            self.protocol.call_command(pp, cmdclass, *cmd_args)
        finally:
            self.cwd = saved_cwd
            self.protocol.pp = saved_pp
            self.protocol._find_exec_depth = depth  # type: ignore[attr-defined]
        return self.last_exit_code


commands["find"] = Command_find
commands["/bin/find"] = Command_find
commands["/usr/bin/find"] = Command_find
