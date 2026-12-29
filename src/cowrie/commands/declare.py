# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The bash declaration builtins declare, typeset, local and readonly:
# ABOUTME: attributes, indexed/associative arrays, function scope and -p listings.

from __future__ import annotations

import re
from typing import Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.parser import ArrayAssignment

commands: dict[str, Any] = {}

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGN = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[([^\]]*)\])?(\+?)=(.*)", re.DOTALL)
# The attribute letters bash shows in `declare -p`, in its order.
_SHOWN = "aAilnrtux"
_USAGE = {
    "declare": "declare: usage: declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]\n",
    "typeset": "typeset: usage: typeset [-aAfFgiIlnrtux] name[=value] ... or typeset -p [-aAfFilnrtux] [name ...]\n",
    "local": "local: usage: local [option] name[=value] ...\n",
    "readonly": "readonly: usage: readonly [-aAf] [name[=value] ...] or readonly -p\n",
}
_VALID = {
    "declare": "aAfFgiIlnprtux",
    "typeset": "aAfFgiIlnprtux",
    "local": "aAfFgiIlnprtux",
    "readonly": "aAfp",
}


def _quote(value: str) -> str:
    """A value as `declare -p` prints it, inside double quotes."""
    return '"' + re.sub(r'(["\\$`])', r"\\\1", value) + '"'


class Command_declare(HoneyPotCommand):
    """declare / typeset / local / readonly, on the shell's own variables."""

    def _builtin(self) -> str:
        name = getattr(self.pp, "argv0", None) or "declare"
        return name if name in _USAGE else "declare"

    def _error(self, message: str) -> None:
        self.errorWrite(f"{self.shell.error_prefix()}{message}")

    def call(self) -> None:
        builtin = self._builtin()
        if builtin == "local" and not self.shell.in_function():
            self._error("local: can only be used in a function\n")
            self.exit_code = 1
            return
        on: set[str] = set()
        off: set[str] = set()
        args = list(self.args)
        while args and not isinstance(args[0], ArrayAssignment) and args[0][:1] in "-+" and len(args[0]) > 1:
            arg = args.pop(0)
            if arg == "--":
                break
            for letter in arg[1:]:
                if letter not in _VALID[builtin]:
                    self._error(f"{builtin}: {arg[0]}{letter}: invalid option\n")
                    self.errorWrite(_USAGE[builtin])
                    self.exit_code = 2
                    return
                (on if arg[0] == "-" else off).add(letter)
        if builtin == "readonly":
            on.add("r")
        if "f" in on or "F" in on:
            self._functions(args, names_only="F" in on)
            return
        if "p" in on or (not args and (on - {"r"} or builtin == "readonly")):
            self._print(args, on)
            return
        if not args:
            self._list_all()
            return
        local = builtin == "local" or (
            builtin in ("declare", "typeset") and self.shell.in_function() and "g" not in on
        )
        for arg in args:
            if not self._declare_one(builtin, arg, on, off, local):
                self.exit_code = 1

    def _declare_one(
        self, builtin: str, arg: str, on: set[str], off: set[str], local: bool
    ) -> bool:
        shell = self.shell
        if isinstance(arg, ArrayAssignment):
            name, subscript, append, value = arg.name, None, arg.append, None
        else:
            match = _ASSIGN.fullmatch(arg)
            if match is not None:
                name, subscript, plus, value = match.groups()
                append = bool(plus)
            elif _NAME.fullmatch(arg):
                name, subscript, append, value = arg, None, False, None
            else:
                self._error(f"{builtin}: `{arg}': not a valid identifier\n")
                return False
        if name in shell.readonly and (value is not None or isinstance(arg, ArrayAssignment) or on - {"r", "x", "p"}):
            self._error(f"{builtin}: {name}: readonly variable\n")
            return False
        if local:
            shell.make_local(name)
            if value is None and not isinstance(arg, ArrayAssignment) and name in shell.environ:
                # `local x` hides the caller's value: x is declared, unset.
                shell.environ.pop(name, None)
                shell.arrays.pop(name, None)
        if "A" in on:
            if name in shell.arrays and name not in shell.assoc:
                self._error(f"{builtin}: {name}: cannot convert indexed to associative array\n")
                return False
            shell.assoc.add(name)
            shell.arrays.setdefault(name, {})
        elif "a" in on and name not in shell.arrays:
            if name in shell.assoc:
                self._error(f"{builtin}: {name}: cannot convert associative to indexed array\n")
                return False
            shell.arrays[name] = {"0": shell.environ[name]} if name in shell.environ else {}
        flags = shell.attributes.setdefault(name, set())
        flags.update(on & set("ilntu"))
        flags.difference_update(off)
        if "l" in on:
            flags.discard("u")
        if "u" in on:
            flags.discard("l")
        if not flags:
            shell.attributes.pop(name, None)
        ok = True
        if isinstance(arg, ArrayAssignment):
            ok = shell.assign_array(name, append, arg.elements)
        elif value is not None and subscript is not None:
            key = shell.array_key(name, subscript)
            ok = key is not None and shell.set_array_element(name, key, value, append=append)
        elif value is not None:
            ok = shell.assign_scalar(shell.environ, name, value, append=append)
        if "x" in on:
            self.exported.add(name)
        if "x" in off:
            self.exported.discard(name)
        if "r" in on:
            shell.readonly.add(name)
        return ok

    def _flags(self, name: str) -> str:
        shell = self.shell
        letters = set(shell.attributes.get(name, ()))
        if name in shell.assoc:
            letters.add("A")
        elif name in shell.arrays:
            letters.add("a")
        if name in shell.readonly:
            letters.add("r")
        if name in self.exported:
            letters.add("x")
        shown = "".join(letter for letter in _SHOWN if letter in letters)
        return f"-{shown}" if shown else "--"

    def _declaration(self, name: str) -> str | None:
        shell = self.shell
        flags = self._flags(name)
        if name in shell.arrays:
            elements = shell.arrays[name]
            keys = list(elements) if name in shell.assoc else sorted(elements, key=int)
            body = " ".join(f"[{key}]={_quote(elements[key])}" for key in keys)
            if name in shell.assoc and body:
                body += " "
            return f"declare {flags} {name}=({body})"
        if name in shell.environ:
            return f"declare {flags} {name}={_quote(shell.environ[name])}"
        if name in shell.attributes or name in shell.readonly or name in self.exported:
            return f"declare {flags} {name}"
        return None

    def _variables(self) -> list[str]:
        shell = self.shell
        names = set(shell.environ) | set(shell.arrays)
        return sorted(name for name in names if _NAME.fullmatch(name))

    def _print(self, names: list[str], on: set[str]) -> None:
        if names:
            for name in names:
                line = self._declaration(str(name))
                if line is None:
                    self._error(f"{self._builtin()}: {name}: not found\n")
                    self.exit_code = 1
                else:
                    self.write(line + "\n")
            return
        filters = on - {"p", "g"}
        for name in self._variables():
            flags = self._flags(name)
            if filters and not filters <= set(flags[1:]):
                continue
            line = self._declaration(name)
            if line is not None:
                self.write(line + "\n")

    def _list_all(self) -> None:
        for name in self._variables():
            if name in self.shell.arrays:
                line = self._declaration(name)
                assert line is not None
                self.write(line.split(" ", 2)[2] + "\n")
            else:
                self.write(f"{name}={self.shell.environ[name]}\n")

    def _functions(self, names: list[str], *, names_only: bool) -> None:
        """``-F`` lists function names. ``-f`` would print their source,
        which is not kept, so it only reports whether each is defined."""
        functions = getattr(self.shell, "functions", {})
        if not names:
            if names_only:
                for name in sorted(functions):
                    self.write(f"declare -f {name}\n")
            return
        for name in names:
            if name not in functions:
                self.exit_code = 1
            elif names_only:
                self.write(f"{name}\n")

for _name in ("declare", "typeset", "local", "readonly"):
    commands[_name] = Command_declare
