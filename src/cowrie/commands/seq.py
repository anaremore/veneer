# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 seq command.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

_MAX_ITEMS = 100_000
# Operands beyond these bounds would make Decimal formatting allocate huge
# strings (seq 1e800000) or spin without progress (seq 1e4000 1e4000).
_MAX_MAGNITUDE = Decimal(10) ** 18
_MAX_PRECISION = 18
# `seq -f '%999999999f'` pads every item to the width it names, and `-s` is
# repeated between items, so both widths and the total output are bounded.
_MAX_FORMAT_WIDTH = 1024
_MAX_FORMAT_LENGTH = 1024
_MAX_OUTPUT = 4 * 1024 * 1024
# literal text, one float conversion, literal text; "%%" is a literal percent
_FORMAT = re.compile(
    r"(?P<pre>(?:[^%]|%%)*)%(?P<flags>[-+ #0]*)(?P<width>\d*)"
    r"(?:\.(?P<prec>\d*))?(?P<conv>[eEfFgG])(?P<post>(?:[^%]|%%)*)\Z"
)


def _looks_like_number(s: str) -> bool:
    try:
        Decimal(s)
        return True
    except InvalidOperation:
        return False


def _format_ok(fmt: str) -> bool:
    if len(fmt) > _MAX_FORMAT_LENGTH:
        return False
    match = _FORMAT.match(fmt)
    if match is None:
        return False
    return all(
        len(match.group(name) or "") <= 4 and int(match.group(name) or 0) <= _MAX_FORMAT_WIDTH
        for name in ("width", "prec")
    )


class Command_seq(HoneyPotCommand):
    """Print a sequence of numbers."""

    def call(self) -> None:
        separator = "\n"
        equal_width = False
        fmt: str | None = None
        operands: list[str] = []

        args = list(self.args)
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                operands.extend(args[i + 1 :])
                break
            if arg == "--help":
                self.write(
                    "Usage: seq [OPTION]... LAST\n"
                    "  or:  seq [OPTION]... FIRST LAST\n"
                    "  or:  seq [OPTION]... FIRST INCREMENT LAST\n"
                )
                return
            if arg in ("-w", "--equal-width"):
                equal_width = True
                i += 1
                continue
            if arg == "-s":
                if i + 1 >= len(args):
                    self.errorWrite("seq: option requires an argument -- 's'\n")
                    self.exit_code = 1
                    return
                separator = args[i + 1]
                i += 2
                continue
            if arg.startswith("-s"):
                separator = arg[2:]
                i += 1
                continue
            if arg.startswith("--separator="):
                separator = arg[len("--separator=") :]
                i += 1
                continue
            if arg == "-f":
                if i + 1 >= len(args):
                    self.errorWrite("seq: option requires an argument -- 'f'\n")
                    self.exit_code = 1
                    return
                fmt = args[i + 1]
                i += 2
                continue
            if arg.startswith("-f"):
                fmt = arg[2:]
                i += 1
                continue
            if arg.startswith("--format="):
                fmt = arg[len("--format=") :]
                i += 1
                continue
            if arg.startswith("-") and len(arg) > 1 and not _looks_like_number(arg):
                self.errorWrite(f"seq: invalid option -- '{arg[1:]}'\n")
                self.errorWrite("Try 'seq --help' for more information.\n")
                self.exit_code = 1
                return
            operands.append(arg)
            i += 1

        if not operands:
            self.errorWrite("seq: missing operand\n")
            self.errorWrite("Try 'seq --help' for more information.\n")
            self.exit_code = 1
            return
        if len(operands) > 3:
            self.errorWrite(f"seq: extra operand '{operands[3]}'\n")
            self.exit_code = 1
            return

        vals: list[Decimal] = []
        for op in operands:
            try:
                v = Decimal(op)
            except InvalidOperation:
                self.errorWrite(f"seq: invalid floating point argument: '{op}'\n")
                self.exit_code = 1
                return
            if not v.is_finite() or abs(v) > _MAX_MAGNITUDE:
                self.errorWrite(f"seq: invalid floating point argument: '{op}'\n")
                self.exit_code = 1
                return
            vals.append(v)

        if len(vals) == 1:
            first, step, last = Decimal(1), Decimal(1), vals[0]
        elif len(vals) == 2:
            first, step, last = vals[0], Decimal(1), vals[1]
        else:
            first, step, last = vals[0], vals[1], vals[2]

        if step == 0:
            self.errorWrite(f"seq: invalid Zero increment value: '{operands[1]}'\n")
            self.exit_code = 1
            return

        # Determine decimal precision
        prec = max(
            -v.as_tuple().exponent if isinstance(v.as_tuple().exponent, int) and v.as_tuple().exponent < 0 else 0
            for v in (first, step, last)
        )
        prec = min(prec, _MAX_PRECISION)
        width = 0
        if equal_width:
            width = max(len(f"{first:.{prec}f}"), len(f"{last:.{prec}f}"))

        if fmt is not None and not _format_ok(fmt):
            self.errorWrite(f"seq: invalid format string: '{fmt}'\n")
            self.exit_code = 1
            return

        out: list[str] = []
        size = 0
        cur = first
        count = 0
        while (step > 0 and cur <= last) or (step < 0 and cur >= last):
            if count >= _MAX_ITEMS:
                break
            if fmt is not None:
                try:
                    out.append(fmt % float(cur))
                except (TypeError, ValueError, OverflowError, MemoryError):
                    self.errorWrite(f"seq: invalid format string: '{fmt}'\n")
                    self.exit_code = 1
                    return
            elif equal_width:
                s = f"{cur:.{prec}f}"
                if s.startswith("-"):
                    out.append("-" + s[1:].zfill(width - 1))
                else:
                    out.append(s.zfill(width))
            else:
                out.append(f"{cur:.{prec}f}" if prec > 0 else str(int(cur)))
            size += len(out[-1]) + len(separator)
            if size > _MAX_OUTPUT:
                out.pop()
                break
            nxt = cur + step
            if nxt == cur:
                break
            cur = nxt
            count += 1

        if out:
            self.write(separator.join(out) + "\n")


commands["seq"] = Command_seq
commands["/usr/bin/seq"] = Command_seq
commands["/bin/seq"] = Command_seq
