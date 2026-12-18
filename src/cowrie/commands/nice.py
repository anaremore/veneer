# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 nice command.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_nice(HoneyPotCommand):
    """Run a program with modified scheduling priority."""

    def start(self) -> None:
        args = list(self.args)
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg == "--":
                idx += 1
                break
            if arg == "--help":
                self.write("Usage: nice [OPTION] [COMMAND [ARG]...]\n")
                self.exit()
                return
            if arg in ("-n", "--adjustment"):
                if idx + 1 >= len(args):
                    self.errorWrite(f"nice: option '{arg}' requires an argument\n")
                    self.exit_code = 125
                    self.exit()
                    return
                val = args[idx + 1]
                if not re.fullmatch(r"[+-]?\d+", val):
                    self.errorWrite(f"nice: invalid adjustment '{val}'\n")
                    self.exit_code = 125
                    self.exit()
                    return
                idx += 2
                continue
            if arg.startswith("--adjustment="):
                val = arg[len("--adjustment=") :]
                if not re.fullmatch(r"[+-]?\d+", val):
                    self.errorWrite(f"nice: invalid adjustment '{val}'\n")
                    self.exit_code = 125
                    self.exit()
                    return
                idx += 1
                continue
            if arg.startswith("-n") and len(arg) > 2:
                val = arg[2:]
                if not re.fullmatch(r"[+-]?\d+", val):
                    self.errorWrite(f"nice: invalid adjustment '{val}'\n")
                    self.exit_code = 125
                    self.exit()
                    return
                idx += 1
                continue
            if re.fullmatch(r"-[+-]?\d+", arg):
                # Obsolete form: nice -10 cmd, nice --10 cmd
                idx += 1
                continue
            if arg.startswith("-") and len(arg) > 1:
                self.errorWrite(f"nice: invalid option -- '{arg[1:]}'\n")
                self.errorWrite("Try 'nice --help' for more information.\n")
                self.exit_code = 125
                self.exit()
                return
            break

        rest = args[idx:]
        if not rest:
            self.write("0\n")
            self.exit()
            return

        cmd = rest[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"nice: '{cmd}': No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return

        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            rest[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = cmd
        self.exec_command(pp, cmdclass, *rest[1:])


commands["nice"] = Command_nice
commands["/usr/bin/nice"] = Command_nice
commands["/bin/nice"] = Command_nice
