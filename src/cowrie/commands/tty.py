# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 tty command.
"""

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_tty(HoneyPotCommand):
    """Print the file name of the terminal connected to standard input."""

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args, "s", ["silent", "quiet", "help", "version"]
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"tty: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'tty --help' for more information.\n")
            self.exit_code = 2
            return

        silent = False
        for opt, _ in optlist:
            if opt == "--help":
                self.write("Usage: tty [OPTION]...\n")
                return
            if opt == "--version":
                self.write("tty (GNU coreutils) 8.32\n")
                return
            if opt in ("-s", "--silent", "--quiet"):
                silent = True

        if args:
            self.errorWrite(f"tty: extra operand '{args[0]}'\n")
            self.exit_code = 2
            return

        has_pty = bool(getattr(self.protocol.terminal, "has_pty", True))
        stdin_piped = bool(getattr(self.pp, "stdin_from_pipe", False))
        if has_pty and not stdin_piped:
            if not silent:
                self.write("/dev/pts/0\n")
            self.exit_code = 0
        else:
            if not silent:
                self.write("not a tty\n")
            self.exit_code = 1


commands["tty"] = Command_tty
commands["/usr/bin/tty"] = Command_tty
commands["/bin/tty"] = Command_tty
