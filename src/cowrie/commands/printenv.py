# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 printenv command.
"""

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_printenv(HoneyPotCommand):
    """Print all or part of environment."""

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args, "0", ["null", "help", "version"]
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"printenv: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'printenv --help' for more information.\n")
            self.exit_code = 2
            return

        term = "\n"
        for opt, _ in optlist:
            if opt == "--help":
                self.write("Usage: printenv [OPTION]... [VARIABLE]...\n")
                return
            if opt == "--version":
                self.write("printenv (GNU coreutils) 8.32\n")
                return
            if opt in ("-0", "--null"):
                term = "\0"

        if not args:
            for key, val in self.environ.items():
                self.write(f"{key}={val}{term}")
            return

        missing = False
        for name in args:
            if name in self.environ:
                self.write(f"{self.environ[name]}{term}")
            else:
                missing = True
        if missing:
            self.exit_code = 1


commands["printenv"] = Command_printenv
commands["/usr/bin/printenv"] = Command_printenv
commands["/bin/printenv"] = Command_printenv
