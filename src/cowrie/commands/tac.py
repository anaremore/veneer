# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 tac command.
"""

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_tac(HoneyPotCommand):
    """Concatenate and print files in reverse."""

    consumes_stdin = True

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args, "bs:", ["before", "separator=", "help"]
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"tac: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'tac --help' for more information.\n")
            self.exit_code = 1
            self.exit()
            return

        self.sep = b"\n"
        self.before = False
        for opt, val in optlist:
            if opt == "--help":
                self.write("Usage: tac [OPTION]... [FILE]...\n")
                self.exit()
                return
            if opt in ("-b", "--before"):
                self.before = True
            elif opt in ("-s", "--separator"):
                if not val:
                    self.errorWrite("tac: separator cannot be empty\n")
                    self.exit_code = 1
                    self.exit()
                    return
                self.sep = val.encode("utf-8", errors="surrogateescape")

        if args:
            for arg in args:
                if arg == "-":
                    self._emit_reversed(self.input_data or b"")
                    continue
                path = self.fs.resolve_path(arg, self.cwd)
                if self.fs.isdir(path):
                    self.errorWrite(f"tac: {arg}: read error: Is a directory\n")
                    self.exit_code = 1
                    continue
                try:
                    data = self.fs.file_contents(path)
                except (FileNotFound, FileNotFoundError):
                    self.errorWrite(
                        f"tac: failed to open '{arg}' for reading: No such file or directory\n"
                    )
                    self.exit_code = 1
                    continue
                self._emit_reversed(data)
            self.exit()
            return

        if self.input_data is not None:
            self._emit_reversed(self.input_data)
            self.exit()
            return

        self._stdin_buf: list[str] = []

    def lineReceived(self, line: str) -> None:
        self._stdin_buf.append(line + "\n")

    def handle_CTRL_D(self) -> None:
        self.eofReceived()

    def eofReceived(self) -> None:
        data = "".join(self._stdin_buf).encode("utf-8", errors="surrogateescape")
        self._emit_reversed(data)
        self.exit()

    def _emit_reversed(self, data: bytes) -> None:
        if not data:
            return
        sep = self.sep
        if sep == b"\n" and not self.before:
            # Only "\n" ends a line: splitlines() would also split on "\r".
            parts = data.split(b"\n")
            lines = [p + b"\n" for p in parts[:-1]]
            if parts[-1]:
                lines.append(parts[-1])
            lines.reverse()
            self.writeBytes(b"".join(lines))
            return

        parts = data.split(sep)
        if self.before:
            records: list[bytes] = []
            if parts[0]:
                records.append(parts[0])
            for p in parts[1:]:
                records.append(sep + p)
        else:
            records = []
            for idx, p in enumerate(parts):
                if idx < len(parts) - 1:
                    records.append(p + sep)
                elif p:
                    records.append(p)
        records.reverse()
        self.writeBytes(b"".join(records))


commands["tac"] = Command_tac
commands["/usr/bin/tac"] = Command_tac
commands["/bin/tac"] = Command_tac
