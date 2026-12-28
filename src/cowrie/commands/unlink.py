# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates GNU coreutils unlink(1): remove exactly one non-directory FILE.
# ABOUTME: Usage, --help and --version come from the stock_usage table.

from __future__ import annotations

from typing import Any

from cowrie.shell import fs, stock_usage
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_unlink(HoneyPotCommand):
    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "unlink"
        args = list(self.args)
        if args and args[0] == "--":
            args = args[1:]
        else:
            resp = stock_usage.lookup("unlink", args, argv0=argv0, path="/usr/bin/unlink")
            if resp is not None:
                out, err, rc = resp
                if err:
                    self.errorWrite(err)
                if out:
                    self.write(out)
                self.exit_code = rc
                return
        if not args:
            self.errorWrite(f"{argv0}: missing operand\nTry '{argv0} --help' for more information.\n")
            self.exit_code = 1
            return
        if len(args) > 1:
            self.errorWrite(
                f"{argv0}: extra operand '{args[1]}'\nTry '{argv0} --help' for more information.\n"
            )
            self.exit_code = 1
            return
        name = args[0]
        path = self.fs.resolve_path(name, self.cwd)
        node = self.fs.getfile(path, follow_symlinks=False)
        if node is None:
            self.errorWrite(f"{argv0}: cannot unlink '{name}': No such file or directory\n")
            self.exit_code = 1
            return
        if node[fs.A_TYPE] == fs.T_DIR:
            self.errorWrite(f"{argv0}: cannot unlink '{name}': Is a directory\n")
            self.exit_code = 1
            return
        try:
            self.fs.remove(path)
        except fs.OperationNotPermitted:
            self.errorWrite(f"{argv0}: cannot unlink '{name}': Operation not permitted\n")
            self.exit_code = 1


for _p in ("/usr/bin/unlink", "/bin/unlink", "unlink"):
    commands[_p] = Command_unlink
