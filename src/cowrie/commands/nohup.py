# SPDX-FileCopyrightText: 2014 Peter Reuterås <peter@reuteras.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands: dict[str, Any] = {}


class Command_nohup(HoneyPotCommand):
    def start(self) -> None:
        args = list(self.args)
        while args and args[0] == "--":
            args.pop(0)
            break
        if not args:
            self.errorWrite("nohup: missing operand\n")
            self.errorWrite("Try 'nohup --help' for more information.\n")
            self.exit_code = 125
            self.exit()
            return

        cmd = args[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"nohup: failed to run command '{cmd}': No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return

        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            args[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = cmd
        # The program ignores SIGHUP: it outlives the session that ran it.
        pp.nohup = True
        self.exec_command(pp, cmdclass, *args[1:])


commands["/usr/bin/nohup"] = Command_nohup
commands["nohup"] = Command_nohup
