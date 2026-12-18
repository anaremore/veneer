# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands: dict[str, Any] = {}


class Command_env(HoneyPotCommand):
    def start(self) -> None:
        idx = 0
        overrides: dict[str, str] = {}
        while idx < len(self.args):
            a = self.args[idx]
            if a in ("-i", "--ignore-environment", "-"):
                idx += 1
                continue
            if a == "-u" and idx + 1 < len(self.args):
                idx += 2
                continue
            if a == "--":
                idx += 1
                break
            if "=" in a and not a.startswith("-"):
                k, v = a.split("=", 1)
                overrides[k] = v
                idx += 1
                continue
            break

        rest = self.args[idx:]
        if not rest:
            merged = {
                k: v for k, v in self.environ.items() if k in self.exported
            }
            merged.update(overrides)
            for name, val in merged.items():
                self.write(f"{name}={val}\n")
            self.exit()
            return

        cmd = rest[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"env: '{cmd}': No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return

        saved = {k: self.environ.get(k) for k in overrides}
        self.environ.update(overrides)
        try:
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
        finally:
            for k, old in saved.items():
                if old is None:
                    self.environ.pop(k, None)
                else:
                    self.environ[k] = old


commands["/usr/bin/env"] = Command_env
commands["/bin/env"] = Command_env
commands["env"] = Command_env
