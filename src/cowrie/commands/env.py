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
        ignore_env = False
        unset: list[str] = []
        while idx < len(self.args):
            a = self.args[idx]
            if a in ("-i", "--ignore-environment", "-"):
                ignore_env = True
                idx += 1
                continue
            if a == "-u" and idx + 1 < len(self.args):
                unset.append(self.args[idx + 1])
                idx += 2
                continue
            if a.startswith("-u") and len(a) > 2:
                unset.append(a[2:])
                idx += 1
                continue
            if a.startswith("--unset="):
                unset.append(a[len("--unset=") :])
                idx += 1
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
            merged = (
                {}
                if ignore_env
                else {k: v for k, v in self.environ.items() if k in self.exported}
            )
            for name in unset:
                merged.pop(name, None)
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

        # The child sees the modified environment; this shell's is restored
        # once it has started.
        saved_env = dict(self.environ)
        saved_exported = set(self.exported)
        if ignore_env:
            self.environ.clear()
            self.exported.clear()
        for name in unset:
            self.environ.pop(name, None)
            self.exported.discard(name)
        self.environ.update(overrides)
        self.exported.update(overrides)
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
            self.environ.clear()
            self.environ.update(saved_env)
            self.exported.clear()
            self.exported.update(saved_exported)


commands["/usr/bin/env"] = Command_env
commands["/bin/env"] = Command_env
commands["env"] = Command_env
