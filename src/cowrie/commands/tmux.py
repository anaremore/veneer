"""Realistic tmux / screen session listing for lived-in ML training nodes."""

from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_tmux(HoneyPotCommand):
    def call(self) -> None:
        if "-V" in self.args or "--version" in self.args:
            self.write("tmux 3.2a\n")
            return
        sub = self.args[0] if self.args else ""
        if sub in ("ls", "list-sessions", "list-session"):
            self.write(
                "train_70b: 1 windows (created Tue Dec  8 14:12:09 2026) [211x52]\n"
                "vllm_ops: 2 windows (created Thu Dec 10 09:44:18 2026) [211x52]\n"
            )
            return
        if sub in ("attach", "a", "attach-session"):
            self.errorWrite("open terminal failed: not a terminal\n")
            self.exit_code = 1
            return
        self.write(
            "usage: tmux [-2CDlNuVv] [-c shell-command] [-f file] [-L socket-name]\n"
            "            [-S socket-path] [-T features] [command [flags]]\n"
        )


class Command_screen(HoneyPotCommand):
    def call(self) -> None:
        if "-v" in self.args or "--version" in self.args:
            self.write("Screen version 4.09.00 (GNU) 30-Jan-22\n")
            return
        if "-ls" in self.args or "-list" in self.args:
            self.write("No Sockets found in /run/screen/S-root.\n\n")
            self.exit_code = 1
            return
        self.errorWrite("Must be connected to a terminal.\n")
        self.exit_code = 1


commands["/usr/bin/tmux"] = Command_tmux
commands["tmux"] = Command_tmux
commands["/usr/bin/screen"] = Command_screen
commands["screen"] = Command_screen
