# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cowrie.core import auth
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_passwd(HoneyPotCommand):
    callbacks: list[Callable[..., Any]]
    passwd: str | None
    target_user: str

    def start(self) -> None:
        current_user = str(self.user["username"])
        self.target_user = self.args[0] if self.args else current_user
        if self.target_user != current_user and self.user["uid"] != 0:
            self.errorWrite(
                f"passwd: You may not view or modify password information for {self.target_user}.\n"
            )
            self.exit_code = 1
            self.exit()
            return
        self.write("New password: ")
        self.protocol.password_input = True
        self.callbacks = [self.ask_again, self.finish]
        self.passwd = None

    def ask_again(self, line: str) -> None:
        self.passwd = line
        self.write("Retype new password: ")

    def finish(self, line: str) -> None:
        self.protocol.password_input = False

        if not self.passwd:
            self.write("No password supplied\n")
            self.exit_code = 1
        elif line != self.passwd:
            self.write("Sorry, passwords do not match.\n")
            self.exit_code = 1
        else:
            src_ip = getattr(self.protocol, "realClientIP", "")
            auth.set_ip_password(src_ip, self.target_user, self.passwd)
            self.write("passwd: password updated successfully\n")
        self.exit()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.success",
            "INPUT (%(realm)s): %(input)s",
            realm="passwd",
            input=line,
        )
        self.password = line.strip()
        self.callbacks.pop(0)(line)


commands["/usr/bin/passwd"] = Command_passwd
commands["passwd"] = Command_passwd
