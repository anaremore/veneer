# SPDX-FileCopyrightText: 2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

O_O, O_Q, O_P = 1, 2, 3


class Command_adduser(HoneyPotCommand):
    """Ubuntu 22.04 adduser emulation (standard 5-field GECOS, clean exit)."""

    item: int
    output: tuple[tuple[int, str], ...] = (
        (O_O, "Adding user `%(username)s' ...\n"),
        (O_O, "Adding new group `%(username)s' (1005) ...\n"),
        (
            O_O,
            "Adding new user `%(username)s' (1005) with group `%(username)s' ...\n",
        ),
        (O_O, "Creating home directory `/home/%(username)s' ...\n"),
        (O_O, "Copying files from `/etc/skel' ...\n"),
        (O_P, "New password: "),
        (O_P, "Retype new password: "),
        (O_O, "passwd: password updated successfully\n"),
        (O_O, "Changing the user information for %(username)s\n"),
        (O_O, "Enter the new value, or press ENTER for the default\n"),
        (O_Q, "\tFull Name []: "),
        (O_Q, "\tRoom Number []: "),
        (O_Q, "\tWork Phone []: "),
        (O_Q, "\tHome Phone []: "),
        (O_Q, "\tOther []: "),
        (O_Q, "Is the information correct? [Y/n] "),
    )
    username: str | None = None

    def start(self) -> None:
        if self.user.get("uid", 0) != 0:
            self.errorWrite("adduser: Only root may add a user or group to the system.\n")
            self.exit_code = 1
            self.exit()
            return
        self.item = 0
        for arg in self.args:
            if arg.startswith("-") or arg.isdigit():
                continue
            self.username = arg
            break
        if self.username is None:
            self.errorWrite("adduser: Only one or two names allowed.\n")
            self.exit_code = 1
            self.exit()
            return
        self.do_output()

    def do_output(self) -> None:
        if self.item >= len(self.output):
            if self.username and not self.fs.exists(f"/home/{self.username}"):
                try:
                    self.fs.mkdir(f"/home/{self.username}", 1005, 1005, 4096, 16877)
                except Exception:
                    pass
            self.exit()
            return

        line = self.output[self.item]
        self.write(line[1] % {"username": self.username})
        if line[0] == O_P:
            self.protocol.password_input = True
            return
        if line[0] == O_Q:
            return
        self.item += 1
        self.do_output()

    def lineReceived(self, line: str) -> None:
        self.protocol.password_input = False
        if self.item == len(self.output) - 1 and line.strip().lower() in ("n", "no"):
            self.item = 10
        else:
            self.item += 1
        self.do_output()


class Command_useradd(HoneyPotCommand):
    """Non-interactive Ubuntu 22.04 useradd emulation."""

    def call(self) -> None:
        if self.user.get("uid", 0) != 0:
            self.errorWrite("useradd: Permission denied.\nuseradd: cannot lock /etc/passwd; try again later.\n")
            self.exit_code = 1
            return
        username: str | None = None
        skip_next = False
        for arg in self.args:
            if skip_next:
                skip_next = False
                continue
            if arg in ("-b", "-c", "-d", "-e", "-f", "-g", "-G", "-k", "-K", "-p", "-R", "-s", "-u"):
                skip_next = True
                continue
            if arg.startswith("-"):
                continue
            username = arg
        if not username:
            self.errorWrite("Usage: useradd [options] LOGIN\n")
            self.exit_code = 2
            return
        if "-m" in self.args and not self.fs.exists(f"/home/{username}"):
            try:
                self.fs.mkdir(f"/home/{username}", 1005, 1005, 4096, 16877)
            except Exception:
                pass


commands["/usr/sbin/adduser"] = Command_adduser
commands["/usr/sbin/useradd"] = Command_useradd
commands["adduser"] = Command_adduser
commands["useradd"] = Command_useradd
