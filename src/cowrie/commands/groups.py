# SPDX-FileCopyrightText: 2023 Masood Mansoori <masood.mansoori@gmail.com>
# SPDX-FileCopyrightText: 2018 Free Software Foundation, Inc.
# SPDX-FileCopyrightText: 2023-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand

commands = {}

GROUPS_HELP = """Usage: groups [OPTION]... [USERNAME]...
Print group memberships for each USERNAME or, if no USERNAME is specified, for
the current process (which may differ if the groups database has changed).
      --help     display this help and exit
      --version  output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation at: <https://www.gnu.org/software/coreutils/groups>
or available locally via: info '(coreutils) groups invocation'\n"""

GROUPS_VERSION = """groups (GNU coreutils) 8.30
Copyright (C) 2018 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by David MacKenzie and James Youngman.\n"""


class Command_groups(HoneyPotCommand):
    def call(self):
        if len(self.args):
            try:
                opts, args = getopt.gnu_getopt(
                    self.args, "hvr:", ["help", "version", "regexp="]
                )
            except getopt.GetoptError as err:
                self.errorWrite(
                    f"groups: invalid option -- '{err.opt}'\nTry 'groups --help' for more information.\n"
                )
                self.exit_code = 1
                return

            for opt in opts:
                if opt[0] == "-h" or opt[0] == "--help":
                    self.write(GROUPS_HELP)
                    return
                elif opt[0] == "-v" or opt[0] == "--version":
                    self.write(GROUPS_VERSION)
                    return

            if len(args) > 0:
                for name in args:
                    self.output(name)
                return

        self.output(None)

    def output(self, username: str | None) -> None:
        from cowrie.shell.pwd import session_accounts, user_groups

        users, groups = session_accounts(self.fs)
        if username is None:
            uid = int(self.user["uid"])
            gid = int(self.user.get("gid", uid))
            name = str(self.user["username"])
            own = next((u for u in users if u[1] == uid), None)
            if own is not None:
                name = own[0]
            prefix = ""
        else:
            match = next((u for u in users if u[0] == username), None)
            if match is None:
                self.errorWrite(f"groups: \u2018{username}\u2019: no such user\n")
                self.exit_code = 1
                return
            name, gid = match[0], match[2]
            prefix = f"{username} : "
        self.write(prefix + " ".join(n for _, n in user_groups(name, gid, groups)) + "\n")


commands["groups"] = Command_groups
commands["/bin/groups"] = Command_groups
