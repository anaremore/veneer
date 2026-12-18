# SPDX-FileCopyrightText: 2009 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2016-2023 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import time

from cowrie.core import utils
from cowrie.shell.command import HoneyPotCommand

commands = {}


def load_text(command: HoneyPotCommand) -> str:
    """The three load averages as uptime, w and top print them."""
    from cowrie.shell import jobs as jobmod

    one, five, fifteen = jobmod.load_average(command.protocol.user.server)
    return f"{one:.2f}, {five:.2f}, {fifteen:.2f}"


def users_text(command: HoneyPotCommand) -> str:
    sessions = max(1, int(getattr(command.protocol.user.server, "active_sessions", 1)))
    return f"{sessions} user" if sessions == 1 else f"{sessions} users"


class Command_uptime(HoneyPotCommand):
    def call(self) -> None:
        if "-p" in self.args or "--pretty" in self.args:
            up = int(self.protocol.uptime())
            days, rest = divmod(up, 86400)
            hours, rest = divmod(rest, 3600)
            parts = []
            if days:
                weeks, days = divmod(days, 7)
                if weeks:
                    parts.append(f"{weeks} week{'s' if weeks != 1 else ''}")
                if days:
                    parts.append(f"{days} day{'s' if days != 1 else ''}")
            if hours:
                parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
            parts.append(f"{rest // 60} minute{'s' if rest // 60 != 1 else ''}")
            self.write("up " + ", ".join(parts) + "\n")
            return
        if "-s" in self.args or "--since" in self.args:
            self.write(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - self.protocol.uptime())) + "\n")
            return
        self.write(
            f" {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},"
            f"  {users_text(self)},  load average: {load_text(self)}\n"
        )


commands["/usr/bin/uptime"] = Command_uptime
commands["uptime"] = Command_uptime
