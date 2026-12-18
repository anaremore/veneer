# SPDX-FileCopyrightText: 2016 Γιάννης Παπαϊωάννου <giannispapcod7@gmail.com>
# SPDX-FileCopyrightText: 2016-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Headless Ubuntu 22.04 / NVIDIA DGX OS 6 service command emulation.
"""

from __future__ import annotations

import getopt
from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_service(HoneyPotCommand):
    def status_all(self) -> None:
        output = (
            "[ + ]  apparmor",
            "[ + ]  apport",
            "[ + ]  cron",
            "[ + ]  dbus",
            "[ + ]  docker",
            "[ + ]  irqbalance",
            "[ + ]  kmod",
            "[ + ]  nvidia-dcgm",
            "[ + ]  nvidia-fabricmanager",
            "[ + ]  nvidia-persistenced",
            "[ + ]  procps",
            "[ + ]  rsyslog",
            "[ + ]  ssh",
            "[ + ]  udev",
            "[ + ]  ufw",
            "[ + ]  unattended-upgrades",
            "[ + ]  uuidd",
        )
        for line in output:
            if not hwprofile.service_visible(line[7:]):
                continue
            self.write(line + "\n")

    def help(self) -> None:
        self.write(
            "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n"
        )

    def call(self) -> None:
        try:
            opts, args = getopt.gnu_getopt(
                self.args, "h", ["help", "status-all", "full-restart"]
            )
        except getopt.GetoptError:
            self.help()
            return

        if not opts and not args:
            self.help()
            return

        for o, _a in opts:
            if o in ("--help", "-h"):
                self.help()
                return
            elif o == "--status-all":
                self.status_all()
                return


commands["/usr/sbin/service"] = Command_service
commands["service"] = Command_service
