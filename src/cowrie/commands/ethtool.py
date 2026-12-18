# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_ethtool(HoneyPotCommand):
    def call(self) -> None:
        if not self.args:
            self.errorWrite("ethtool: bad command line argument(s)\nFor more information run ethtool -h\n")
            self.exit_code = 1
            return
        iface = self.args[-1]
        if iface == "enp8s0f0np0":
            self.write(
                "Settings for enp8s0f0np0:\n"
                "\tSupported ports: [ FIBRE ]\n"
                "\tSupported link modes:   25000baseCR/Full\n"
                "\t                        50000baseCR2/Full\n"
                "\t                        100000baseCR4/Full\n"
                "\t                        100000baseSR4/Full\n"
                "\tSupports auto-negotiation: Yes\n"
                "\tSpeed: 100000Mb/s\n"
                "\tDuplex: Full\n"
                "\tAuto-negotiation: on\n"
                "\tPort: Direct Attach Copper\n"
                "\tLink detected: yes\n"
            )
            return
        if iface == "lo":
            self.write("Settings for lo:\n\tLink detected: yes\n")
            return
        self.errorWrite(f"netlink error: no device matches name ({iface})\n")
        self.exit_code = 75


commands["/sbin/ethtool"] = Command_ethtool
commands["/usr/sbin/ethtool"] = Command_ethtool
commands["ethtool"] = Command_ethtool
