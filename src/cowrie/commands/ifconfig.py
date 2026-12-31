# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Ubuntu 22.04 net-tools 2.10 ifconfig emulation consistent with `ip a` on DGX H100.
"""

from __future__ import annotations

from typing import Any

from cowrie.commands import netmodel
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_ifconfig(HoneyPotCommand):
    def call(self) -> None:
        ifaces = {}
        for f in netmodel.interfaces(self.protocol):
            addr, prefix = f.addrs[0]
            h = netmodel.human
            if f.kind == "loopback":
                lines = ["lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536",
                         "        inet 127.0.0.1  netmask 255.0.0.0",
                         "        inet6 ::1  prefixlen 128  scopeid 0x10<host>",
                         "        loop  txqueuelen 1000  (Local Loopback)"]
            else:
                flags = "4163<UP,BROADCAST,RUNNING,MULTICAST>" if f.up else "4099<UP,BROADCAST,MULTICAST>"
                lines = [f"{f.name}: flags={flags}  mtu {f.mtu}",
                         f"        inet {addr}  netmask {netmodel.netmask(prefix)}  broadcast {netmodel.brd(addr, prefix)}"]
                if f.ll6:
                    lines.append(f"        inet6 {f.ll6}  prefixlen 64  scopeid 0x20<link>")
                if f.kind == "infiniband":
                    lines.append(f"        infiniband {f.hwaddr}  txqueuelen {f.qlen}  (InfiniBand)")
                else:
                    lines.append(f"        ether {f.hwaddr}  txqueuelen {f.qlen}  (Ethernet)")
            lines += [
                f"        RX packets {f.rx_packets}  bytes {f.rx_bytes} ({h(f.rx_bytes)})",
                "        RX errors 0  dropped 0  overruns 0  frame 0",
                f"        TX packets {f.tx_packets}  bytes {f.tx_bytes} ({h(f.tx_bytes)})",
                "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0",
            ]
            ifaces[f.name] = "\n".join(lines) + "\n"
        # net-tools lists interfaces alphabetically.
        ifaces = dict(sorted(ifaces.items()))
        target = next((a for a in self.args if not a.startswith("-")), None)
        if target:
            if target in ifaces:
                self.write(ifaces[target] + "\n")
            else:
                self.errorWrite(f"{target}: error fetching interface information: Device not found\n")
                self.exit_code = 1
            return
        self.write("\n".join(ifaces.values()) + "\n")


commands["/sbin/ifconfig"] = Command_ifconfig
commands["/usr/sbin/ifconfig"] = Command_ifconfig
commands["ifconfig"] = Command_ifconfig
