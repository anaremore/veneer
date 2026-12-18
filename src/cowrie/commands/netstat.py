# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Ubuntu 22.04 net-tools 2.10 netstat emulation consistent with `ss` and `ip` on DGX H100.
"""

from __future__ import annotations

from typing import Any

from cowrie.core.node_profile import (
    node_bastion_ip,
    node_beacon_ports,
    node_internal_ip,
    node_subnet_prefix,
)
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_netstat(HoneyPotCommand):
    def call(self) -> None:
        flags = "".join(a[1:] for a in self.args if a.startswith("-") and not a.startswith("--"))
        if "V" in flags or "--version" in self.args:
            self.write("net-tools 2.10-alpha\n")
            return
        if "r" in flags or "--route" in self.args:
            internal_ip = node_internal_ip()
            host_ip = getattr(self.protocol, "kippoIP", internal_ip) or internal_ip
            gw = ".".join(host_ip.split(".")[:3] + ["1"]) if host_ip.count(".") == 3 else f"{node_subnet_prefix()}.1.1"
            self.write(
                "Kernel IP routing table\n"
                "Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n"
                f"0.0.0.0         {gw:<15} 0.0.0.0         UG        0 0          0 enp8s0f0np0\n"
                f"{node_subnet_prefix()}.0.0       0.0.0.0         255.255.0.0     U         0 0          0 enp8s0f0np0\n"
                "172.17.0.0      0.0.0.0         255.255.0.0     U         0 0          0 docker0\n"
                "192.168.100.0   0.0.0.0         255.255.255.0   U         0 0          0 ibp25s0\n"
            )
            return

        show_prog = "p" in flags
        show_listen = "l" in flags or "a" in flags or not flags
        show_tcp = ("t" in flags) or ("u" not in flags and "x" not in flags)
        show_udp = ("u" in flags) or ("t" not in flags and "x" not in flags and "l" not in flags)

        if show_tcp or show_udp:
            hdr = "Proto Recv-Q Send-Q Local Address           Foreign Address         State      "
            if show_prog:
                hdr += " PID/Program name"
            self.write("Active Internet connections (servers and established)\n" + hdr + "\n")
            bports = node_beacon_ports()
            rows = [
                ("tcp", "0.0.0.0:22", "0.0.0.0:*", "LISTEN", "1204/sshd: /usr/sbi"),
                ("tcp", "127.0.0.1:5555", "0.0.0.0:*", "LISTEN", "1412/nv-hostengine"),
            ]
            if 2375 in bports:
                rows.append(("tcp", "0.0.0.0:2375", "0.0.0.0:*", "LISTEN", "2045/dockerd"))
            if 8000 in bports:
                rows.append(("tcp", "0.0.0.0:8000", "0.0.0.0:*", "LISTEN", "4182/python3"))
            if 8265 in bports:
                rows.append(("tcp", "0.0.0.0:8265", "0.0.0.0:*", "LISTEN", "3914/ray::dashboard"))
            if 8888 in bports:
                rows.append(("tcp", "0.0.0.0:8888", "0.0.0.0:*", "LISTEN", "4210/jupyter-lab"))
            if 9400 in bports:
                rows.append(("tcp", "0.0.0.0:9400", "0.0.0.0:*", "LISTEN", "2891/dcgm-exporter"))
            if 11434 in bports:
                rows.append(("tcp", "0.0.0.0:11434", "0.0.0.0:*", "LISTEN", "3108/ollama"))
            rows.append(("tcp6", ":::22", ":::*", "LISTEN", "1204/sshd: /usr/sbi"))
            if show_listen:
                for proto, loc, rem, state, prog in rows:
                    if proto.startswith("tcp") and not show_tcp:
                        continue
                    line = f"{proto:<5}      0      0 {loc:<23} {rem:<23} {state:<11}"
                    if show_prog:
                        line += f" {prog}"
                    self.write(line + "\n")
            if show_tcp and ("l" not in flags or "a" in flags):
                cip = getattr(self.protocol, "clientIP", node_bastion_ip())
                hip = getattr(self.protocol, "kippoIP", node_internal_ip())
                line = f"tcp        0      0 {hip + ':22':<23} {cip + ':51422':<23} ESTABLISHED"
                if show_prog:
                    line += " 4812/sshd: root@pts"
                self.write(line + "\n")

        if "x" in flags or (not flags):
            self.write(
                "Active UNIX domain sockets (servers and established)\n"
                "Proto RefCnt Flags       Type       State         I-Node   Path\n"
                "unix  2      [ ACC ]     STREAM     LISTENING     18412    /run/systemd/private\n"
                "unix  2      [ ACC ]     STREAM     LISTENING     19044    /run/dbus/system_bus_socket\n"
                "unix  2      [ ACC ]     STREAM     LISTENING     21890    /run/docker.sock\n"
                "unix  2      [ ACC ]     STREAM     LISTENING     22104    /var/run/nvidia-persistenced/socket\n"
            )


commands["/bin/netstat"] = Command_netstat
commands["/usr/bin/netstat"] = Command_netstat
commands["netstat"] = Command_netstat
