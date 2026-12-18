# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Ubuntu 22.04 net-tools 2.10 ifconfig emulation consistent with `ip a` on DGX H100.
"""

from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_internal_ip, veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_ifconfig(HoneyPotCommand):
    def call(self) -> None:
        prof = veneer_profile()
        default_ip = node_internal_ip()
        host_ip = getattr(self.protocol, "kippoIP", default_ip) or default_ip
        if prof:
            host_ip = default_ip
        brd = ".".join(host_ip.split(".")[:3] + ["255"]) if host_ip.count(".") == 3 else f"{default_ip.rsplit('.', 1)[0]}.255"
        mac = str(prof.get("identity", {}).get("primary_mac") or "b8:ce:f6:4a:91:08").lower()
        octets = mac.split(":")
        if len(octets) == 6:
            first = int(octets[0], 16) ^ 0x02
            groups = (f"{first:02x}{octets[1]}", f"{octets[2]}ff", f"fe{octets[3]}", f"{octets[4]}{octets[5]}")
            ll6 = "fe80::" + ":".join(g.lstrip("0") or "0" for g in groups)
        else:
            ll6 = "fe80::bace:f6ff:fe4a:9108"
        if not prof:
            ll6 = "fe80::bace:f6ff:fe4a:9108"
        ifaces = {
            "enp8s0f0np0": (
                "enp8s0f0np0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                f"        inet {host_ip}  netmask 255.255.255.0  broadcast {brd}\n"
                f"        inet6 {ll6}  prefixlen 64  scopeid 0x20<link>\n"
                f"        ether {mac}  txqueuelen 1000  (Ethernet)\n"
                "        RX packets 48291420  bytes 61294018294 (61.2 GB)\n"
                "        RX errors 0  dropped 0  overruns 0  frame 0\n"
                "        TX packets 39104821  bytes 48120941288 (48.1 GB)\n"
                "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n"
            ),
            "ibp25s0": (
                "ibp25s0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 4092\n"
                "        inet 192.168.100.11  netmask 255.255.255.0  broadcast 192.168.100.255\n"
                "        infiniband 00:00:09:49:fe:80:00:00:00:00:00:00:b8:ce:f6:03:00:4a:91:10  txqueuelen 256  (InfiniBand)\n"
                "        RX packets 918204112  bytes 3491820411200 (3.4 TB)\n"
                "        RX errors 0  dropped 0  overruns 0  frame 0\n"
                "        TX packets 902418900  bytes 3412098124400 (3.4 TB)\n"
                "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n"
            ),
            "docker0": (
                "docker0: flags=4099<UP,BROADCAST,MULTICAST>  mtu 1500\n"
                "        inet 172.17.0.1  netmask 255.255.0.0  broadcast 172.17.255.255\n"
                "        ether 02:42:9e:14:21:0b  txqueuelen 0  (Ethernet)\n"
                "        RX packets 184210  bytes 21948120 (21.9 MB)\n"
                "        RX errors 0  dropped 0  overruns 0  frame 0\n"
                "        TX packets 210492  bytes 48291040 (48.2 MB)\n"
                "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n"
            ),
            "lo": (
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"
                "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
                "        loop  txqueuelen 1000  (Local Loopback)\n"
                "        RX packets 1482910  bytes 918240120 (918.2 MB)\n"
                "        RX errors 0  dropped 0  overruns 0  frame 0\n"
                "        TX packets 1482910  bytes 918240120 (918.2 MB)\n"
                "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n"
            ),
        }
        if prof:
            if not hwprofile.ib_hca_count():
                ifaces.pop("ibp25s0", None)
            if not prof.get("services", {}).get("docker", {}).get("enabled", False) and not hwprofile.gpu_count():
                ifaces.pop("docker0", None)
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
