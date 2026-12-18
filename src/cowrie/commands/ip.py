from __future__ import annotations

from typing import Any

from cowrie.core.node_profile import node_internal_ip, node_subnet_prefix
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_ip(HoneyPotCommand):
    def call(self) -> None:
        # Skip leading global options like -4, -6, -br, -brief, -o, -oneline, -c
        pos_args = [a for a in self.args if not a.startswith("-")]
        sub = pos_args[0].lower() if pos_args else "help"
        internal_ip = node_internal_ip()
        subnet = f"{node_subnet_prefix()}.0.0/16"
        host_ip = getattr(self.protocol, "kippoIP", internal_ip) or internal_ip

        if sub in ("r", "ro", "route"):
            gw = ".".join(host_ip.split(".")[:3] + ["1"]) if host_ip.count(".") == 3 else f"{node_subnet_prefix()}.1.1"
            self.write(
                f"default via {gw} dev enp8s0f0np0 proto static\n"
                f"{subnet} dev enp8s0f0np0 proto kernel scope link src {internal_ip}\n"
                f"172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown\n"
                f"192.168.100.0/24 dev ibp25s0 proto kernel scope link src 192.168.100.11\n"
            )
            return

        if sub in ("l", "li", "link"):
            self.write(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "2: enp8s0f0np0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n"
                "    link/ether b8:ce:f6:4a:91:08 brd ff:ff:ff:ff:ff:ff\n"
                "3: ibp25s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 4092 qdisc mq state UP mode DEFAULT group default qlen 256\n"
                "    link/infiniband 00:00:09:49:fe:80:00:00:00:00:00:00:b8:ce:f6:03:00:4a:91:10 brd 00:ff:ff:ff:ff:12:40:1b:ff:ff:00:00:00:00:00:00:ff:ff:ff:ff\n"
                "4: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT group default\n"
                "    link/ether 02:42:9e:14:21:0b brd ff:ff:ff:ff:ff:ff\n"
            )
            return

        if sub in ("a", "ad", "addr", "address"):
            self.write(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "       valid_lft forever preferred_lft forever\n"
                "    inet6 ::1/128 scope host\n"
                "       valid_lft forever preferred_lft forever\n"
                "2: enp8s0f0np0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n"
                "    link/ether b8:ce:f6:4a:91:08 brd ff:ff:ff:ff:ff:ff\n"
                f"    inet {host_ip}/24 brd {'.'.join(host_ip.split('.')[:3] + ['255'])} scope global enp8s0f0np0\n"
                "       valid_lft forever preferred_lft forever\n"
                f"    inet {internal_ip}/16 scope global enp8s0f0np0\n"
                "       valid_lft forever preferred_lft forever\n"
                "3: ibp25s0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 4092 qdisc mq state UP group default qlen 256\n"
                "    link/infiniband 00:00:09:49:fe:80:00:00:00:00:00:00:b8:ce:f6:03:00:4a:91:10 brd 00:ff:ff:ff:ff:12:40:1b:ff:ff:00:00:00:00:00:00:ff:ff:ff:ff\n"
                "    inet 192.168.100.11/24 brd 192.168.100.255 scope global ibp25s0\n"
                "       valid_lft forever preferred_lft forever\n"
                "4: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN group default\n"
                "    link/ether 02:42:9e:14:21:0b brd ff:ff:ff:ff:ff:ff\n"
                "    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
                "       valid_lft forever preferred_lft forever\n"
            )
            return

        self.write(
            "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
            "where  OBJECT := { link | address | addrlabel | route | rule | neigh | ntable | tunnel }\n"
        )


commands["/usr/bin/ip"] = Command_ip
commands["/sbin/ip"] = Command_ip
commands["/usr/sbin/ip"] = Command_ip
commands["ip"] = Command_ip
