from __future__ import annotations

from typing import Any

from cowrie.commands import netmodel
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

_FLAGS = {
    "loopback": "<LOOPBACK,UP,LOWER_UP>",
    "ether": "<BROADCAST,MULTICAST,UP,LOWER_UP>",
    "infiniband": "<BROADCAST,MULTICAST,UP,LOWER_UP>",
    "bridge": "<NO-CARRIER,BROADCAST,MULTICAST,UP>",
}


def _link(i: int, f: netmodel.Iface, mode: bool) -> list[str]:
    qdisc = "noqueue" if f.kind in ("loopback", "bridge") else "mq"
    state = "UNKNOWN" if f.kind == "loopback" else ("UP" if f.up else "DOWN")
    qlen = f" qlen {f.qlen}" if f.qlen else ""
    head = f"{i}: {f.name}: {_FLAGS[f.kind]} mtu {f.mtu} qdisc {qdisc} state {state}{' mode DEFAULT' if mode else ''} group default{qlen}"
    if f.kind == "loopback":
        hw = "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00"
    elif f.kind == "infiniband":
        hw = f"    link/infiniband {f.hwaddr} brd 00:ff:ff:ff:ff:12:40:1b:ff:ff:00:00:00:00:00:00:ff:ff:ff:ff"
    else:
        hw = f"    link/ether {f.hwaddr} brd ff:ff:ff:ff:ff:ff"
    return [head, hw]


class Command_ip(HoneyPotCommand):
    def call(self) -> None:
        opts = [a for a in self.args if a.startswith("-")]
        pos_args = [a for a in self.args if not a.startswith("-")]
        sub = pos_args[0].lower() if pos_args else "help"
        ifaces = netmodel.interfaces(self.protocol)
        brief = any(o in ("-br", "-brief", "--brief") for o in opts)
        only4 = "-4" in opts

        if sub in ("r", "ro", "rou", "route"):
            eth = next(f for f in ifaces if f.name == netmodel.PRIMARY)
            lines = [
                f"default via {netmodel.gateway()} dev {eth.name} proto static",
                f"{netmodel.subnet()} dev {eth.name} proto kernel scope link src {eth.addrs[0][0]}",
            ]
            for f in ifaces:
                if f.kind == "bridge":
                    lines.append(f"172.17.0.0/16 dev {f.name} proto kernel scope link src 172.17.0.1 linkdown")
                elif f.kind == "infiniband":
                    lines.append(f"192.168.100.0/24 dev {f.name} proto kernel scope link src {f.addrs[0][0]}")
            self.write("\n".join(lines) + "\n")
            return

        if sub in ("l", "li", "lin", "link"):
            if brief:
                for f in ifaces:
                    state = "UNKNOWN" if f.kind == "loopback" else ("UP" if f.up else "DOWN")
                    self.write(f"{f.name:<16} {state:<14} {f.hwaddr} {_FLAGS[f.kind]}\n")
                return
            out: list[str] = []
            for i, f in enumerate(ifaces, 1):
                out += _link(i, f, True)
            self.write("\n".join(out) + "\n")
            return

        if sub in ("a", "ad", "add", "addr", "address"):
            if brief:
                for f in ifaces:
                    state = "UNKNOWN" if f.kind == "loopback" else ("UP" if f.up else "DOWN")
                    addrs = " ".join(f"{a}/{p}" for a, p in f.addrs)
                    if f.ll6 and not only4:
                        addrs += f" {f.ll6}/64"
                    if f.kind == "loopback" and not only4:
                        addrs += " ::1/128"
                    self.write(f"{f.name:<16} {state:<14} {addrs} \n")
                return
            out = []
            for i, f in enumerate(ifaces, 1):
                out += _link(i, f, False)
                for addr, prefix in f.addrs:
                    scope = "host" if f.kind == "loopback" else "global"
                    b = "" if f.kind == "loopback" else f" brd {netmodel.brd(addr, prefix)}"
                    out.append(f"    inet {addr}/{prefix}{b} scope {scope} {f.name}")
                    out.append("       valid_lft forever preferred_lft forever")
                if not only4:
                    if f.kind == "loopback":
                        out += ["    inet6 ::1/128 scope host", "       valid_lft forever preferred_lft forever"]
                    elif f.ll6:
                        out += [f"    inet6 {f.ll6}/64 scope link", "       valid_lft forever preferred_lft forever"]
            self.write("\n".join(out) + "\n")
            return

        self.write(
            "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
            "where  OBJECT := { link | address | addrlabel | route | rule | neigh | ntable | tunnel }\n"
        )


commands["/usr/bin/ip"] = Command_ip
commands["/sbin/ip"] = Command_ip
commands["/usr/sbin/ip"] = Command_ip
commands["ip"] = Command_ip
