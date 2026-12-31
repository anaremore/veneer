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
    veneer_profile,
)
from cowrie.commands import hwprofile, netmodel
from cowrie.shell import daemons
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_netstat(HoneyPotCommand):
    def call(self) -> None:
        flags = "".join(a[1:] for a in self.args if a.startswith("-") and not a.startswith("--"))
        if "V" in flags or "--version" in self.args:
            self.write("net-tools 2.10-alpha\n")
            return
        prof = veneer_profile()
        has_gpu = bool(hwprofile.gpus())
        has_ib = bool(hwprofile.ib_hca_count())
        has_docker = (not prof) or has_gpu or bool(prof.get("services", {}).get("docker", {}).get("enabled", False))
        if "r" in flags or "--route" in self.args:
            rows = [("0.0.0.0", netmodel.gateway(), "0.0.0.0", "UG", netmodel.PRIMARY),
                    (netmodel.subnet().split("/")[0], "0.0.0.0", "255.255.0.0", "U", netmodel.PRIMARY)]
            for f in netmodel.interfaces(self.protocol):
                if f.kind == "bridge":
                    rows.append(("172.17.0.0", "0.0.0.0", "255.255.0.0", "U", f.name))
                elif f.kind == "infiniband":
                    rows.append(("192.168.100.0", "0.0.0.0", "255.255.255.0", "U", f.name))
            self.write("Kernel IP routing table\nDestination     Gateway         Genmask         Flags   MSS Window  irtt Iface\n")
            for dest, gw, mask, fl, dev in rows:
                self.write(f"{dest:<15} {gw:<15} {mask:<15} {fl:<5}     0 0          0 {dev}\n")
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
            live = daemons.table(self)
            # (port, bind, program name as net-tools prints it); a row only
            # while its daemon is alive, with the PID `ps` shows for it.
            listeners = [(22, "0.0.0.0", "sshd: /usr/sbi")]
            if has_gpu:
                listeners.append((5555, "127.0.0.1", "nv-hostengine"))
            for port, prog in ((2375, "dockerd"), (8000, "python3"), (8265, "python3"),
                               (8888, "python3"), (9400, "dcgm-exporter"), (11434, "ollama")):
                if port in bports:
                    listeners.append((port, "0.0.0.0", prog))
            rows = []
            for port, bind, prog in listeners:
                row = daemons.find(self, daemons.PORT_OWNERS[port], live)
                if row is None:
                    continue
                rows.append(("tcp", f"{bind}:{port}", "0.0.0.0:*", "LISTEN", f"{row['pid']}/{prog}"))
            sshd = daemons.find(self, "sshd", live)
            if sshd is not None:
                rows.append(("tcp6", ":::22", ":::*", "LISTEN", f"{sshd['pid']}/sshd: /usr/sbi"))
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
                cport = int(getattr(self.protocol, "realClientPort", 0) or 51422)
                line = f"tcp        0      0 {hip + ':22':<23} {cip + ':' + str(cport):<23} ESTABLISHED"
                if show_prog:
                    # The session's own sshd child, as ps lists it.
                    child = int(getattr(self.protocol, "login_pid", 4811)) + 1
                    line += f" {child}/sshd: {self.user['username']}"[:20]
                self.write(line + "\n")

        if "x" in flags or (not flags):
            seed = daemons.sensor_seed()
            sockets = (
                "Active UNIX domain sockets (servers and established)\n"
                "Proto RefCnt Flags       Type       State         I-Node   Path\n"
                f"unix  2      [ ACC ]     STREAM     LISTENING     {daemons.inode(seed, '/run/systemd/private'):<8d} /run/systemd/private\n"
                f"unix  2      [ ACC ]     STREAM     LISTENING     {daemons.inode(seed, '/run/dbus/system_bus_socket'):<8d} /run/dbus/system_bus_socket\n"
            )
            if has_docker:
                sockets += f"unix  2      [ ACC ]     STREAM     LISTENING     {daemons.inode(seed, '/run/docker.sock'):<8d} /run/docker.sock\n"
            if has_gpu:
                sockets += f"unix  2      [ ACC ]     STREAM     LISTENING     {daemons.inode(seed, '/var/run/nvidia-persistenced/socket'):<8d} /var/run/nvidia-persistenced/socket\n"
            self.write(sockets)


commands["/bin/netstat"] = Command_netstat
commands["/usr/bin/netstat"] = Command_netstat
commands["netstat"] = Command_netstat
