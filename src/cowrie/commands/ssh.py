# SPDX-FileCopyrightText: 2009-2012 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import getopt
import random
import re
import socket
from typing import Any

from twisted.internet import reactor
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.core.node_profile import node_admin_user
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


OUTPUT = [
    "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]",
    "           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]",
    "           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]",
    "           [-i identity_file] [-J [user@]host[:port]] [-L address]",
    "           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]",
    "           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]",
    "           [-w local_tun[:remote_tun]] destination [command]",
]

INTERNAL_CLUSTER_ALIASES: dict[str, tuple[str, str]] = {
    "dgx-h100-02": ("10.24.1.102", "mladmin"),
    "dgx-h100-03": ("10.24.1.103", "mladmin"),
    "dgx-h100-04": ("10.24.1.104", "mladmin"),
    "slurm-ctrl": ("10.24.0.11", "mladmin"),
}

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class Command_ssh(HoneyPotCommand):
    """
    Emulated OpenSSH client that never makes real outbound connections, but
    fails realistically:
    - Internal cluster hosts (dgx-h100-02..04, slurm-ctrl, 10.24.x.x, localhost):
      realistic handshake delay then ``Permission denied (publickey).``
    - External hosts: realistic egress timeout delay then
      ``ssh: connect to host <host> port <port>: Connection timed out``
    """

    _log = Logger()

    def valid_ip(self, address: str) -> bool:
        try:
            socket.inet_aton(address)
        except Exception:
            return False
        else:
            return True

    def _finish_error(self, message: str, code: int = 255) -> None:
        self.errorWrite(message)
        self.exit_code = code
        self.exit()

    def _schedule_error(self, delay_range: tuple[float, float], message: str) -> None:
        if getattr(reactor, "running", False):
            lo, hi = delay_range
            self.callLater(random.uniform(lo, hi), self._finish_error, message, 255)
        else:
            self._finish_error(message, 255)

    def start(self) -> None:
        try:
            options = "1246AaCfGgKkMNnqsTtVvXxYyB:b:c:D:E:e:F:I:i:J:L:l:m:O:o:p:Q:R:S:W:w:"
            optlist, args = getopt.getopt(self.args, options)
        except getopt.GetoptError as err:
            self.errorWrite(f"ssh: {err}\n")
            for line in OUTPUT:
                self.errorWrite(f"{line}\n")
            self.exit_code = 255
            self.exit()
            return

        port = "22"
        explicit_user: str | None = None

        for opt, val in optlist:
            if opt == "-V":
                self.errorWrite(
                    CowrieConfig.get(
                        "shell",
                        "ssh_version",
                        fallback="OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022",
                    )
                    + "\n"
                )
                self.exit_code = 0
                self.exit()
                return
            elif opt == "-p":
                port = val
            elif opt == "-l":
                explicit_user = val

        if not args:
            for line in OUTPUT:
                self.errorWrite(f"{line}\n")
            self.exit_code = 255
            self.exit()
            return

        target = args[0]
        if "@" in target:
            inline_user, host = target.split("@", 1)
            user = explicit_user or inline_user
        else:
            host = target
            user = explicit_user or ""

        host_lower = host.lower().strip()
        resolved_host = host
        is_internal = False

        if host_lower in INTERNAL_CLUSTER_ALIASES:
            resolved_host, default_user = INTERNAL_CLUSTER_ALIASES[host_lower]
            if not user:
                # ~/.ssh/config logs in to the cluster as this node's admin.
                user = node_admin_user() if default_user == "mladmin" else default_user
            is_internal = True
        elif host_lower in ("localhost", "127.0.0.1", "::1") or host_lower.startswith("10.24."):
            if not user:
                user = self.user.get("username", "root")
            is_internal = True
        else:
            if not user:
                user = self.user.get("username", "root")

        self._log.info(
            "Outbound SSH attempt blocked/emulated: user={user} host={host} port={port}",
            user=user,
            host=host,
            port=port,
        )

        # Validate IP / hostname syntax
        if re.match(r"^[0-9.]+$", host):
            if not self.valid_ip(host):
                self._schedule_error(
                    (0.10, 0.25),
                    f"ssh: Could not resolve hostname {host}: Name or service not known\n",
                )
                return
        elif not is_internal and not _HOSTNAME_RE.match(host):
            self._schedule_error(
                (0.10, 0.25),
                f"ssh: Could not resolve hostname {host}: Name or service not known\n",
            )
            return

        if is_internal:
            # Peer cluster node is reachable over internal fabric, but rejects
            # auth because the bastion-forwarded SSH key is not present.
            self._schedule_error(
                (0.30, 0.60),
                f"{user}@{resolved_host}: Permission denied (publickey).\n",
            )
            return

        # External target: mimic upstream datacenter egress ACL drop on TCP/22.
        self._schedule_error(
            (2.5, 3.5),
            f"ssh: connect to host {host} port {port}: Connection timed out\n",
        )


commands["/usr/bin/ssh"] = Command_ssh
commands["ssh"] = Command_ssh
