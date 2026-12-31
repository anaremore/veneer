from __future__ import annotations

import time
from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell import daemons
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

# unit -> (description, daemon whose live process is the unit's main PID)
SERVICES: dict[str, tuple[str, str]] = {
    "nvidia-fabricmanager": ("NVIDIA fabric manager service", "nv-fabricmanager"),
    "nvidia-persistenced": ("NVIDIA Persistence Daemon", "nvidia-persistenced"),
    "nvidia-dcgm": ("NVIDIA DCGM service", "nv-hostengine"),
    "docker": ("Docker Application Container Engine", "dockerd"),
    "containerd": ("containerd container runtime", "containerd"),
    "ssh": ("OpenBSD Secure Shell server", "sshd"),
    "sshd": ("OpenBSD Secure Shell server", "sshd"),
    "cron": ("Regular background program processing daemon", "cron"),
}


def _ago(seconds: float) -> str:
    """systemd's relative time: "1 month 8 days", "2h 3min", "45s"."""
    s = int(max(seconds, 0))
    months, rem = divmod(s, 2629800)
    days, rem = divmod(rem, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if months:
        return f"{months} month{'s' if months > 1 else ''} {days} day{'s' if days != 1 else ''}"
    if days >= 7:
        weeks, days = divmod(days, 7)
        return f"{weeks} week{'s' if weeks > 1 else ''} {days} day{'s' if days != 1 else ''}"
    if days:
        return f"{days} day{'s' if days > 1 else ''} {hours}h"
    if hours:
        return f"{hours}h {mins}min"
    if mins:
        return f"{mins}min {secs}s"
    return f"{secs}s"


class Command_systemctl(HoneyPotCommand):
    latency_range = (0.02, 0.048)

    def call(self) -> None:
        if not self.args or self.args[0] == "list-units":
            units = (
                ("containerd", "  containerd.service           loaded active running containerd container runtime\n"),
                ("docker", "  docker.service               loaded active running Docker Application Container Engine\n"),
                ("nvidia-dcgm", "  nvidia-dcgm.service          loaded active running NVIDIA DCGM service\n"),
                ("nvidia-fabricmanager", "  nvidia-fabricmanager.service loaded active running NVIDIA fabric manager service\n"),
                ("nvidia-persistenced", "  nvidia-persistenced.service  loaded active running NVIDIA Persistence Daemon\n"),
                ("ssh", "  ssh.service                  loaded active running OpenBSD Secure Shell server\n"),
            )
            self.write(
                "  UNIT                         LOAD   ACTIVE SUB     DESCRIPTION\n"
                + "".join(line for name, line in units if hwprofile.service_visible(name))
            )
            return

        opts = [a for a in self.args if a.startswith("-")]
        words = [a for a in self.args if not a.startswith("-")]
        if "--version" in opts and not words:
            self.write(
                "systemd 249 (249.11-0ubuntu3.12)\n"
                "+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT +GNUTLS +OPENSSL +ACL "
                "+BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 "
                "-PWQUALITY -P11KIT -QRENCODE +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -XKBCOMMON +UTMP +SYSVINIT "
                "default-hierarchy=unified\n"
            )
            return
        if not words:
            self.args = ["list-units"]
            return self.call()
        action = words[0]
        svc = words[1].removesuffix(".service") if len(words) > 1 else ""
        services = {k: v for k, v in SERVICES.items() if hwprofile.service_visible(k)}

        if action in ("reboot", "poweroff", "halt", "kexec", "soft-reboot"):
            from cowrie.commands.shutdown import take_down

            if self.user.get("uid", 0) != 0:
                self.errorWrite(f"Failed to {action} system via logind: Interactive authentication required.\n")
                self.exit_code = 1
                return
            take_down(self.protocol, poweroff=action in ("poweroff", "halt"), delay=0.5)
            return
        if action == "list-jobs":
            self.write("No jobs running.\n")
            return
        if action in ("daemon-reload", "daemon-reexec", "reset-failed"):
            return
        if action in ("enable", "disable", "mask", "unmask") and svc:
            if action == "enable" and svc not in services and not self.fs.exists(f"/etc/systemd/system/{svc}.service"):
                self.errorWrite(f"Failed to enable unit: Unit file {svc}.service does not exist.\n")
                self.exit_code = 1
            return
        if action == "is-enabled" and svc:
            if svc in services or self.fs.exists(f"/etc/systemd/system/{svc}.service"):
                self.write("enabled\n")
            else:
                self.errorWrite(f"Failed to get unit file state for {svc}.service: No such file or directory\n")
                self.exit_code = 1
            return
        if action == "is-system-running":
            self.write("running\n")
            return

        if action == "status" and svc:
            blocks: list[str] = []
            for unit in (w.removesuffix(".service") for w in words[1:]):
                info = services.get(unit)
                if not info:
                    self.errorWrite(f"Unit {unit}.service could not be found.\n")
                    self.exit_code = 4
                    continue
                desc, daemon = info
                row = daemons.find(self, daemon)
                head = (
                    f"● {unit}.service - {desc}\n"
                    f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled; vendor preset: enabled)\n"
                )
                if row is None:
                    blocks.append(head + "     Active: inactive (dead)\n")
                    self.exit_code = self.exit_code or 3
                    continue
                pid = int(row["pid"])
                since = float(row.get("started") or self.protocol.boot_time())
                blocks.append(
                    head
                    + f"     Active: active (running) since {time.strftime('%a %Y-%m-%d %H:%M:%S %Z', time.localtime(since))}; {_ago(time.time() - since)} ago\n"
                    f"   Main PID: {pid} ({daemons.comm(row)})\n"
                    f"     CGroup: /system.slice/{unit}.service\n"
                    f"             └─{pid} {row['args']}\n"
                )
            self.write("\n".join(blocks))
            return

        if action == "is-active" and svc:
            if svc in services:
                self.write("active\n")
            else:
                self.write("inactive\n")
                self.exit_code = 3
            return

        if action in ("restart", "reload", "start", "stop"):
            return

        self.errorWrite(f"Unknown command verb {action}.\n")
        self.exit_code = 1


commands["/usr/bin/systemctl"] = Command_systemctl
commands["/bin/systemctl"] = Command_systemctl
commands["systemctl"] = Command_systemctl
