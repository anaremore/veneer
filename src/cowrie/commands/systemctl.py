from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

SERVICES: dict[str, tuple[str, int, str]] = {
    "nvidia-fabricmanager": (
        "NVIDIA fabric manager service",
        1488,
        "/usr/bin/nv-fabricmanager -c /usr/share/nvidia/nvswitch/fabricmanager.cfg",
    ),
    "nvidia-persistenced": (
        "NVIDIA Persistence Daemon",
        1420,
        "/usr/bin/nvidia-persistenced --user nvpd",
    ),
    "nvidia-dcgm": (
        "NVIDIA DCGM service",
        1542,
        "/usr/bin/nv-hostengine -n --service-account nvidia-dcgm",
    ),
    "docker": (
        "Docker Application Container Engine",
        2045,
        "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
    ),
    "containerd": (
        "containerd container runtime",
        1814,
        "/usr/bin/containerd",
    ),
    "ssh": (
        "OpenBSD Secure Shell server",
        1690,
        "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
    ),
    "sshd": (
        "OpenBSD Secure Shell server",
        1690,
        "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
    ),
}


class Command_systemctl(HoneyPotCommand):
    latency_range = (0.02, 0.048)

    def call(self) -> None:
        if not self.args or self.args[0] == "list-units":
            self.write(
                "  UNIT                         LOAD   ACTIVE SUB     DESCRIPTION\n"
                "  containerd.service           loaded active running containerd container runtime\n"
                "  docker.service               loaded active running Docker Application Container Engine\n"
                "  nvidia-dcgm.service          loaded active running NVIDIA DCGM service\n"
                "  nvidia-fabricmanager.service loaded active running NVIDIA fabric manager service\n"
                "  nvidia-persistenced.service  loaded active running NVIDIA Persistence Daemon\n"
                "  ssh.service                  loaded active running OpenBSD Secure Shell server\n"
            )
            return

        action = self.args[0]
        svc = self.args[1].removesuffix(".service") if len(self.args) > 1 else ""

        if action == "status" and svc:
            info = SERVICES.get(svc)
            if info:
                desc, pid, cmd = info
                self.write(
                    f"● {svc}.service - {desc}\n"
                    f"     Loaded: loaded (/lib/systemd/system/{svc}.service; enabled; vendor preset: enabled)\n"
                    f"     Active: active (running) since Sat 2026-11-02 09:14:22 UTC; 1 month 8 days ago\n"
                    f"   Main PID: {pid} ({svc})\n"
                    f"     CGroup: /system.slice/{svc}.service\n"
                    f"             └─{pid} {cmd}\n"
                )
            else:
                self.errorWrite(f"Unit {svc}.service could not be found.\n")
                self.exit_code = 4
            return

        if action == "is-active" and svc:
            if svc in SERVICES:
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
