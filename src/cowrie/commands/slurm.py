from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_admin_user, node_hostname, veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


def _partition() -> str:
    """Slurm partition named after the GPU type (h100, a100, rtx4090...)."""
    short = hwprofile.gpu_short_name() or "gpu"
    return "".join(c for c in short.lower() if c.isalnum()) or "gpu"


def _peer_nodelist() -> str:
    if not veneer_profile():
        return "dgx-h100-[02-04]"
    peers = hwprofile.peer_hostnames(3)
    host = node_hostname()
    stem = host.rstrip("0123456789")
    digits = host[len(stem):]
    if digits:
        width = len(digits)
        first = int(digits) + 1
        return f"{stem}[{first:0{width}d}-{first + 2:0{width}d}]"
    return ",".join(peers)


def _slurm_available() -> bool:
    """Slurm is only installed on multi-GPU data-center nodes."""
    if not veneer_profile():
        return True
    return hwprofile.gpu_count() >= 4


class Command_sinfo(HoneyPotCommand):
    def call(self) -> None:
        if not _slurm_available():
            hwprofile.command_not_found(self, "sinfo")
            return
        part = _partition()
        self.write(
            "PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST\n"
            f"{part + '*':<9}    up   infinite      1    mix {node_hostname()}\n"
            f"{part + '*':<9}    up   infinite      3   idle {_peer_nodelist()}\n"
        )


class Command_squeue(HoneyPotCommand):
    def call(self) -> None:
        if not _slurm_available():
            hwprofile.command_not_found(self, "squeue")
            return
        part = _partition()[:9]
        self.write(
            "             JOBID PARTITION     NAME     USER ST       TIME  NODES NODELIST(REASON)\n"
            f"             48219 {part:>9} vllm-70b  {node_admin_user():<8s} R 2-14:22:10      1 {node_hostname()}\n"
        )


commands["/usr/bin/sinfo"] = Command_sinfo
commands["sinfo"] = Command_sinfo
commands["/usr/bin/squeue"] = Command_squeue
commands["squeue"] = Command_squeue
