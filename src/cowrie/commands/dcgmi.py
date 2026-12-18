from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
from cowrie.commands.nvidia_smi import _base_gpus
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_dcgmi(HoneyPotCommand):
    latency_range = (0.08, 0.15)

    def call(self) -> None:
        gpus = _base_gpus()
        if not hwprofile.gpu_enabled() or not gpus:
            hwprofile.command_not_found(self, "dcgmi")
            return
        sub = self.args[0] if self.args else ""
        if sub == "discovery":
            self.write(f"{len(gpus)} GPUs found.\n")
            self.write("+--------+----------------------------------------------------------------------+\n")
            self.write("| GPU ID | Device Information                                                   |\n")
            self.write("+========+======================================================================+\n")
            for g in gpus:
                self.write(f"| {g['index']:<6} | Name: {g['name']:<62} |\n")
                self.write(f"|        | PCI Bus ID: {g['bus_id']:<56} |\n")
                self.write(f"|        | Device UUID: {g['uuid']:<55} |\n")
                self.write("+--------+----------------------------------------------------------------------+\n")
            return
        self.write("DCGM 3.3.8 - NVIDIA Data Center GPU Manager\nUsage: dcgmi <discovery|diag|dmon|health|stats>\n")


commands["/usr/bin/dcgmi"] = Command_dcgmi
commands["dcgmi"] = Command_dcgmi
