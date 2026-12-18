from __future__ import annotations

from typing import Any

from cowrie.commands.nvidia_smi import GPUS
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_dcgmi(HoneyPotCommand):
    latency_range = (0.08, 0.15)

    def call(self) -> None:
        sub = self.args[0] if self.args else ""
        if sub == "discovery":
            self.write(f"{len(GPUS)} GPUs found.\n")
            self.write("+--------+----------------------------------------------------------------------+\n")
            self.write("| GPU ID | Device Information                                                   |\n")
            self.write("+========+======================================================================+\n")
            for g in GPUS:
                self.write(f"| {g['index']:<6} | Name: {g['name']:<62} |\n")
                self.write(f"|        | PCI Bus ID: {g['bus_id']:<56} |\n")
                self.write(f"|        | Device UUID: {g['uuid']:<55} |\n")
                self.write("+--------+----------------------------------------------------------------------+\n")
            return
        self.write("DCGM 3.3.8 - NVIDIA Data Center GPU Manager\nUsage: dcgmi <discovery|diag|dmon|health|stats>\n")


commands["/usr/bin/dcgmi"] = Command_dcgmi
commands["dcgmi"] = Command_dcgmi
