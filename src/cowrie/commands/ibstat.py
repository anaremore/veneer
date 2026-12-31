from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile, netmodel
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_ibstat(HoneyPotCommand):
    latency_range = (0.03, 0.065)

    def call(self) -> None:
        count = hwprofile.ib_hca_count()
        if count == 0:
            hwprofile.command_not_found(self, "ibstat")
            return
        for i in range(count):
            self.write(
                f"CA 'mlx5_{i}'\n"
                "\tCA type: MT4129\n"
                "\tNumber of ports: 1\n"
                "\tFirmware version: 28.41.1000\n"
                "\tHardware version: 0\n"
                f"\tNode GUID: 0x{netmodel.ib_guid(i)}\n"
                "\tPort 1:\n"
                "\t\tState: Active\n"
                "\t\tPhysical state: LinkUp\n"
                "\t\tRate: 400\n"
                f"\t\tBase lid: {101 + i}\n"
                "\t\tLink layer: InfiniBand\n"
            )


commands["/usr/sbin/ibstat"] = Command_ibstat
commands["/usr/bin/ibstat"] = Command_ibstat
commands["ibstat"] = Command_ibstat
