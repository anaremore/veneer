from __future__ import annotations

from typing import Any

from cowrie.core.node_profile import node_admin_user, node_hostname
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


class Command_sinfo(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            "PARTITION AVAIL  TIMELIMIT  NODES  STATE NODELIST\n"
            f"h100*        up   infinite      1    mix {node_hostname()}\n"
            "h100*        up   infinite      3   idle dgx-h100-[02-04]\n"
        )


class Command_squeue(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            "             JOBID PARTITION     NAME     USER ST       TIME  NODES NODELIST(REASON)\n"
            f"             48219      h100 vllm-70b  {node_admin_user():<8s} R 2-14:22:10      1 {node_hostname()}\n"
        )


commands["/usr/bin/sinfo"] = Command_sinfo
commands["sinfo"] = Command_sinfo
commands["/usr/bin/squeue"] = Command_squeue
commands["squeue"] = Command_squeue
