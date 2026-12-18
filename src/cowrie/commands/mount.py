from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands: dict[str, Any] = {}


class Command_mount(HoneyPotCommand):
    def call(self) -> None:
        try:
            raw = self.fs.file_contents("/proc/mounts").decode("utf-8", errors="replace")
        except FileNotFound:
            return
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                self.write(f"{parts[0]} on {parts[1]} type {parts[2]} ({parts[3]})\n")


commands["/bin/mount"] = Command_mount
commands["/usr/bin/mount"] = Command_mount
commands["mount"] = Command_mount
