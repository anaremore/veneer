from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

VALUES: dict[str, str] = {
    "LONG_BIT": "64",
    "WORD_BIT": "32",
    "_NPROCESSORS_ONLN": "224",
    "_NPROCESSORS_CONF": "224",
    "PAGESIZE": "4096",
    "PAGE_SIZE": "4096",
    "GNU_LIBC_VERSION": "glibc 2.35",
    "GNU_LIBPTHREAD_VERSION": "NPTL 2.35",
    "LEVEL1_DCACHE_SIZE": "49152",
    "LEVEL2_CACHE_SIZE": "2097152",
    "LEVEL3_CACHE_SIZE": "110100480",
}


class Command_getconf(HoneyPotCommand):
    def call(self) -> None:
        values = dict(VALUES)
        ncpu = str(hwprofile.cpu_total())
        values["_NPROCESSORS_ONLN"] = ncpu
        values["_NPROCESSORS_CONF"] = ncpu
        if not self.args:
            self.errorWrite("Usage: getconf [-v specification] variable_name [pathname]\n")
            self.exit_code = 2
            return
        if self.args[0] == "-a":
            for k, v in values.items():
                self.write(f"{k:<35} {v}\n")
            return
        key = self.args[0]
        if key in values:
            self.write(values[key] + "\n")
        else:
            self.errorWrite(f"getconf: Unrecognized variable `{key}'\n")
            self.exit_code = 1


commands["/usr/bin/getconf"] = Command_getconf
commands["getconf"] = Command_getconf
