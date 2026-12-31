# SPDX-FileCopyrightText: 2017-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Realistic DGX OS 6 / Ubuntu 22.04 bash ulimit builtin emulation.
"""

from __future__ import annotations

import getopt
from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

_DEFAULT_LIMITS: dict[str, tuple[str, str]] = {
    "-t": ("cpu time", "unlimited"),
    "-f": ("file size", "unlimited"),
    "-d": ("data seg size", "unlimited"),
    "-s": ("stack size", "8192"),
    "-c": ("core file size", "0"),
    "-m": ("max memory size", "unlimited"),
    "-l": ("max locked memory", "unlimited"),
    "-n": ("open files", "1048576"),
    "-p": ("pipe size", "8"),
    "-q": ("POSIX message queues", "819200"),
    "-u": ("max user processes", "NPROC"),
    "-v": ("virtual memory", "unlimited"),
    "-x": ("file locks", "unlimited"),
    "-i": ("pending signals", "NPROC"),
}


class Command_ulimit(HoneyPotCommand):
    def call(self) -> None:
        try:
            opts, pos = getopt.getopt(self.args, "SHacdfilmnpqstuvx")
        except getopt.GetoptError as err:
            self.errorWrite(f"{self.shell.error_prefix()}ulimit: {err}\n")
            self.errorWrite("ulimit: usage: ulimit [-SHacdfilmnpqstuvx] [limit]\n")
            self.exit_code = 2
            return

        if not opts:
            self.write("unlimited\n")
            return

        from cowrie.shell.procfs import nproc_limit

        nproc = nproc_limit()
        for o, _a in opts:
            if o == "-a":
                self.write(
                    "real-time non-blocking time  (microseconds, -R) unlimited\n"
                    "core file size              (blocks, -c) 0\n"
                    "data seg size               (kbytes, -d) unlimited\n"
                    "scheduling priority                 (-e) 0\n"
                    "file size                   (blocks, -f) unlimited\n"
                    f"pending signals                     (-i) {nproc}\n"
                    "max locked memory           (kbytes, -l) unlimited\n"
                    "max memory size             (kbytes, -m) unlimited\n"
                    "open files                          (-n) 1048576\n"
                    "pipe size                (512 bytes, -p) 8\n"
                    "POSIX message queues         (bytes, -q) 819200\n"
                    "real-time priority                  (-r) 0\n"
                    "stack size                  (kbytes, -s) 8192\n"
                    "cpu time                   (seconds, -t) unlimited\n"
                    f"max user processes                  (-u) {nproc}\n"
                    "virtual memory              (kbytes, -v) unlimited\n"
                    "file locks                          (-x) unlimited\n"
                )
                return
            if o in _DEFAULT_LIMITS:
                # If a new limit value was supplied (e.g. `ulimit -c 0`, `ulimit -n 65536`),
                # accept it silently just like bash.
                if pos:
                    return
                self.write(f"{_DEFAULT_LIMITS[o][1].replace('NPROC', str(nproc))}\n")
                return


commands["ulimit"] = Command_ulimit
