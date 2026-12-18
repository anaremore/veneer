# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates procps-ng pidof over the honeypot's virtual process table.
# ABOUTME: Supports -s, -x, -o (including %PPID), -q, -w, -c, and -d.

from __future__ import annotations

import getopt
import posixpath
import re
from typing import Any

from cowrie.commands.ps import process_table
from cowrie.shell import stock_usage
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

_INTERPRETERS = re.compile(
    r"^(?:(?:/usr)?/s?bin/)?(?:python[\d.]*|perl|sh|bash|dash|ruby|node)$"
)


class Command_pidof(HoneyPotCommand):
    """procps-ng pidof backed by cowrie's emulated process table."""

    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "pidof"
        resp = stock_usage.lookup("pidof", self.args, argv0=argv0, path="/usr/bin/pidof")
        if resp is not None:
            out, err, rc = resp
            if err:
                self.errorWrite(err)
            if out:
                self.write(out)
            self.exit_code = rc
            return

        try:
            opts, names = getopt.gnu_getopt(
                self.args,
                "csxqwnzo:d:hV",
                ["single-shot", "check-root", "quiet", "with-workers", "omit-pid=", "separator=", "help", "version"],
            )
        except getopt.GetoptError:
            self.exit_code = 1
            return

        single_shot = False
        scripts = False
        quiet = False
        workers = False
        sep = " "
        omit_pids: set[int] = {self.pid}

        for opt, val in opts:
            if opt in ("-h", "--help"):
                r = stock_usage.lookup("pidof", ["--help"], argv0=argv0, path="/usr/bin/pidof")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-V", "--version"):
                r = stock_usage.lookup("pidof", ["--version"], argv0=argv0, path="/usr/bin/pidof")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-s", "--single-shot"):
                single_shot = True
            elif opt == "-x":
                scripts = True
            elif opt in ("-q", "--quiet"):
                quiet = True
            elif opt in ("-w", "--with-workers"):
                workers = True
            elif opt in ("-c", "--check-root", "-n", "-z"):
                pass
            elif opt in ("-d", "--separator"):
                sep = val
            elif opt in ("-o", "--omit-pid"):
                for item in val.split(","):
                    item = item.strip()
                    if item == "%PPID":
                        omit_pids.add(self.ppid)
                    elif item.isdigit():
                        omit_pids.add(int(item))

        if not names:
            self.exit_code = 1
            return

        rows = process_table(self)
        matched: set[int] = set()

        for row in rows:
            pid = int(row["pid"])
            if pid in omit_pids:
                continue
            args_s = str(row["args"])
            comm = str(row["comm"])
            is_kthread = args_s.startswith("[")
            if is_kthread and not workers:
                continue

            for target in names:
                if self._matches(target, args_s, comm, is_kthread, scripts):
                    matched.add(pid)
                    break

        if not matched:
            self.exit_code = 1
            return

        ordered = sorted(matched, reverse=True)
        if single_shot:
            ordered = ordered[:1]

        if not quiet:
            self.write(sep.join(str(p) for p in ordered) + "\n")
        self.exit_code = 0

    @staticmethod
    def _matches(
        target: str, args_s: str, comm: str, is_kthread: bool, scripts: bool
    ) -> bool:
        if is_kthread:
            kname = args_s.strip("[]")
            return target == kname or target == comm

        words = args_s.split()
        if not words:
            return target == comm

        exe = words[0].lstrip("-")
        # Strip trailing colon from setproctitle strings like "sshd: root [priv]"
        exe_clean = exe.rstrip(":")
        exe_base = posixpath.basename(exe_clean)

        is_interp = bool(_INTERPRETERS.match(exe_clean))
        script_arg = ""
        if is_interp and len(words) > 1 and not words[1].startswith("-"):
            script_arg = words[1]

        if "/" in target:
            if exe_clean == target:
                return True
            if scripts and script_arg and script_arg == target:
                return True
            return False

        if exe_base == target:
            return True
        if is_interp and script_arg:
            if scripts and (posixpath.basename(script_arg) == target or comm == target):
                return True
            return False
        return comm == target


commands["/usr/bin/pidof"] = Command_pidof
commands["/bin/pidof"] = Command_pidof
commands["/sbin/pidof"] = Command_pidof
commands["/usr/sbin/pidof"] = Command_pidof
commands["pidof"] = Command_pidof
