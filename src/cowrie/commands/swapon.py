# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates util-linux 2.37.2 swapon and swapoff over /proc/swaps and /proc/meminfo.
# ABOUTME: Keeps stock_usage parity for help, version, and unknown options.

from __future__ import annotations

import getopt
from typing import Any

from cowrie.shell import fs, stock_usage
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

_SWAPS_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"


def _human_size(kib: int) -> str:
    nbytes = kib * 1024
    if nbytes == 0:
        return "0B"
    for suffix, unit in (("T", 1024**4), ("G", 1024**3), ("M", 1024**2), ("K", 1024)):
        if nbytes >= unit:
            if nbytes % unit == 0:
                return f"{nbytes // unit}{suffix}"
            return f"{nbytes / unit:.1f}{suffix}"
    return f"{nbytes}B"


def _read_swaps(hfs: fs.HoneyPotFilesystem) -> list[tuple[str, str, int, int, int]]:
    """Parse /proc/swaps into (filename, type, size_kb, used_kb, prio) tuples."""
    try:
        raw = hfs.file_contents("/proc/swaps").decode("utf-8", errors="replace")
    except (fs.FileNotFound, Exception):
        return []
    entries: list[tuple[str, str, int, int, int]] = []
    for line in raw.splitlines():
        if not line.strip() or line.startswith("Filename"):
            continue
        parts = line.split()
        if len(parts) >= 5:
            try:
                entries.append(
                    (parts[0], parts[1], int(parts[2]), int(parts[3]), int(parts[4]))
                )
            except ValueError:
                continue
    return entries


def _format_proc_swaps(entries: list[tuple[str, str, int, int, int]]) -> str:
    lines = [_SWAPS_HEADER]
    for fname, stype, size_kb, used_kb, prio in entries:
        type_tabs = "\t\t" if len(stype) < 8 else "\t"
        size_s = str(size_kb)
        size_tabs = "\t\t" if len(size_s) < 8 else "\t"
        used_s = str(used_kb)
        used_tabs = "\t\t" if len(used_s) < 8 else "\t"
        lines.append(
            f"{fname:<40}{stype}{type_tabs}{size_s}{size_tabs}{used_s}{used_tabs}{prio}\n"
        )
    return "".join(lines)


def _write_swaps(
    hfs: fs.HoneyPotFilesystem, entries: list[tuple[str, str, int, int, int]]
) -> None:
    text = _format_proc_swaps(entries).encode("utf-8")
    # The nodes below are edited in place: copy the shared base tree first so
    # one session's swapoff never shows up in another session.
    hfs._ensure_private_fs()
    node = hfs.getfile("/proc/swaps")
    if node is not None:
        node[fs.A_CONTENTS] = text
        node[fs.A_SIZE] = 0
    else:
        hfs.mkfile("/proc/swaps", 0, 0, 0, 0o100444)
        node = hfs.getfile("/proc/swaps")
        if node is not None:
            node[fs.A_CONTENTS] = text

    # /proc/meminfo is generated per read (and may be backed by honeyfs), so
    # record the totals for procfs.meminfo instead of editing its node.
    total_kb = sum(e[2] for e in entries)
    used_kb = sum(e[3] for e in entries)
    hfs.swap_kb = (total_kb, max(0, total_kb - used_kb))


def _fstab_swap_paths(hfs: fs.HoneyPotFilesystem) -> list[str]:
    try:
        raw = hfs.file_contents("/etc/fstab").decode("utf-8", errors="replace")
    except (fs.FileNotFound, Exception):
        return []
    paths: list[str] = []
    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "swap":
            paths.append(parts[0])
    return paths


class Command_swapon(HoneyPotCommand):
    """util-linux 2.37.2 swapon command."""

    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "swapon"
        if self.args:
            resp = stock_usage.lookup(
                "swapon", self.args, argv0=argv0, path="/usr/sbin/swapon"
            )
            if resp is not None:
                out, err, rc = resp
                if err:
                    self.errorWrite(err)
                if out:
                    self.write(out)
                self.exit_code = rc
                return

        try:
            opts, targets = getopt.gnu_getopt(
                self.args,
                "aehsvVfp:o:",
                [
                    "all",
                    "bytes",
                    "discard",
                    "fixpgsz",
                    "help",
                    "ifexists",
                    "noheadings",
                    "options=",
                    "priority=",
                    "raw",
                    "show",
                    "summary",
                    "verbose",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            if err.opt and len(err.opt) > 1:
                self.errorWrite(
                    f"{argv0}: unrecognized option '--{err.opt}'\n"
                    "Try 'swapon --help' for more information.\n"
                )
            else:
                self.errorWrite(
                    f"{argv0}: invalid option -- '{err.opt}'\n"
                    "Try 'swapon --help' for more information.\n"
                )
            self.exit_code = 1
            return

        show = False
        summary = False
        show_bytes = False
        noheadings = False
        raw_mode = False
        do_all = False
        priority = -2

        for opt, val in opts:
            if opt in ("-h", "--help"):
                r = stock_usage.lookup("swapon", ["--help"], argv0=argv0, path="/usr/sbin/swapon")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-V", "--version"):
                r = stock_usage.lookup("swapon", ["--version"], argv0=argv0, path="/usr/sbin/swapon")
                if r is not None:
                    self.write(r[0])
                return
            if opt == "--show":
                show = True
            elif opt in ("-s", "--summary"):
                summary = True
            elif opt == "--bytes":
                show_bytes = True
            elif opt == "--noheadings":
                noheadings = True
            elif opt == "--raw":
                raw_mode = True
            elif opt in ("-a", "--all"):
                do_all = True
            elif opt in ("-p", "--priority"):
                try:
                    priority = int(val)
                except ValueError:
                    pass

        if summary:
            entries = _read_swaps(self.fs)
            if entries:
                self.write(_format_proc_swaps(entries))
            return

        if show or (not targets and not do_all):
            self._show(show_bytes=show_bytes, noheadings=noheadings, raw_mode=raw_mode)
            return

        if do_all:
            targets = _fstab_swap_paths(self.fs)

        entries = _read_swaps(self.fs)
        active = {e[0] for e in entries}
        changed = False
        for target in targets:
            resolved = self.fs.resolve_path(target, self.cwd)
            node = self.fs.getfile(resolved)
            if node is None:
                self.errorWrite(
                    f"swapon: cannot open {target}: No such file or directory\n"
                )
                self.exit_code = 255
                continue
            if int(self.user.get("uid", 0)) != 0:
                self.errorWrite(
                    f"swapon: {target}: swapon failed: Operation not permitted\n"
                )
                self.exit_code = 255
                continue
            if resolved in active:
                if not do_all:
                    self.errorWrite(
                        f"swapon: {target}: swapon failed: Device or resource busy\n"
                    )
                    self.exit_code = 255
                continue
            if not self._has_swap_signature(resolved, node):
                self.errorWrite(f"swapon: {target}: read swap header failed\n")
                self.exit_code = 255
                continue
            size_kb = int(node[fs.A_SIZE] or 0) // 1024
            stype = "file" if node[fs.A_TYPE] == fs.T_FILE else "partition"
            entries.append((resolved, stype, size_kb, 0, priority))
            active.add(resolved)
            changed = True

        if changed:
            _write_swaps(self.fs, entries)

    def _has_swap_signature(self, path: str, node: Any) -> bool:
        """Block devices are trusted; a directory or a regular file without
        the mkswap signature at the end of its first page is refused."""
        if node[fs.A_TYPE] == fs.T_DIR:
            return False
        if node[fs.A_TYPE] != fs.T_FILE:
            return True
        try:
            raw = self.fs.file_contents(path)
        except Exception:
            return False
        return raw[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE")

    def _show(self, show_bytes: bool, noheadings: bool, raw_mode: bool) -> None:
        entries = _read_swaps(self.fs)
        if not entries:
            return
        rows = []
        for fname, stype, size_kb, used_kb, prio in entries:
            size_s = str(size_kb * 1024) if show_bytes else _human_size(size_kb)
            used_s = str(used_kb * 1024) if show_bytes else _human_size(used_kb)
            rows.append((fname, stype, size_s, used_s, str(prio)))

        if raw_mode:
            if not noheadings:
                self.write("NAME TYPE SIZE USED PRIO\n")
            for r in rows:
                self.write(" ".join(r) + "\n")
            return

        headers = ("NAME", "TYPE", "SIZE", "USED", "PRIO")
        widths = [
            max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(5)
        ]
        if not noheadings:
            self.write(
                f"{headers[0]:<{widths[0]}} {headers[1]:<{widths[1]}} "
                f"{headers[2]:>{widths[2]}} {headers[3]:>{widths[3]}} "
                f"{headers[4]:>{widths[4]}}\n"
            )
        for r in rows:
            self.write(
                f"{r[0]:<{widths[0]}} {r[1]:<{widths[1]}} "
                f"{r[2]:>{widths[2]}} {r[3]:>{widths[3]}} "
                f"{r[4]:>{widths[4]}}\n"
            )


class Command_swapoff(HoneyPotCommand):
    """util-linux 2.37.2 swapoff command."""

    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "swapoff"
        resp = stock_usage.lookup(
            "swapoff", self.args, argv0=argv0, path="/usr/sbin/swapoff"
        )
        if resp is not None:
            out, err, rc = resp
            if err:
                self.errorWrite(err)
            if out:
                self.write(out)
            self.exit_code = rc
            return

        try:
            opts, targets = getopt.gnu_getopt(
                self.args,
                "ahvV",
                ["all", "help", "verbose", "version"],
            )
        except getopt.GetoptError as err:
            if err.opt and len(err.opt) > 1:
                self.errorWrite(
                    f"{argv0}: unrecognized option '--{err.opt}'\n"
                    "Try 'swapoff --help' for more information.\n"
                )
            else:
                self.errorWrite(
                    f"{argv0}: invalid option -- '{err.opt}'\n"
                    "Try 'swapoff --help' for more information.\n"
                )
            self.exit_code = 1
            return

        do_all = False
        for opt, _val in opts:
            if opt in ("-h", "--help"):
                r = stock_usage.lookup("swapoff", ["--help"], argv0=argv0, path="/usr/sbin/swapoff")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-V", "--version"):
                r = stock_usage.lookup("swapoff", ["--version"], argv0=argv0, path="/usr/sbin/swapoff")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-a", "--all"):
                do_all = True

        if int(self.user.get("uid", 0)) != 0:
            self.errorWrite("swapoff: Not superuser.\n")
            self.exit_code = 16
            return

        entries = _read_swaps(self.fs)
        if do_all:
            if entries:
                _write_swaps(self.fs, [])
            return

        changed = False
        for target in targets:
            resolved = self.fs.resolve_path(target, self.cwd)
            before = len(entries)
            entries = [e for e in entries if e[0] != resolved]
            if len(entries) == before:
                if not self.fs.exists(resolved):
                    self.errorWrite(
                        f"swapoff: {target}: swapoff failed: No such file or directory\n"
                    )
                else:
                    self.errorWrite(
                        f"swapoff: {target}: swapoff failed: Invalid argument\n"
                    )
                self.exit_code = 255
            else:
                changed = True

        if changed:
            _write_swaps(self.fs, entries)


commands["/usr/sbin/swapon"] = Command_swapon
commands["/sbin/swapon"] = Command_swapon
commands["swapon"] = Command_swapon
commands["/usr/sbin/swapoff"] = Command_swapoff
commands["/sbin/swapoff"] = Command_swapoff
commands["swapoff"] = Command_swapoff
