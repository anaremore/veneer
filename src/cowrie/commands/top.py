from __future__ import annotations

import time
from typing import Any

from cowrie.core import utils
from cowrie.shell import procfs
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


def _scaled(kib: int, width: int) -> str:
    """top's memory columns: KiB when the number fits the column, else the
    smallest of m/g/t that fits with one decimal ("84.8g")."""
    text = str(int(kib))
    if len(text) <= width:
        return text
    for unit, factor in (("m", 1 << 10), ("g", 1 << 20), ("t", 1 << 30)):
        value = kib / factor
        text = f"{value:.1f}{unit}"
        if len(text) <= width:
            return text
    return f"{kib / (1 << 30):.0f}t"


class Command_top(HoneyPotCommand):
    """procps-ng top, one batch-style frame (top -bn1 and friends), from the
    same process table and load averages as ps and uptime."""

    latency_range = (0.22, 0.38)

    def _meminfo(self) -> dict[str, int]:
        stats: dict[str, int] = {}
        try:
            for line in self.fs.file_contents("/proc/meminfo").decode().splitlines():
                key, _, rest = line.partition(":")
                parts = rest.split()
                if parts and parts[0].isdigit():
                    stats[key] = int(parts[0])
        except Exception:
            pass
        return stats

    def call(self) -> None:
        from cowrie.commands.ps import process_table
        from cowrie.commands.uptime import load_text, users_text

        show_args = "-c" in self.args or any(a.startswith("-") and "c" in a[1:] and not a.startswith("--") for a in self.args)
        # -n N is the number of frames to show, not a row limit: with it (or
        # in batch mode) top prints the whole table instead of one screenful.
        batch = any(
            a in ("-b", "--batch") or (a.startswith("-") and not a.startswith("--") and "b" in a[1:] and not a[1:].isdigit())
            for a in self.args
        )
        for i, a in enumerate(self.args):
            if a == "-n" and i + 1 < len(self.args) and self.args[i + 1].isdigit():
                batch = True
            elif a.startswith("-n") and a[2:].isdigit():
                batch = True
        rows = process_table(self)
        nproc = procfs.cpu_count(self.fs)
        running = [r for r in rows if r["stat"].startswith("R")]
        total = len(rows)
        busy = sum(r["cpu"] for r in rows if r["cpu"] > 0) / max(1, nproc)
        us = min(99.0, busy * 0.93)
        sy = min(100.0 - us, 0.3 + busy * 0.05)
        si = 0.1
        idle = max(0.0, 100.0 - us - sy - si)

        mem = self._meminfo()
        total_kb = mem.get("MemTotal", 2113929216)
        free_kb = mem.get("MemFree", 0)
        cache_kb = mem.get("Buffers", 0) + mem.get("Cached", 0) + mem.get("SReclaimable", 0)
        used_kb = total_kb - free_kb - cache_kb
        avail_kb = mem.get("MemAvailable", free_kb)
        swap_total = mem.get("SwapTotal", 0)
        swap_free = mem.get("SwapFree", 0)

        def mib(kb: int) -> str:
            return f"{kb / 1024:.1f}"

        self.write(
            f"top - {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},"
            f"  {users_text(self)},  load average: {load_text(self)}\n"
            f"Tasks: {total:>4} total, {len(running):>3} running, {total - len(running):>3} sleeping,   0 stopped,   0 zombie\n"
            f"%Cpu(s): {us:>4.1f} us, {sy:>4.1f} sy,  0.0 ni, {idle:>4.1f} id,  0.0 wa,  0.0 hi, {si:>4.1f} si,  0.0 st\n"
            f"MiB Mem : {mib(total_kb):>8} total, {mib(free_kb):>8} free, {mib(used_kb):>8} used, {mib(cache_kb):>8} buff/cache\n"
            f"MiB Swap: {mib(swap_total):>8} total, {mib(swap_free):>8} free, {mib(swap_total - swap_free):>8} used. {mib(avail_kb):>8} avail Mem \n"
            "\n"
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
        )
        from cowrie.shell.jobs import top_time

        ordered = sorted(rows, key=lambda r: (-r["cpu"], r["pid"]))
        if not batch:
            try:
                height = int(self.protocol.user.windowSize[0])
            except (AttributeError, IndexError, TypeError, ValueError):
                height = 24
            if self.stdout_is_tty():
                ordered = ordered[: max(1, height - 7)]
        for r in ordered:
            nice = "-20" if "<" in r["stat"] else "0"
            prio = "0" if nice == "-20" else "20"
            if r["args"].startswith("["):
                prio, nice = ("0", "-20") if r["stat"].startswith("I<") else ("20", "0")
            shr = min(r["rss"], max(0, r["rss"] // 6))
            user = r["user"] if len(r["user"]) <= 8 else r["user"][:7] + "+"
            name = r["args"] if show_args else r["comm"]
            self.write(
                f"{r['pid']:>7} {user:<8} {prio:>3} {nice:>3} {_scaled(r['vsz'], 7):>7} {_scaled(r['rss'], 6):>6} "
                f"{_scaled(shr, 6):>6} {r['stat'][:1]} {r['cpu']:>5.1f} {r['mem']:>5.1f} {top_time(r['seconds']):>9} {name}\n"
            )


commands["/usr/bin/top"] = Command_top
commands["top"] = Command_top
