# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import configparser
import json
import os
import random
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING

from twisted.logger import Logger

from cowrie.core.artifact import store_by_hash
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import open_data_binary
from cowrie.shell import fs

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from twisted.cred.portal import IRealm

    from cowrie.core.events import EventLog


class CpuAllowance:
    """
    The CPU time one connection may spend running shell commands.

    Commands run in the reactor thread, so the CPU time one connection uses
    is time no other session is served. The allowance starts full at
    ``limit`` seconds, drains by the CPU time used inside ``charged()``
    blocks, and refills at ``refill_rate`` seconds per second that passes, up
    to ``limit``. Waiting costs nothing: a command that sleeps or reads its
    input uses no CPU time.
    """

    limit: float = CowrieConfig.getfloat("honeypot", "session_cpu_limit", fallback=10.0)
    refill_rate: float = 0.1

    def __init__(
        self,
        cpu_clock: Callable[[], float] = time.thread_time,
        wall_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cpu_clock = cpu_clock
        self.wall_clock = wall_clock
        self.available = self.limit
        # All the CPU time charged so far, for the report when the connection ends.
        self.used = 0.0
        # How many charged() blocks are open; only the outermost one counts.
        self.depth = 0
        self.cpu_mark = 0.0
        self.wall_mark = wall_clock()

    def _settle(self) -> None:
        """Bring ``available`` up to date with both clocks."""
        cpu = self.cpu_clock()
        wall = self.wall_clock()
        if self.depth:
            self.available -= cpu - self.cpu_mark
            self.used += cpu - self.cpu_mark
        self.available = min(
            self.limit, self.available + (wall - self.wall_mark) * self.refill_rate
        )
        self.cpu_mark = cpu
        self.wall_mark = wall

    @contextmanager
    def charged(self) -> Iterator[None]:
        """Charge the CPU time used inside the block to the allowance."""
        self._settle()
        self.depth += 1
        try:
            yield
        finally:
            self._settle()
            self.depth -= 1

    def spent(self) -> bool:
        """Whether the allowance is used up. A limit of 0 means no limit."""
        if not self.limit:
            return False
        self._settle()
        return self.available <= 0


# Seconds after a connection ends before the machine's state is saved.
SAVE_DELAY = 5.0


class CowrieServer:
    """
    The emulated machine of one connection. Every channel and SFTP
    subsystem of the connection shares its filesystem.
    """

    _log = Logger()

    def __init__(self, realm: IRealm) -> None:
        self.fs: fs.HoneyPotFilesystem | None = None
        self.active_sessions: int = 0
        self.simulated_gpu_jobs: list[dict[str, Any]] = []
        self.cpu = CpuAllowance()
        self.process = None
        # The client key this machine is shared under (share_instance_by_ip),
        # by which its state is saved; empty for a per-connection machine.
        self.instance_key: str = ""
        self._save_call: Any = None
        # The machine's PID counter, shared by every session on it: set on
        # first use above the PIDs of the process list, then advanced by each
        # new process and by the host's own background activity.
        self.last_pid: int | None = None
        self._pid_clock: float = 0.0
        self.hostname: str = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
        try:
            arches = [
                arch.strip()
                for arch in CowrieConfig.get(
                    "shell", "arch", fallback="linux-x64-lsb"
                ).split(",")
            ]
            self.arch = random.choice(arches)
        except configparser.Error:
            self.arch = "linux-x64-lsb"

        self._log.info(
            "Initialized emulated server as architecture: {arch}", arch=self.arch
        )

    def logout(self, events: EventLog | None) -> None:
        """Store what the connection wrote, each file once with its final
        content, and report it on ``events``. Empty files are deleted."""
        if self.fs is None:
            return
        download_path = CowrieConfig.get("honeypot", "download_path", fallback=".")
        paths = self.fs.backing_file_paths()
        for realfile, destfile in paths.items():
            fnode = self.fs.getfile(destfile, follow_symlinks=False)
            try:
                if os.path.getsize(realfile) == 0:
                    os.remove(realfile)
                    if fnode is not None and fnode[fs.A_REALFILE] == realfile:
                        fnode = self.fs._cow_path(destfile, follow_symlinks=False)
                        if fnode is not None:
                            fnode[fs.A_REALFILE] = None
                    continue
                shasum, stored, duplicate = store_by_hash(realfile, download_path)
                if fnode is not None and fnode[fs.A_REALFILE] == realfile:
                    fnode = self.fs._cow_path(destfile, follow_symlinks=False)
                    if fnode is not None:
                        fnode[fs.A_REALFILE] = stored
            except FileNotFoundError:
                continue
            except OSError as e:
                self._log.error(
                    "Failed to store backing file {path}: {error!r}",
                    path=realfile,
                    error=e,
                )
                continue
            if events is not None:
                events.dispatch(
                    "cowrie.session.file_download",
                    "Saved redir contents with SHA-256 %(shasum)s to %(outfile)s",
                    duplicate=duplicate,
                    outfile=stored,
                    shasum=shasum,
                    destfile=destfile,
                )
        self.fs.backing_files.clear()
        self._schedule_save()

    def _schedule_save(self) -> None:
        """Save this machine's state shortly, coalescing a burst of
        connections into one write."""
        from cowrie.shell import persist

        if not self.instance_key or not persist.enabled():
            return
        if self._save_call is not None and self._save_call.active():
            return
        from twisted.internet import reactor

        self._save_call = reactor.callLater(  # type: ignore[attr-defined]
            SAVE_DELAY, persist.save, self, self.instance_key
        )

    def next_pid(self) -> int:
        """Allocate the next PID on this machine.

        PIDs only grow, across sessions too, as on a real host: a busy server
        also starts processes of its own between two of the attacker's, so
        the counter moves with the clock as well (about one PID per four
        seconds) as by a few for each process the sessions start.
        """
        now = time.time()
        if self.last_pid is None:
            listed = [
                int(p.get("PID", 0))
                for p in (self.process or [])
                if str(p.get("PID", "")).isdigit()
            ]
            self.last_pid = (max(listed) if listed else 18000) + random.randint(
                1500, 6000
            )
            self._pid_clock = now
        drift = int((now - self._pid_clock) / 4)
        if drift > 0:
            self._pid_clock += drift * 4
        self.last_pid += drift + random.randint(1, 8)
        return self.last_pid

    def initFileSystem(self, home: str) -> None:
        """
        Create the emulated filesystem on first use. Not all connections need
        one. Every later channel and SFTP subsystem of the connection shares
        it, so a file written in one channel is there in the next.

        Channels of a connection are assumed to run one after another, as
        every multi-channel session seen in the wild does: each channel
        finds the files the previous one left. What the connection wrote is
        stored at logout.
        """
        if self.fs is not None:
            return
        self.fs = fs.HoneyPotFilesystem(self.arch, home)

        processes = CowrieConfig.get("shell", "processes", fallback=None)
        try:
            if processes:
                with open(processes, encoding="utf-8") as f:
                    cmdoutput = json.load(f)
            else:
                with open_data_binary("cmdoutput.json") as f:
                    cmdoutput = json.load(f)
            self.process = cmdoutput["command"]["ps"]
        except (FileNotFoundError, KeyError, json.JSONDecodeError) as e:
            self._log.info("Could not load process list {error!r}", error=e)
            self.process = None
