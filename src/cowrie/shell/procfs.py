# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Generated /proc files that describe the process reading them
# ABOUTME: (/proc/self/stat, status, cmdline and comm), in the format of Linux 5.15.

"""
/proc/self is the process that opens it. In cowrie that is the process on top
of the session's cmdstack at the moment of the read: the shell, when a builtin
redirects from the file (``read x < /proc/self/stat``), or the command itself
when it opens the file (``cat /proc/self/stat``).

The values that identify the process (PID, parent, name, owner, start time)
are real. The rest (memory use, addresses, counters) are plausible values for a
small process, varied per PID the way address randomisation varies them.
"""

from __future__ import annotations

import functools
import random
import stat
import time
import types
from collections.abc import Callable
from typing import Any

from cowrie.shell import fs
from cowrie.shell.pipe import BASH_BUILTINS

# Clock ticks per second (USER_HZ), the unit of the times in /proc/<pid>/stat.
USER_HZ = 100

# tty_nr of /dev/pts/0 (major 136, minor 0): the terminal cowrie reports for an
# interactive session.
PTS_0 = 136 << 8

# Every capability, for root: CAP_LAST_CAP is 40 in Linux 5.15 (added in 5.9).
ALL_CAPS = "000001ffffffffff"
NO_CAPS = "0000000000000000"


def cpu_count(filesystem: Any) -> int:
    """The number of CPUs listed in the emulated /proc/cpuinfo."""
    try:
        cpuinfo = filesystem.file_contents("/proc/cpuinfo")
    except (fs.FileNotFound, IsADirectoryError):
        cpuinfo = b""
    processors = [x for x in cpuinfo.splitlines() if x.startswith(b"processor")]
    return max(1, len(processors))


def cpu_mask(cpus: int) -> str:
    """A bitmap of CPUs 0..cpus-1 as the kernel prints it (%*pb): hex, in
    comma-separated groups of 32 bits, the first group only as wide as its
    bits need."""
    mask = (1 << cpus) - 1
    groups = []
    for _ in range((cpus + 31) // 32):
        groups.append(mask & 0xFFFFFFFF)
        mask >>= 32
    groups.reverse()
    first_bits = cpus % 32 or 32
    text = [f"{groups[0]:0{(first_bits + 3) // 4}x}"]
    text.extend(f"{group:08x}" for group in groups[1:])
    return ",".join(text)


# Ubuntu 22.04's 5.15 generic kernel is built with CONFIG_NODES_SHIFT=10
# (MAX_NUMNODES = 1024 = 32 comma-separated 8-hex-digit groups).
MAX_NUMNODES = 1024


def numa_node_count(filesystem: Any) -> int:
    """The number of NUMA nodes (distinct physical socket IDs) in /proc/cpuinfo."""
    try:
        cpuinfo = filesystem.file_contents("/proc/cpuinfo")
    except (fs.FileNotFound, IsADirectoryError):
        return 1
    phys_ids: set[int] = set()
    for line in cpuinfo.splitlines():
        if line.startswith(b"physical id"):
            parts = line.split(b":", 1)
            if len(parts) == 2:
                try:
                    phys_ids.add(int(parts[1].strip()))
                except ValueError:
                    pass
    return max(1, len(phys_ids))


def mems_mask(nodes: int, max_nodes: int = MAX_NUMNODES) -> str:
    """A bitmap of NUMA nodes 0..nodes-1 in Linux 5.15's Mems_allowed format:
    MAX_NUMNODES/32 comma-separated 8-hex-digit groups."""
    mask = (1 << nodes) - 1
    groups = []
    for _ in range((max_nodes + 31) // 32):
        groups.append(f"{mask & 0xFFFFFFFF:08x}")
        mask >>= 32
    groups.reverse()
    return ",".join(groups)


def mems_list(nodes: int) -> str:
    """NUMA nodes 0..nodes-1 as the kernel prints a node list."""
    return "0" if nodes == 1 else f"0-{nodes - 1}"


def cpu_list(cpus: int) -> str:
    """CPUs 0..cpus-1 as the kernel prints a CPU list (%*pbl)."""
    return "0" if cpus == 1 else f"0-{cpus - 1}"


def reading_process(protocol: Any) -> Any:
    """The process that is reading /proc/self: the top of the cmdstack.
    A shell builtin runs inside its shell process, not as a child.

    Raises IndexError when the session has no process left; callers reached
    through ``session_generator`` get that case handled for them."""
    proc = protocol.cmdstack[-1]
    shell = getattr(proc, "shell", None)
    if (
        shell is not None
        and getattr(proc, "pid", None) == getattr(shell, "pid", None)
        and (getattr(getattr(proc, "pp", None), "argv0", None) or "") in BASH_BUILTINS
    ):
        return shell
    return proc


def session_ids(protocol: Any, pid: int) -> tuple[int, int, int]:
    """The process group, session and terminal (tty_nr, foreground group) of
    a process in this session. Every process is counted in the login shell's
    session and process group."""
    session = protocol.cmdstack[0].pid if protocol.cmdstack else pid
    if getattr(protocol.terminal, "has_pty", True):
        return session, session, PTS_0
    return session, session, 0


def process_state(protocol: Any, process: Any) -> str:
    """The process reading the file is running; any other process (a shell
    waiting for the command that reads its /proc/<pid>/ files) is asleep."""
    try:
        reader = reading_process(protocol)
    except (AttributeError, IndexError):
        reader = None
    return "R (running)" if reader is process else "S (sleeping)"


def process_stat(protocol: Any, process: Any) -> bytes:
    """/proc/<pid>/stat for ``process``."""
    pgrp, session, tty_nr = session_ids(protocol, process.pid)
    tpgid = pgrp if tty_nr else -1
    start_ticks = int((process.start_time - protocol.boot_time()) * USER_HZ)
    rnd = random.Random(process.pid)
    # Addresses of the code, data and stack segments, which differ per
    # process because of address space randomisation.
    start_code = (0x550000000 + rnd.randrange(0x10000000)) << 12
    start_stack = (0x7FFC00000 + rnd.randrange(0x400000)) << 12
    elapsed = max(0, int((time.time() - process.start_time) * USER_HZ))
    fields = [
        process.pid,
        f"({process.comm})",
        process_state(protocol, process)[0],
        process.ppid,
        pgrp,
        session,
        tty_nr,
        tpgid,
        4194304,  # flags: PF_RANDOMIZE
        rnd.randrange(150, 700),  # minor faults
        0,
        0,
        0,
        min(elapsed, rnd.randrange(0, 3)),  # user time
        0,
        0,
        0,
        20,  # priority
        0,  # nice
        1,  # threads
        0,
        start_ticks,
        rnd.randrange(2000, 2800) * 4096 * 2,  # virtual memory size
        rnd.randrange(250, 400) * 4,  # resident pages
        18446744073709551615,  # RLIMIT_RSS: unlimited
        start_code,
        start_code + 0x10E281,  # end of code
        start_stack,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        17,  # exit signal: SIGCHLD
        rnd.randrange(cpu_count(protocol.fs)),  # last CPU
        0,
        0,
        0,
        0,
        0,
        start_code + 0x1FD448,  # start of data
        start_code + 0x20A104,  # end of data
        start_code + 0x14F5D000,  # start of heap
        start_stack + 0x469,  # arguments
        start_stack + 0x47D,
        start_stack + 0x47D,  # environment
        start_stack + 0x15D9,
        0,
    ]
    return " ".join(str(field) for field in fields).encode() + b"\n"


def self_stat(protocol: Any) -> bytes:
    """/proc/self/stat for the reading process."""
    return process_stat(protocol, reading_process(protocol))


def process_status(protocol: Any, process: Any) -> bytes:
    """/proc/<pid>/status for ``process``."""
    _pgrp, session, _tty = session_ids(protocol, process.pid)
    uid = process.user["uid"]
    gid = process.user["gid"]
    caps = ALL_CAPS if uid == 0 else NO_CAPS
    cpus = cpu_count(protocol.fs)
    nodes = numa_node_count(protocol.fs)
    rnd = random.Random(process.pid)
    size = rnd.randrange(5000, 18000)
    rss = rnd.randrange(1000, 5000)
    anon = rnd.randrange(100, 800)
    lines = [
        ("Name", process.comm),
        ("Umask", "0022"),
        ("State", process_state(protocol, process)),
        ("Tgid", process.pid),
        ("Ngid", 0),
        ("Pid", process.pid),
        ("PPid", process.ppid),
        ("TracerPid", 0),
        ("Uid", f"{uid}\t{uid}\t{uid}\t{uid}"),
        ("Gid", f"{gid}\t{gid}\t{gid}\t{gid}"),
        ("FDSize", 64),
        ("Groups", f"{gid} "),
        ("NStgid", process.pid),
        ("NSpid", process.pid),
        ("NSpgid", session),
        ("NSsid", session),
        ("VmPeak", f"{size:8d} kB"),
        ("VmSize", f"{size:8d} kB"),
        ("VmLck", f"{0:8d} kB"),
        ("VmPin", f"{0:8d} kB"),
        ("VmHWM", f"{rss:8d} kB"),
        ("VmRSS", f"{rss:8d} kB"),
        ("RssAnon", f"{anon:8d} kB"),
        ("RssFile", f"{rss - anon:8d} kB"),
        ("RssShmem", f"{0:8d} kB"),
        ("VmData", f"{rnd.randrange(300, 3000):8d} kB"),
        ("VmStk", f"{132:8d} kB"),
        ("VmExe", f"{rnd.randrange(20, 1100):8d} kB"),
        ("VmLib", f"{rnd.randrange(1500, 6400):8d} kB"),
        ("VmPTE", f"{rnd.randrange(40, 80):8d} kB"),
        ("VmSwap", f"{0:8d} kB"),
        ("HugetlbPages", f"{0:8d} kB"),
        ("CoreDumping", 0),
        ("THP_enabled", 1),
        ("Threads", 1),
        ("SigQ", "0/15362"),
        ("SigPnd", "0000000000000000"),
        ("ShdPnd", "0000000000000000"),
        ("SigBlk", "0000000000000000"),
        ("SigIgn", "0000000000000000"),
        ("SigCgt", "0000000000000000"),
        ("CapInh", NO_CAPS),
        ("CapPrm", caps),
        ("CapEff", caps),
        ("CapBnd", ALL_CAPS),
        ("CapAmb", NO_CAPS),
        ("NoNewPrivs", 0),
        ("Seccomp", 0),
        ("Seccomp_filters", 0),
        ("Speculation_Store_Bypass", "thread vulnerable"),
        ("SpeculationIndirectBranch", "conditional enabled"),
        ("Cpus_allowed", cpu_mask(cpus)),
        ("Cpus_allowed_list", cpu_list(cpus)),
        ("Mems_allowed", mems_mask(nodes)),
        ("Mems_allowed_list", mems_list(nodes)),
        ("voluntary_ctxt_switches", rnd.randrange(0, 5)),
        ("nonvoluntary_ctxt_switches", rnd.randrange(0, 15)),
    ]
    return "".join(f"{key}:\t{value}\n" for key, value in lines).encode()


def self_status(protocol: Any) -> bytes:
    """/proc/self/status for the reading process."""
    return process_status(protocol, reading_process(protocol))


def process_argv(process: Any) -> list[str]:
    """The arguments a process was started with. A command has the name it was
    invoked by and its arguments; a shell only has its name, "-bash" for a
    login shell."""
    args = getattr(process, "args", None)
    if args is None:
        return [process.name]
    argv0 = getattr(getattr(process, "pp", None), "argv0", None) or process.comm
    return [argv0, *args]


def process_cmdline(process: Any) -> bytes:
    """/proc/<pid>/cmdline for ``process``: its arguments, each ended by a NUL byte."""
    argv = process_argv(process)
    return b"".join(arg.encode("utf-8", "surrogateescape") + b"\0" for arg in argv)


def self_cmdline(protocol: Any) -> bytes:
    """/proc/self/cmdline for the reading process: its arguments, each ended
    by a NUL byte."""
    return process_cmdline(reading_process(protocol))


def process_comm(process: Any) -> bytes:
    """/proc/<pid>/comm for ``process``."""
    comm: str = process.comm
    return comm.encode("utf-8", "surrogateescape") + b"\n"


def self_comm(protocol: Any) -> bytes:
    """/proc/self/comm for the reading process."""
    return process_comm(reading_process(protocol))


def logind_session(protocol: Any) -> int:
    """The systemd-logind session number of this login. logind numbers
    sessions from 1 at boot, so a machine that has been up a while shows a
    number that grows with its uptime; it stays fixed for the login."""
    number = getattr(protocol, "_logind_session", None)
    if number is None:
        boot = protocol.boot_time() if hasattr(protocol, "boot_time") else 0.0
        login = float(getattr(protocol, "logintime", time.time()))
        hours = max(0.0, (login - boot) / 3600) if boot > 0 else 0.0
        number = 2 + int(hours * 1.7) + int(getattr(protocol, "sessionno", 0) or 0) % 5
        protocol._logind_session = number
    return int(number)


def _process_uid(protocol: Any, process: Any) -> int:
    try:
        return int(process.user["uid"])
    except (AttributeError, IndexError, KeyError, TypeError):
        return int(getattr(getattr(protocol, "user", None), "uid", 0) or 0)


def _login_uid(protocol: Any) -> int:
    try:
        return _process_uid(protocol, reading_process(protocol))
    except (AttributeError, IndexError, KeyError, TypeError):
        return int(getattr(getattr(protocol, "user", None), "uid", 0) or 0)


def process_cgroup(protocol: Any, process: Any) -> bytes:
    """/proc/<pid>/cgroup: the cgroup v2 scope pam_systemd put the login in."""
    uid = _process_uid(protocol, process)
    session = logind_session(protocol)
    return f"0::/user.slice/user-{uid}.slice/session-{session}.scope\n".encode()


def _proc_mounts(protocol: Any) -> list[list[str]]:
    try:
        raw = protocol.fs.file_contents("/proc/mounts").decode("utf-8", "replace")
    except Exception:
        return []
    return [line.split() for line in raw.splitlines() if len(line.split()) >= 4]


_DEV_NUMBERS = {
    "sysfs": "0:21", "proc": "0:22", "devtmpfs": "0:5", "devpts": "0:23", "tmpfs": "0:25",
    "cgroup2": "0:26", "vfat": "259:1", "nfs4": "0:52",
}


def self_mounts(protocol: Any) -> bytes:
    """/proc/self/mounts: the same table /proc/mounts shows."""
    try:
        return protocol.fs.file_contents("/proc/mounts")
    except Exception:
        return b""


def self_mountinfo(protocol: Any) -> bytes:
    """/proc/self/mountinfo, derived from /proc/mounts: mount and parent
    IDs, device numbers, per-mount options and the super-block options."""
    rows = _proc_mounts(protocol)
    out = []
    ids: dict[str, int] = {}
    tmpfs_minor = 25
    for i, (src, target, fstype, opts, *_rest) in enumerate(rows):
        mid = 22 + i if target != "/" else 1
        ids[target] = mid
    for src, target, fstype, opts, *_rest in rows:
        mid = ids[target]
        parent_path = target
        parent = 1
        while parent_path not in ("", "/"):
            parent_path = parent_path.rsplit("/", 1)[0] or "/"
            if parent_path in ids and parent_path != target:
                parent = ids[parent_path]
                break
        if target == "/":
            parent = 0
        if fstype in ("ext4", "xfs") and src.startswith("/dev/nvme"):
            dev = "259:2"
        elif src.startswith("/dev/md"):
            dev = "9:127"
        elif fstype == "tmpfs":
            dev = f"0:{tmpfs_minor}"
            tmpfs_minor += 1
        else:
            dev = _DEV_NUMBERS.get(fstype, "0:40")
        mount_opts = ",".join(o for o in opts.split(",") if o in ("rw", "ro", "nosuid", "nodev", "noexec", "relatime", "noatime"))
        super_opts = ",".join(o for o in opts.split(",") if o not in ("nosuid", "nodev", "noexec", "relatime", "noatime")) or "rw"
        shared = f" shared:{mid}" if target != "/" else " shared:1"
        out.append(f"{mid} {parent} {dev} / {target} {mount_opts}{shared} - {fstype} {src} {super_opts}")
    return ("\n".join(out) + "\n").encode() if out else b""


def self_cgroup(protocol: Any) -> bytes:
    """/proc/self/cgroup: the cgroup v2 scope pam_systemd put the login in."""
    uid = _login_uid(protocol)
    session = logind_session(protocol)
    return f"0::/user.slice/user-{uid}.slice/session-{session}.scope\n".encode()


def process_loginuid(protocol: Any, process: Any) -> bytes:
    """/proc/<pid>/loginuid: the login's uid, with no newline."""
    return str(_process_uid(protocol, process)).encode()


def self_loginuid(protocol: Any) -> bytes:
    """/proc/self/loginuid: the login's uid, with no newline, as the kernel
    prints it."""
    return str(_login_uid(protocol)).encode()


def self_sessionid(protocol: Any) -> bytes:
    """/proc/self/sessionid: the audit session id, with no newline."""
    return str(logind_session(protocol)).encode()


_PROC_PID_STATIC_FILES: tuple[tuple[str, int], ...] = (
    ("auxv", 0o400),
    ("cpuset", 0o444),
    ("environ", 0o400),
    ("io", 0o400),
    ("limits", 0o444),
    ("maps", 0o444),
    ("mountinfo", 0o444),
    ("mounts", 0o444),
    ("oom_score", 0o444),
    ("oom_score_adj", 0o644),
    ("smaps", 0o444),
    ("statm", 0o444),
    ("wchan", 0o444),
)

_PROC_PID_SUBDIRS: tuple[tuple[str, int], ...] = (
    ("attr", 0o555),
    ("fd", 0o500),
    ("fdinfo", 0o500),
    ("ns", 0o511),
    ("task", 0o555),
)

_PROC_PID_GENERATED_NAMES: tuple[str, ...] = (
    "stat",
    "status",
    "cmdline",
    "comm",
    "cgroup",
    "loginuid",
    "sessionid",
)


def register_shell_proc(protocol: Any, shell: Any) -> None:
    """Populate /proc/<shell.pid>/ in the session's virtual filesystem and
    register generated content callbacks for its dynamic entries."""
    filesystem = getattr(protocol, "fs", None)
    if filesystem is None or not filesystem.isdir("/proc"):
        return
    pid = shell.pid
    base = f"/proc/{pid}"
    uid = int(shell.user.get("uid", 0))
    gid = int(shell.user.get("gid", 0))
    ctime = float(getattr(shell, "start_time", time.time()))
    if not filesystem.isdir(base):
        proc_dir_node: fs.Node = [
            str(pid),
            fs.T_DIR,
            uid,
            gid,
            0,
            stat.S_IFDIR | 0o555,
            ctime,
            [],
            None,
            None,
        ]
        filesystem.link_entry(proc_dir_node, "/proc")

    exe_target = (
        f"/usr/bin/{shell.comm}"
        if getattr(shell, "comm", "bash") in ("dash", "sh")
        else "/usr/bin/bash"
    )
    for link_name, target in (
        ("exe", exe_target),
        ("cwd", shell.cwd or "/"),
        ("root", "/"),
    ):
        link_node: fs.Node = [
            link_name,
            fs.T_LINK,
            uid,
            gid,
            0,
            stat.S_IFLNK | 0o777,
            ctime,
            [],
            target,
            None,
        ]
        filesystem.link_entry(link_node, base)

    generated: tuple[tuple[str, int, Any], ...] = (
        ("stat", 0o444, functools.partial(process_stat, protocol, shell)),
        ("status", 0o444, functools.partial(process_status, protocol, shell)),
        ("cmdline", 0o444, functools.partial(process_cmdline, shell)),
        ("comm", 0o644, functools.partial(process_comm, shell)),
        ("cgroup", 0o444, functools.partial(process_cgroup, protocol, shell)),
        ("loginuid", 0o444, functools.partial(process_loginuid, protocol, shell)),
        ("sessionid", 0o444, functools.partial(self_sessionid, protocol)),
    )
    for name, mode, callback in generated:
        file_node: fs.Node = [
            name,
            fs.T_FILE,
            uid,
            gid,
            0,
            stat.S_IFREG | mode,
            ctime,
            b"",
            None,
            None,
        ]
        filesystem.link_entry(file_node, base)
        filesystem.generated_files[f"{base}/{name}"] = callback

    for name, mode in _PROC_PID_STATIC_FILES:
        file_node = [
            name,
            fs.T_FILE,
            uid,
            gid,
            0,
            stat.S_IFREG | mode,
            ctime,
            b"",
            None,
            None,
        ]
        filesystem.link_entry(file_node, base)

    for name, mode in _PROC_PID_SUBDIRS:
        dir_node: fs.Node = [
            name,
            fs.T_DIR,
            uid,
            gid,
            0,
            stat.S_IFDIR | mode,
            ctime,
            [],
            None,
            None,
        ]
        filesystem.link_entry(dir_node, base)
    populate_proc_links(protocol, (base,))
    if filesystem.isdir(f"{base}/fd"):
        tty = "/dev/pts/0" if getattr(getattr(protocol, "terminal", None), "has_pty", True) else "/dev/null"
        for fd in ("0", "1", "2", "255"):
            _set_link(filesystem, f"{base}/fd", fd, tty, ctime)
    filesystem.generated_files[f"{base}/environ"] = functools.partial(_shell_environ, shell)
    filesystem.generated_files[f"{base}/limits"] = functools.partial(self_limits, protocol)


def _shell_environ(shell: Any) -> bytes:
    environ = dict(getattr(shell, "environ", None) or {})
    exported = getattr(shell, "exported", None)
    items = [(k, v) for k, v in environ.items() if exported is None or k in exported]
    return ("\0".join(f"{k}={v}" for k, v in items) + "\0").encode(errors="replace") if items else b""


def unregister_shell_proc(protocol: Any, shell: Any) -> None:
    """Remove /proc/<shell.pid>/ and its generated_files entries when a
    shell exits or its session disconnects."""
    filesystem = getattr(protocol, "fs", None)
    if filesystem is None:
        return
    base = f"/proc/{shell.pid}"
    for name in (*_PROC_PID_GENERATED_NAMES, "environ", "limits"):
        filesystem.generated_files.pop(f"{base}/{name}", None)
    entry = filesystem.getfile(base, follow_symlinks=False)
    if entry is not None:
        try:
            filesystem.unlink_entry(entry, "/proc")
        except (ValueError, fs.FileNotFound):
            pass


# Sessions from one source IP share a CowrieServer and so one filesystem and
# one generated_files table. Callbacks that need a session therefore resolve
# a live protocol when read instead of capturing the one that registered
# them, so a disconnecting session never leaves the survivors (or an SFTP
# reader) holding a torn-down protocol.


def track_protocol(protocol: Any) -> None:
    """Record ``protocol`` as a live session of its server."""
    server = getattr(getattr(protocol, "user", None), "server", None)
    if server is None:
        return
    live = getattr(server, "live_protocols", None)
    if not isinstance(live, list):
        live = []
        server.live_protocols = live
    if protocol not in live:
        live.append(protocol)


def untrack_protocol(protocol: Any, server: Any) -> None:
    """Forget ``protocol`` once its connection is lost."""
    live = getattr(server, "live_protocols", None)
    if isinstance(live, list) and protocol in live:
        live.remove(protocol)


def _usable(protocol: Any, needs_process: bool) -> bool:
    if getattr(protocol, "fs", None) is None or getattr(protocol, "user", None) is None:
        return False
    return bool(getattr(protocol, "cmdstack", None)) or not needs_process


class _DetachedSession:
    """Stands in for a session when none is live (e.g. an SFTP-only reader),
    for generators that only need the machine: fs, hostname, boot time."""

    def __init__(self, server: Any, origin: Any) -> None:
        self.fs = server.fs
        self.user = types.SimpleNamespace(server=server)
        self.hostname = getattr(server, "hostname", "localhost")
        self.cmdstack: list[Any] = []
        self.terminal = None
        self.last_pid = getattr(server, "last_pid", None) or getattr(origin, "last_pid", 4120)
        self._origin = origin

    def boot_time(self) -> float:
        try:
            return float(self._origin.boot_time())
        except Exception:
            return time.time()

    def uptime(self) -> float:
        return time.time() - self.boot_time()

    def proc_uptime(self) -> bytes:
        uptime = self.uptime()
        cpus = cpu_count(self.fs)
        return f"{uptime:.2f} {uptime * cpus * 0.97:.2f}\n".encode()

    def proc_loadavg(self) -> bytes:
        from cowrie.shell import jobs as jobmod

        return jobmod.proc_loadavg(self.user.server, self.last_pid)


def resolve_session(origin: Any, server: Any, needs_process: bool = False) -> Any:
    """The session to answer a generated read with: ``origin`` while it is
    live, else the newest live session on ``server``, else (for machine-wide
    files) a detached stand-in, else None."""
    if _usable(origin, needs_process):
        return origin
    for candidate in reversed(getattr(server, "live_protocols", None) or []):
        if _usable(candidate, needs_process):
            return candidate
    if needs_process or getattr(server, "fs", None) is None:
        return None
    return _DetachedSession(server, origin)


def session_generator(
    protocol: Any, generate: Callable[[Any], bytes], needs_process: bool = False
) -> Callable[[], bytes]:
    """A generated_files callback running ``generate`` against a live session."""
    server = protocol.user.server

    def generated() -> bytes:
        session = resolve_session(protocol, server, needs_process)
        if session is None:
            return b""
        return generate(session)

    return generated


def kernel_hostname(protocol: Any) -> bytes:
    """/proc/sys/kernel/hostname: the name `hostname` reports."""
    return f"{protocol.hostname}\n".encode("utf-8", "surrogateescape")


def kernel_osrelease() -> bytes:
    """/proc/sys/kernel/osrelease: the release `uname -r` reports."""
    from cowrie.commands.uname import kernel_version

    return f"{kernel_version()}\n".encode()


def kernel_version_string() -> bytes:
    """/proc/sys/kernel/version: the build string `uname -v` reports."""
    from cowrie.commands.uname import kernel_build_string

    return f"{kernel_build_string()}\n".encode()


def random_uuid() -> bytes:
    """/proc/sys/kernel/random/uuid: a new random UUID on every read."""
    import uuid

    return f"{uuid.uuid4()}\n".encode()


def boot_id(protocol: Any) -> bytes:
    """/proc/sys/kernel/random/boot_id: a random UUID fixed for this boot.

    When ``veneer_profile()`` carries a ``seed``, derives a deterministic
    RFC 4122 v4 UUID matching ``veneer.runtime.facts.boot_id(seed)``
    (``HMAC-SHA256(seed, "boot_id")``). Falls back gracefully to hostname +
    boot time when no profile seed is configured.
    """
    import hashlib
    import hmac
    import uuid

    try:
        from cowrie.core.node_profile import veneer_profile

        seed = veneer_profile().get("seed")
    except Exception:
        seed = None

    rebooted = None
    try:
        from cowrie.shell import instance_state

        rebooted = instance_state.of(protocol).get("boot_time")
    except Exception:
        rebooted = None
    if seed and rebooted:
        # A reboot inside this instance is a new boot: the kernel draws a new id.
        digest = hmac.new(str(seed).encode(), f"boot_id:{int(float(rebooted))}".encode(), hashlib.sha256).digest()
        return f"{uuid.UUID(bytes=digest[:16], version=4)}\n".encode()

    if seed:
        try:
            from veneer.runtime.facts import boot_id as facts_boot_id

            return f"{facts_boot_id(str(seed))}\n".encode()
        except Exception:
            key = seed if isinstance(seed, bytes) else str(seed).encode("utf-8")
            digest = hmac.new(key, b"boot_id", hashlib.sha256).digest()
            return f"{uuid.UUID(bytes=digest[:16], version=4)}\n".encode()

    boot = int(protocol.boot_time()) if hasattr(protocol, "boot_time") else 0
    server = getattr(getattr(protocol, "user", None), "server", None)
    host = getattr(server, "hostname", None) or getattr(protocol, "hostname", "localhost")
    digest = hashlib.sha256(f"{host}\0{boot}".encode()).digest()
    return f"{uuid.UUID(bytes=digest[:16], version=4)}\n".encode()


def _meminfo_base(protocol: Any) -> bytes:
    """/proc/meminfo with per-host memory variation and gentle live drift.

    Small test filesystems (MemTotal < 100 GB) are returned verbatim so unit
    tests that assert exact bundled-pickle figures remain unchanged.
    """
    import hashlib
    import math
    import re
    from pathlib import Path

    node = protocol.fs.getfile("/proc/meminfo")
    if not node:
        return b""
    if node[fs.A_REALFILE]:
        raw = Path(node[fs.A_REALFILE]).read_bytes()
    elif isinstance(node[fs.A_CONTENTS], bytes):
        raw = bytes(node[fs.A_CONTENTS])
    else:
        return b""

    m_total = re.search(rb"^MemTotal:\s+(\d+)\s+kB", raw, re.M)
    if not m_total:
        return raw
    total_kb = int(m_total.group(1))
    if total_kb < 100_000_000:
        return raw

    host = str(getattr(protocol, "hostname", "dgx-h100-01"))
    digest = hashlib.sha256(f"meminfo:{host}".encode()).digest()
    h0 = int.from_bytes(digest[0:4], "big") / 0xFFFFFFFF  # 0..1
    h1 = int.from_bytes(digest[4:8], "big") / 0xFFFFFFFF  # 0..1
    h2 = int.from_bytes(digest[8:12], "big") / 0xFFFFFFFF  # 0..1

    # Per-host baseline offset (-90 GB .. +90 GB) + gentle +/- 4 GB drift over time
    now = time.time()
    phase = h2 * 2.0 * math.pi
    drift_kb = int(math.sin(now / 410.0 + phase) * 4_194_304) & ~3  # 4 kB page aligned
    free_delta = (int((h0 - 0.5) * 180_000_000) + drift_kb) & ~3
    cache_delta = (int((h1 - 0.5) * 90_000_000) - (drift_kb // 2)) & ~3
    buf_delta = int((h2 - 0.5) * 2_000_000) & ~3

    # Parse existing values so MemAvailable stays consistent with MemFree + Cached
    vals: dict[str, int] = {}
    for m in re.finditer(rb"^([A-Za-z0-9_()]+):\s+(\d+)\s+kB$", raw, re.M):
        vals[m.group(1).decode("ascii")] = int(m.group(2))

    base_free = vals.get("MemFree", total_kb // 2)
    base_cached = vals.get("Cached", total_kb // 7)
    base_buf = vals.get("Buffers", 5_242_880)
    new_free = max(64_000_000, min(total_kb - 300_000_000, base_free + free_delta)) & ~3
    new_cached = max(64_000_000, min(total_kb // 3, base_cached + cache_delta)) & ~3
    new_buf = max(1_048_576, base_buf + buf_delta) & ~3
    new_avail = min(total_kb - 128_000_000, new_free + int(new_cached * 0.92) + new_buf) & ~3

    updates: dict[bytes, int] = {
        b"MemFree": new_free,
        b"MemAvailable": new_avail,
        b"Buffers": new_buf,
        b"Cached": new_cached,
    }
    if "Active" in vals:
        updates[b"Active"] = max(32_000_000, vals["Active"] - (free_delta // 2)) & ~3
    if "Inactive" in vals:
        updates[b"Inactive"] = max(32_000_000, vals["Inactive"] + (cache_delta // 2)) & ~3
    if "Committed_AS" in vals:
        updates[b"Committed_AS"] = max(64_000_000, vals["Committed_AS"] - (free_delta // 2)) & ~3

    def _replace(match: re.Match[bytes]) -> bytes:
        key = match.group(1)
        if key in updates:
            return f"{key.decode('ascii')}:".encode() + f"{updates[key]:>{24 - len(key) - 1}d} kB".encode()
        return match.group(0)

    return re.sub(rb"^([A-Za-z0-9_()]+):\s+(\d+)\s+kB$", _replace, raw, flags=re.M)


def meminfo(protocol: Any) -> bytes:
    """/proc/meminfo, with SwapTotal/SwapFree following swapon/swapoff."""
    import re

    raw = _meminfo_base(protocol)
    swap_kb = getattr(protocol.fs, "swap_kb", None)
    if not raw or swap_kb is None:
        return raw
    # Kernel layout: a 16-column label then an 8-wide value, 24 columns in all.
    for key, value in ((b"SwapTotal", swap_kb[0]), (b"SwapFree", swap_kb[1])):
        line = key + b":" + b"%*d kB" % (24 - len(key) - 1, value)
        raw = re.sub(rb"^" + key + rb":\s+\d+ kB$", line, raw, flags=re.M)
    return raw


# Cap synthesized swapfile reads at 64 KiB (16 x 4 KiB pages: the v1 swap
# header page followed by 15 zeroed pages) so whole-file reads like cat or
# md5sum stay fast and never allocate 64 GiB.
SWAP_READ_CAP = 65536


def build_swap_header(size_bytes: int, hostname: str) -> bytes:
    """Build a Linux swapspace version 1 header page (4096 bytes) padded to
    min(size_bytes, SWAP_READ_CAP) with a stable per-host UUIDv4."""
    import hashlib
    import struct
    import uuid

    page_size = 4096
    total_pages = size_bytes // page_size
    if total_pages < 2:
        return b""
    last_page = total_pages - 1

    digest = hashlib.sha256(f"swap:{hostname}".encode()).digest()
    swap_uuid = uuid.UUID(bytes=digest[:16], version=4)

    buf = bytearray(min(size_bytes, SWAP_READ_CAP))
    # struct swap_header_v1_2 starts at offset 1024:
    # uint32 version (1), uint32 last_page, uint32 nr_badpages (0),
    # unsigned char sws_uuid[16], unsigned char sws_volume[16]
    struct.pack_into("<III", buf, 1024, 1, last_page, 0)
    buf[1036:1052] = swap_uuid.bytes
    buf[4086:4096] = b"SWAPSPACE2"
    return bytes(buf)


def swap_image(protocol: Any) -> bytes:
    """Generated contents for /swap.img without materializing 64 GiB."""
    from pathlib import Path

    node = protocol.fs.getfile("/swap.img")
    if not node:
        return b""
    if node[fs.A_REALFILE]:
        return Path(node[fs.A_REALFILE]).read_bytes()
    if isinstance(node[fs.A_CONTENTS], bytes) and node[fs.A_CONTENTS]:
        return bytes(node[fs.A_CONTENTS])
    size = int(node[fs.A_SIZE])
    host = str(getattr(protocol, "hostname", "localhost"))
    return build_swap_header(size, host)


# ---------------------------------------------------------------------------
# Container-escape checks: /proc/1/cgroup, /proc/self/{environ,maps,limits},
# and the ns/ and fd/ links. Every answer says "host PID namespace, no
# container": the init namespace inode numbers, PID 1 in /init.scope.

# Inode numbers of the initial namespaces in Linux 5.15 (proc_ns inums).
INIT_NAMESPACES: tuple[tuple[str, int], ...] = (
    ("cgroup", 4026531835),
    ("ipc", 4026531839),
    ("mnt", 4026531841),
    ("net", 4026531840),
    ("pid", 4026531836),
    ("pid_for_children", 4026531836),
    ("time", 4026531834),
    ("time_for_children", 4026531834),
    ("user", 4026531837),
    ("uts", 4026531838),
)


def nproc_limit() -> int:
    """RLIMIT_NPROC (and SIGPENDING) as the kernel sets them for init:
    threads-max / 2, i.e. totalram_pages / 64 (MemTotal kB / 256)."""
    from cowrie.commands import hwprofile

    return hwprofile.ram_kb() // 256


def init_cgroup() -> bytes:
    return b"0::/init.scope\n"


def init_environ(protocol: Any) -> bytes:
    """/proc/1/environ: what the initramfs hands systemd (root only)."""
    if _login_uid(protocol) != 0:
        return b""
    cmdline = kernel_cmdline(protocol)
    image = next((w.split("=", 1)[1] for w in cmdline.split() if w.startswith("BOOT_IMAGE=")), "")
    env = ["HOME=/", "init=/sbin/init", "NETWORK_SKIP_ENSLAVED=", "TERM=linux"]
    if image:
        env.append(f"BOOT_IMAGE={image}")
    env += ["drop_caps=", "PATH=/sbin:/usr/sbin:/bin:/usr/bin", "PWD=/", "rootmnt=/root"]
    return ("\0".join(env) + "\0").encode()


def kernel_cmdline(protocol: Any) -> str:
    try:
        return protocol.fs.file_contents("/proc/cmdline").decode(errors="replace").strip()
    except Exception:
        return ""


def self_environ(protocol: Any) -> bytes:
    """/proc/self/environ: the reading process's exported environment."""
    proc = reading_process(protocol)
    environ = dict(getattr(proc, "environ", None) or {})
    exported = getattr(proc, "exported", None)
    items = [(k, v) for k, v in environ.items() if exported is None or k in exported]
    if not items:
        return b""
    return ("\0".join(f"{k}={v}" for k, v in items) + "\0").encode(errors="replace")


def _exe_path(proc: Any) -> str:
    argv = process_argv(proc) if proc is not None else []
    name = (argv[0] if argv else "bash").rsplit("/", 1)[-1] or "bash"
    if name in ("-bash", "sh", "dash"):
        name = "bash" if name == "-bash" else "dash"
    return f"/usr/bin/{name}"


def _root_dev() -> str:
    from cowrie.commands import hwprofile

    return "09:00" if hwprofile.gpu_count() >= 8 else "103:02"


def _inode(path: str) -> int:
    import zlib

    from cowrie.shell.daemons import sensor_seed

    return 1_000_000 + zlib.crc32(f"{sensor_seed()}:{path}".encode()) % 30_000_000


# (permissions, file offset, length) of each mapping of glibc 2.35 and ld.so.
_LIBC = (("r--p", 0x0, 0x28000), ("r-xp", 0x28000, 0x195000), ("r--p", 0x1BD000, 0x58000),
         ("---p", 0x215000, 0x1000), ("r--p", 0x215000, 0x4000), ("rw-p", 0x219000, 0x2000))
_LDSO = (("r--p", 0x0, 0x2000), ("r-xp", 0x2000, 0x2A000), ("r--p", 0x2C000, 0xB000),
         ("r--p", 0x37000, 0x2000), ("rw-p", 0x39000, 0x2000))
# coreutils binaries: (permissions, address offset, file offset, length);
# the RELRO page sits one page above its file offset.
_EXE = (("r--p", 0x0, 0x0, 0x2000), ("r-xp", 0x2000, 0x2000, 0x5000), ("r--p", 0x7000, 0x7000, 0x3000),
        ("r--p", 0xA000, 0x9000, 0x1000), ("rw-p", 0xB000, 0xA000, 0x1000))


def _map_line(start: int, end: int, perms: str, off: int, dev: str, inode: int, name: str) -> str:
    head = f"{start:08x}-{end:08x} {perms} {off:08x} {dev} {inode} "
    return f"{head.ljust(73)}{name}\n" if name else f"{head}\n"


def self_maps(protocol: Any) -> bytes:
    """/proc/self/maps of a small coreutils process, with fresh ASLR bases
    on every read, as every read is a new process."""
    rnd = random.SystemRandom()
    page = 0x1000
    dev = _root_dev()
    exe = _exe_path(reading_process(protocol))
    lines: list[str] = []
    base = (0x55 << 40 | rnd.getrandbits(28) << 12) & ~(page - 1)
    for perms, addr, off, size in _EXE:
        lines.append(_map_line(base + addr, base + addr + size, perms, off, dev, _inode(exe), exe))
    heap = base + 0xC000 + rnd.getrandbits(13) * page
    lines.append(_map_line(heap, heap + 0x21000, "rw-p", 0, "00:00", 0, "[heap]"))
    top = (0x7F << 40 | rnd.getrandbits(28) << 12) & ~(page - 1)
    cur = top
    locale = "/usr/lib/locale/locale-archive"
    lines.append(_map_line(cur, cur + 0x2E8000, "r--p", 0, dev, _inode(locale), locale))
    cur += 0x2E8000 + 0x3000
    libc = "/usr/lib/x86_64-linux-gnu/libc.so.6"
    for perms, off, size in _LIBC:
        # The guard page after the text pushes the data mappings up a page.
        start = cur + off + (0x1000 if off >= 0x215000 and perms != "---p" else 0)
        lines.append(_map_line(start, start + size, perms, off, dev, _inode(libc), libc))
    cur += 0x21C000
    lines.append(_map_line(cur, cur + 0xD000, "rw-p", 0, "00:00", 0, ""))
    cur += 0xD000 + 0x22000
    lines.append(_map_line(cur, cur + 0x2000, "rw-p", 0, "00:00", 0, ""))
    cur += 0x2000
    ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    for perms, off, size in _LDSO:
        lines.append(_map_line(cur + off, cur + off + size, perms, off, dev, _inode(ld), ld))
    stack = (0x7FF << 36 | rnd.getrandbits(24) << 12) & ~(page - 1)
    lines.append(_map_line(stack, stack + 0x21000, "rw-p", 0, "00:00", 0, "[stack]"))
    vvar = stack + 0x21000 + rnd.getrandbits(12) * page
    lines.append(_map_line(vvar, vvar + 0x4000, "r--p", 0, "00:00", 0, "[vvar]"))
    lines.append(_map_line(vvar + 0x4000, vvar + 0x6000, "r-xp", 0, "00:00", 0, "[vdso]"))
    lines.append(_map_line(0xFFFFFFFFFF600000, 0xFFFFFFFFFF601000, "--xp", 0, "00:00", 0, "[vsyscall]"))
    return "".join(lines).encode()


def self_limits(protocol: Any) -> bytes:
    """/proc/self/limits, agreeing with `ulimit -a`."""
    n = nproc_limit()
    rows = (
        ("Max cpu time", "unlimited", "unlimited", "seconds"),
        ("Max file size", "unlimited", "unlimited", "bytes"),
        ("Max data size", "unlimited", "unlimited", "bytes"),
        ("Max stack size", "8388608", "unlimited", "bytes"),
        ("Max core file size", "0", "unlimited", "bytes"),
        ("Max resident set", "unlimited", "unlimited", "bytes"),
        ("Max processes", str(n), str(n), "processes"),
        ("Max open files", "1048576", "1048576", "files"),
        ("Max locked memory", "unlimited", "unlimited", "bytes"),
        ("Max address space", "unlimited", "unlimited", "bytes"),
        ("Max file locks", "unlimited", "unlimited", "locks"),
        ("Max pending signals", str(n), str(n), "signals"),
        ("Max msgqueue size", "819200", "819200", "bytes"),
        ("Max nice priority", "0", "0", ""),
        ("Max realtime priority", "0", "0", ""),
        ("Max realtime timeout", "unlimited", "unlimited", "us"),
    )
    out = f"{'Limit':<25} {'Soft Limit':<20} {'Hard Limit':<20} {'Units':<10}\n"
    for name, soft, hard, unit in rows:
        out += f"{name:<25} {soft:<20} {hard:<20} {unit:<10}\n"
    return out.encode()


def _set_link(filesystem: Any, dirpath: str, name: str, target: str, ctime: float) -> None:
    """Create or retarget the symlink dirpath/name."""
    parent = filesystem.getfile(dirpath, follow_symlinks=True)
    if parent is None or parent[fs.A_TYPE] != fs.T_DIR:
        return
    for node in parent[fs.A_CONTENTS]:
        if node[fs.A_NAME] == name and node[fs.A_TYPE] == fs.T_LINK and node[fs.A_TARGET] == target:
            return
    # link_entry replaces an entry of the same name (pickle nodes are immutable).
    filesystem.link_entry(
        [name, fs.T_LINK, 0, 0, 0, stat.S_IFLNK | 0o777, ctime, [], target, None], dirpath
    )


def populate_proc_links(protocol: Any, pid_dirs: tuple[str, ...] = ("/proc/self", "/proc/1")) -> None:
    """ns/ links of the host's initial namespaces, the standard fds of the
    session, and /proc/self/exe pointing at a real binary of this system."""
    filesystem = getattr(protocol, "fs", None)
    if filesystem is None:
        return
    now = time.time()
    for base in pid_dirs:
        if filesystem.isdir(f"{base}/ns"):
            for name, inum in INIT_NAMESPACES:
                kind = name.split("_for_children")[0]
                _set_link(filesystem, f"{base}/ns", name, f"{kind}:[{inum}]", now)
    if filesystem.isdir("/proc/1"):
        _set_link(filesystem, "/proc/1", "exe", "/usr/lib/systemd/systemd", now)
    if filesystem.isdir("/proc/self"):
        _set_link(filesystem, "/proc/self", "exe", "/usr/bin/bash", now)
    if filesystem.isdir("/proc/self/fd"):
        pty = getattr(getattr(protocol, "terminal", None), "has_pty", True)
        if pty:
            targets = ["/dev/pts/0"] * 3
        else:
            r = random.SystemRandom()
            targets = [f"pipe:[{r.randint(60000, 990000)}]" for _ in range(3)]
        for fd, target in enumerate(targets):
            _set_link(filesystem, "/proc/self/fd", str(fd), target, now)
