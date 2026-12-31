from __future__ import annotations

import posixpath
import re
import time
import zlib
from typing import TYPE_CHECKING, Any

from cowrie.shell import jobs as jobmod
from cowrie.shell import procfs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

# When this process started: the listed processes' CPU time grows from here.
_EPOCH = time.time()

_PER_CPU_THREADS = ("cpuhp/{n}", "idle_inject/{n}", "migration/{n}", "ksoftirqd/{n}", "kworker/{n}:0-events", "kworker/{n}:0H-events_highpri")
_KERNEL_THREADS = (
    "rcu_gp", "rcu_par_gp", "slub_flushwq", "netns", "mm_percpu_wq",
    "rcu_tasks_kthread", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread",
    "rcu_sched", "kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd",
    "oom_reaper", "writeback", "kcompactd0", "kcompactd1", "ksmd", "khugepaged",
    "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq", "ata_sff", "md",
    "edac-poller", "devfreq_wq", "watchdogd", "kswapd0", "kswapd1",
    "ecryptfs-kthread", "kthrotld", "acpi_thermal_pm", "nvme-wq",
    "nvme-reset-wq", "nvme-delete-wq", "mld", "ipv6_addrconf", "kstrp",
    "zswap-shrink", "charger_manager", "jbd2/md0-8", "ext4-rsv-conver",
    "nv_queue", "nv_open_q", "nvidia-modeset/kthread_q",
    "nvidia-modeset/deferred_close_kthread_q", "irq/123-nvidia", "UVM global queue",
    "UVM deferred release queue", "UVM Tools Event Queue", "ib-comp-wq",
    "ib-comp-unb-wq", "ib_mcast", "ib_nl_sa_wq", "mlx5_health0000:0c:00.0",
    "mlx5_fw_reset_events", "mlx5_events", "mlx5_page_allocator",
    "mlx5_cmd_0000:0c:00.0", "mlx5e", "nvme0n1-q", "raid10",
)


def _parse_time(text: str) -> int:
    """Seconds from ps's TIME ([DD-][HH:]MM:SS or MMM:SS)."""
    days = 0
    if "-" in text:
        d, text = text.split("-", 1)
        days = int(d) if d.isdigit() else 0
    parts = [int(p) if p.isdigit() else 0 for p in text.split(":")]
    seconds = 0
    for p in parts:
        seconds = seconds * 60 + p
    return days * 86400 + seconds


_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def _start_epoch(start: str, pid: int, boot: float, now: float) -> float:
    """When a listed process started, from its START column (HH:MM today,
    or MonDD) and the host's boot time. Processes that share a START came up
    together, in PID order: on the boot day just after boot, on another day
    at one time of that day (a service and the workers it spawned)."""
    offset = (pid % 4099) * 0.004
    after_boot = boot + offset
    lt = time.localtime(now)
    if re.fullmatch(r"\d\d:\d\d", start):
        hh, mm = (int(x) for x in start.split(":"))
        t = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1)) + 7 + offset
        return min(max(t, after_boot), now)
    m = re.fullmatch(r"([A-Z][a-z]{2})(\d\d)", start)
    if not m or m.group(1) not in _MONTHS:
        return after_boot
    mon, day = _MONTHS[m.group(1)], int(m.group(2))
    year = lt.tm_year if (mon, day) <= (lt.tm_mon, lt.tm_mday) else lt.tm_year - 1
    midnight = time.mktime((year, mon, day, 0, 0, 0, 0, 0, -1))
    if midnight <= boot < midnight + 86400:
        return after_boot
    return min(max(midnight + 3600 + zlib.crc32(start.encode()) % 72000 + offset, after_boot), now)


def _mem_total_kb(command: HoneyPotCommand) -> int:
    try:
        for line in command.fs.file_contents("/proc/meminfo").splitlines():
            if line.startswith(b"MemTotal:"):
                return int(line.split()[1])
    except Exception:
        pass
    from cowrie.commands import hwprofile

    if hwprofile.profile_active():
        return hwprofile.ram_kb()
    return 2113929216


_GPU_KTHREAD_PREFIXES = ("nv_", "nvidia", "irq/123-nvidia", "UVM ")
_IB_KTHREAD_PREFIXES = ("ib-", "ib_")


def _visible_kernel_threads() -> list[str]:
    """Global kernel threads, without NVIDIA / InfiniBand workers on hosts
    that have no such hardware."""
    from cowrie.commands import hwprofile

    names = list(_KERNEL_THREADS)
    if not hwprofile.gpus():
        names = [n for n in names if not n.startswith(_GPU_KTHREAD_PREFIXES)]
    if not hwprofile.ib_hca_count():
        names = [n for n in names if not n.startswith(_IB_KTHREAD_PREFIXES)]
    if hwprofile.profile_active() and hwprofile.gpu_count() < 8:
        names = [n for n in names if n not in ("raid10", "md", "jbd2/md0-8")]
    return names


def _kernel_threads(
    nproc: int, taken: set[int], start: str = "Nov02", boot: float | None = None
) -> list[dict[str, Any]]:
    """The kernel threads of an nproc-CPU host: a few per CPU, created at
    boot with low PIDs, plus the global ones. They share init's START."""
    names: list[str] = []
    for n in range(nproc):
        names.extend(t.format(n=n) for t in _PER_CPU_THREADS)
    names.extend(_visible_kernel_threads())
    names.extend(f"kworker/u{2 * nproc + 1}:{i}-events_unbound" for i in range(24))
    names.extend(f"kworker/{n}:1H-kblockd" for n in range(0, nproc, 3))
    rows = []
    pid = 3
    for name in names:
        while pid in taken:
            pid += 1
        busy = name.startswith(("ksoftirqd", "rcu_sched", "kworker/u"))
        rows.append(
            {
                "user": "root",
                "uid": 0,
                "pid": pid,
                "ppid": 2,
                "cpu": 0.0,
                "mem": 0.0,
                "vsz": 0,
                "rss": 0,
                "tty": "?",
                "stat": "I<" if name.endswith("_highpri") or name.endswith("-kblockd") else ("S" if busy or "/" in name else "I<"),
                "start": start,
                "started": (boot if boot is not None else time.time()) + 0.3 + pid * 0.002,
                "seconds": (pid * 7) % 90 if busy else 0,
                "comm": name[:15],
                "args": f"[{name}]",
            }
        )
        pid += 1
    return rows


_INTERPRETERS = re.compile(r"^(?:/usr)?/(?:s?bin)/(?:python[\d.]*|perl|sh|bash|dash)$")


def _comm_for(args: str) -> str:
    """The kernel's comm for a command line: a kernel thread's bracketed
    name; the script's name for an interpreter started from a #! line; and
    "systemd" for PID 1, which renames itself."""
    words = args.split()
    if not words:
        return ""
    if args.startswith("["):
        return args.strip("[]")[:15]
    if words[0] in ("/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd"):
        return "systemd"
    if _INTERPRETERS.match(words[0]) and len(words) > 1 and words[1].startswith("/"):
        return posixpath.basename(words[1])[:15]
    # sshd retitles itself ("sshd: /usr/sbin/sshd -D [listener] ...",
    # "sshd: root@pts/0"); its comm stays "sshd".
    return posixpath.basename(words[0]).rstrip(":")[:15]


def process_table(command: HoneyPotCommand) -> list[dict[str, Any]]:
    """Every process on the host as ps sees it, sorted by PID."""
    now = time.time()
    protocol = command.protocol
    server = protocol.user.server
    nproc = procfs.cpu_count(command.fs)
    mem_total = _mem_total_kb(command)
    has_pty = bool(getattr(protocol.terminal, "has_pty", True))
    tty = "pts/0" if has_pty else "?"
    user = str(command.user["username"])
    uid = int(command.user.get("uid", 0))
    try:
        boot = float(protocol.boot_time())
    except Exception:
        boot = now - 86400 * 7

    from cowrie.shell import instance_state

    rebooted = instance_state.boot_override(server) is not None and boot >= (
        instance_state.boot_override(server) or 0
    )
    rows: list[dict[str, Any]] = []
    # Parent links the flat process list implies: a containerd shim parents the
    # process listed right after it, and vLLM's TP workers are children of the
    # api_server that spawned them.
    shim_pid: int | None = None
    vllm_pid: int | None = None
    for p in server.process or []:
        args = str(p["COMMAND"])
        pid = int(p["PID"])
        cpu = float(p["CPU"])
        seconds = _parse_time(str(p["TIME"])) + cpu / 100 * (now - _EPOCH)
        if pid in (1, 2):
            ppid = 0
        elif args.startswith("["):
            ppid = 2
        elif args.startswith("VLLM::"):
            ppid = vllm_pid or 1
        elif shim_pid is not None:
            ppid = shim_pid
        else:
            ppid = 1
        shim_pid = pid if "containerd-shim" in args.split(" ", 1)[0] else None
        if "vllm.entrypoints" in args:
            vllm_pid = pid
        rows.append(
            {
                "user": str(p["USER"]),
                "uid": 0 if p["USER"] == "root" else 1000,
                "pid": pid,
                "ppid": ppid,
                "cpu": cpu,
                "mem": float(p["MEM"]),
                "vsz": int(p["VSZ"]),
                "rss": int(p["RSS"]),
                "tty": str(p["TTY"]),
                "stat": str(p["STAT"]),
                "start": str(p["START"]),
                "started": _start_epoch(str(p["START"]), pid, boot, now),
                "seconds": seconds,
                "_cpu": cpu,
                "comm": _comm_for(args),
                "args": args,
            }
        )
    if rebooted:
        # Everything in the persona's list came up with the reboot: services
        # in boot order, user workloads a little later.
        for r in rows:
            late = 0.0 if r["user"] == "root" or r["pid"] < 3000 else 60.0 + (r["pid"] % 97)
            r["started"] = min(boot + (r["pid"] % 4099) * 0.004 + late, now)
            r["start"] = jobmod.start_time(r["started"], now)
            r["seconds"] = r["_cpu"] / 100 * max(now - r["started"], 0)
    for r in rows:
        r.pop("_cpu", None)
    init_start = next((r["start"] for r in rows if r["pid"] == 1), None)
    if init_start is None and rows:
        init_start = min(rows, key=lambda r: r["pid"])["start"]
    # Kernel threads start with init: anchor them to its start, not to the
    # boot clock, so ps never shows a kernel thread older than PID 1.
    init_started = next((r["started"] for r in rows if r["pid"] == 1), boot)
    rows.extend(_kernel_threads(nproc, {r["pid"] for r in rows}, init_start or "Nov02", init_started))
    from cowrie.shell import gpuproc

    killed = gpuproc.killed(server)
    if killed:
        rows = [r for r in rows if r["pid"] not in killed]

    for job in jobmod.alive(server, now):
        st = jobmod.stats(job, nproc=nproc, mem_total_kb=mem_total, now=now)
        job_tty = str(job.get("tty", "?"))
        ppid = int(job.get("ppid", 1))
        if job.get("session") not in (None, id(protocol)):
            # The session that started it is gone: no terminal any more,
            # and init has adopted it.
            job_tty = "?"
            ppid = 1
        rows.append(
            {
                "user": str(job["user"]),
                "uid": uid if job["user"] == user else 0,
                "pid": int(job["pid"]),
                "ppid": ppid,
                "cpu": st["cpu"],
                "mem": st["mem"],
                "vsz": st["vsz"],
                "rss": st["rss"],
                "tty": job_tty,
                "stat": st["stat"],
                "start": jobmod.start_time(float(job["started"]), now),
                "started": float(job["started"]),
                "seconds": st["cpu_seconds"],
                "comm": str(job.get("comm") or posixpath.basename(str(job["cmd"]).split()[0]))[:15],
                "args": str(job["cmd"]),
                "job": job,
            }
        )

    # This session: sshd's privileged monitor and the user's sshd, the shell
    # (bash -c for an exec request, a login shell otherwise) and ps itself.
    login_pid = int(getattr(protocol, "login_pid", command.shell.pid - 2))
    logintime = float(getattr(protocol, "logintime", now))
    start = time.strftime("%H:%M", time.localtime(logintime))
    execcmd = getattr(protocol, "execcmd", None)
    session = [
        ("root", 0, login_pid, 1, 15480, 9820, "?", "Ss", f"sshd: {user} [priv]"),
        (user, uid, login_pid + 1, login_pid, 17112, 7344, "?", "S", f"sshd: {user}@{'pts/0' if has_pty else 'notty'}"),
    ]
    shell_pid = int(getattr(command.shell, "shell_pid", command.shell.pid))
    parent = shell_pid
    if execcmd is None:
        session.append((user, uid, shell_pid, login_pid + 1, 9940, 5120, tty, "Ss", "-bash"))
    elif any(ch in execcmd for ch in ";|&\n`") or "$(" in execcmd:
        session.append((user, uid, shell_pid, login_pid + 1, 8848, 3656, tty, "Ss", f"bash -c {execcmd}"))
    else:
        # bash -c with one simple command execs it: no shell process.
        parent = login_pid + 1
    me = " ".join([getattr(command.pp, "argv0", None) or "ps", *command.args])
    session.append((user, uid, command.pid, parent, 11420, 3480, tty, "R+" if has_pty else "R", me))
    for s_user, s_uid, pid, ppid, vsz, rss, s_tty, stat, args in session:
        started = now if pid == command.pid else logintime
        rows.append(
            {
                "user": s_user,
                "uid": s_uid,
                "pid": pid,
                "ppid": ppid,
                "cpu": 0.0,
                "mem": 0.0,
                "vsz": vsz,
                "rss": rss,
                "tty": s_tty,
                "stat": stat,
                "start": start,
                "started": min(started, now),
                "seconds": 0,
                "comm": posixpath.basename(args.split()[0].lstrip("-")) if not args.startswith("sshd") else "sshd",
                "args": args,
            }
        )
    rows.sort(key=lambda r: r["pid"])
    return rows


def _etime(seconds: float) -> str:
    """ps's ELAPSED: [[DD-]hh:]mm:ss."""
    total = max(0, int(seconds))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    text = f"{rest // 60:02d}:{rest % 60:02d}"
    if days:
        return f"{days}-{hours:02d}:{text}"
    return f"{hours:02d}:{text}" if hours else text


def _start_column(row: dict[str, Any]) -> str:
    """-o start: HH:MM:SS within a day, else Mon DD."""
    started = float(row.get("started", time.time()))
    if time.time() - started < 86400:
        return time.strftime("%H:%M:%S", time.localtime(started))
    return time.strftime("%b %d", time.localtime(started))


def _hms(seconds: float) -> str:
    total = int(seconds)
    days, rest = divmod(total, 86400)
    text = f"{rest // 3600:02d}:{rest % 3600 // 60:02d}:{rest % 60:02d}"
    return f"{days}-{text}" if days else text


_FIELDS: dict[str, tuple[str, int, bool, Callable[[dict[str, Any]], str]]] = {
    # name: (header, width, right-aligned, value)
    "pid": ("PID", 7, True, lambda r: str(r["pid"])),
    "ppid": ("PPID", 7, True, lambda r: str(r["ppid"])),
    "user": ("USER", 8, False, lambda r: r["user"] if len(r["user"]) <= 8 else r["user"][:7] + "+"),
    "uid": ("UID", 5, True, lambda r: str(r["uid"])),
    "comm": ("COMMAND", 15, False, lambda r: r["comm"]),
    "args": ("COMMAND", 27, False, lambda r: r["args"]),
    "pcpu": ("%CPU", 4, True, lambda r: f"{r['cpu']:.1f}"),
    "pmem": ("%MEM", 4, True, lambda r: f"{r['mem']:.1f}"),
    "rss": ("RSS", 5, True, lambda r: str(r["rss"])),
    "vsz": ("VSZ", 6, True, lambda r: str(r["vsz"])),
    "tty": ("TT", 8, False, lambda r: r["tty"]),
    "stat": ("STAT", 4, False, lambda r: r["stat"]),
    "time": ("TIME", 8, True, lambda r: _hms(r["seconds"])),
    "nlwp": ("NLWP", 4, True, lambda r: str(r.get("job", {}).get("threads", 1))),
    "etime": ("ELAPSED", 11, True, lambda r: _etime(time.time() - float(r.get("started", time.time())))),
    "etimes": ("ELAPSED", 7, True, lambda r: str(max(0, int(time.time() - float(r.get("started", time.time())))))),
    "lstart": ("STARTED", 24, False, lambda r: time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(float(r.get("started", time.time()))))),
    "start": ("STARTED", 8, True, _start_column),
    "stime": ("STIME", 5, False, lambda r: r["start"]),
    "start_time": ("START", 5, False, lambda r: r["start"]),
    "ni": ("NI", 3, True, lambda r: "-20" if r["stat"].startswith("I<") else "0"),
    "pri": ("PRI", 3, True, lambda r: "39" if r["stat"].startswith("I<") else "19"),
    "gid": ("GID", 5, True, lambda r: str(r["uid"])),
    "group": ("GROUP", 8, False, lambda r: r["user"] if len(r["user"]) <= 8 else r["user"][:7] + "+"),
    "f": ("F", 1, True, lambda r: "1" if r["args"].startswith("[") else ("4" if r["uid"] == 0 else "0")),
    "wchan": ("WCHAN", 6, False, lambda r: "-"),
}
# Real procps format specifiers this ps does not compute: they print a
# column of "-" under their own header, never an error.
_DASH_FIELDS = {
    "addr": "ADDR", "blocked": "BLOCKED", "bsdstart": "START", "bsdtime": "TIME",
    "c": "C", "caught": "CAUGHT", "cgname": "CGNAME", "cgroup": "CGROUP", "class": "CLS",
    "cls": "CLS", "cp": "CP", "drs": "DRS", "egid": "EGID", "egroup": "EGROUP",
    "eip": "EIP", "esp": "ESP", "fgid": "FGID", "fgroup": "FGROUP", "flag": "F",
    "flags": "F", "fuid": "FUID", "fuser": "FUSER", "ignored": "IGNORED", "ipcns": "IPCNS",
    "label": "LABEL", "lsession": "SESSION", "luid": "LUID", "lwp": "LWP", "maj_flt": "MAJFL",
    "min_flt": "MINFL", "mntns": "MNTNS", "netns": "NETNS", "nice": "NI", "nwchan": "WCHAN",
    "ouid": "OWNER", "pending": "PENDING", "pgid": "PGID", "pgrp": "PGRP", "pidns": "PIDNS",
    "policy": "POL", "psr": "PSR", "rgid": "RGID", "rgroup": "RGROUP", "rtprio": "RTPRIO",
    "ruid": "RUID", "ruser": "RUSER", "sched": "SCH", "seat": "SEAT", "sess": "SESS",
    "sgi_p": "P", "sgid": "SGID", "sgroup": "SGROUP", "sid": "SID", "sig": "PENDING",
    "sigcatch": "CAUGHT", "sigignore": "IGNORED", "sigmask": "BLOCKED", "size": "SIZE",
    "slice": "SLICE", "spid": "SPID", "stackp": "STACKP", "suid": "SUID", "supgid": "SUPGID",
    "supgrp": "SUPGRP", "suser": "SUSER", "svgid": "SVGID", "svuid": "SVUID", "sz": "SZ",
    "tid": "TID", "tpgid": "TPGID", "trs": "TRS", "tty": "TT", "unit": "UNIT", "userns": "USERNS",
    "utsns": "UTSNS", "uunit": "UUNIT", "vsize": "VSZ", "wchan": "WCHAN",
}
for _name, _title in _DASH_FIELDS.items():
    _FIELDS.setdefault(_name, (_title, max(len(_title), 1), True, lambda r: "-"))
_ALIASES = {
    "cmd": "args", "command": "args", "%cpu": "pcpu", "%mem": "pmem",
    "ucmd": "comm", "fname": "comm", "euid": "uid", "euser": "user", "uname": "user",
    "tname": "tty", "tt": "tty", "s": "stat", "thcount": "nlwp", "rssize": "rss",
    "vsize": "vsz", "cputime": "time",
}


class Command_ps(HoneyPotCommand):
    """procps-ng ps: BSD (aux, ax, ux) and standard (-e, -f, -ef) syntax,
    -o/--format, -p/--pid, -u/-U/--user, -C, --sort, --no-headers."""

    def call(self) -> None:
        args = list(self.args)
        bsd = ""
        std = ""
        out_fields: list[tuple[str, str | None]] = []
        pids: set[int] | None = None
        users: set[str] | None = None
        names: set[str] | None = None
        sort_key: str | None = None
        headers = True
        idx = 0
        while idx < len(args):
            a = args[idx]
            idx += 1

            def value() -> str:
                nonlocal idx
                if idx < len(args):
                    idx += 1
                    return args[idx - 1]
                return ""

            if a in ("-o", "o", "--format", "-O"):
                spec = value()
                self._parse_fields(spec, out_fields)
            elif a.startswith("--format="):
                self._parse_fields(a.split("=", 1)[1], out_fields)
            elif a.startswith("-o") and len(a) > 2:
                self._parse_fields(a[2:], out_fields)
            elif a in ("-p", "p", "--pid", "-q", "q"):
                pids = (pids or set()) | {int(x) for x in value().replace(",", " ").split() if x.isdigit()}
            elif a.startswith("--pid="):
                pids = (pids or set()) | {int(x) for x in a.split("=", 1)[1].split(",") if x.isdigit()}
            elif a in ("-u", "-U", "U", "--user", "-G", "-g"):
                users = (users or set()) | set(value().split(","))
            elif a.startswith("--user="):
                users = (users or set()) | set(a.split("=", 1)[1].split(","))
            elif a in ("-C",):
                names = (names or set()) | set(value().split(","))
            elif a.startswith("--sort"):
                sort_key = a.split("=", 1)[1] if "=" in a else value()
            elif a in ("--no-headers", "--no-heading", "--noheaders"):
                headers = False
            elif a in ("--forest", "--cols", "--columns", "--width", "-H", "--headers"):
                if a in ("--cols", "--columns", "--width"):
                    value()
            elif a.startswith("--"):
                continue
            elif a.startswith("-") or (not a.isdigit() and not bsd and set(a) <= set("auxwfehrcjlsvmSTo")):
                # An option cluster: a trailing o / p / u / U / C takes the
                # next argument ("-eo pid,comm", "axo pid,cmd").
                cluster = a[1:] if a.startswith("-") else a
                last = cluster[-1:] if cluster else ""
                takes = {"o": "o", "O": "o", "p": "p", "q": "p", "C": "C"}
                if a.startswith("-"):
                    takes.update({"u": "u", "U": "u", "G": "u", "g": "u"})
                if last in takes and idx < len(args):
                    cluster = cluster[:-1]
                    spec = value()
                    kind = takes[last]
                    if kind == "o":
                        self._parse_fields(spec, out_fields)
                    elif kind == "p":
                        pids = (pids or set()) | {int(x) for x in spec.replace(",", " ").split() if x.isdigit()}
                    elif kind == "u":
                        users = (users or set()) | set(spec.split(","))
                    else:
                        names = (names or set()) | set(spec.split(","))
                if a.startswith("-"):
                    std += cluster
                else:
                    bsd += cluster or "-"
            elif a.isdigit():
                pids = (pids or set()) | {int(a)}
            else:
                bsd += a

        if "h" in bsd and not std:
            headers = False
        rows = process_table(self)
        me_tty = "pts/0" if getattr(self.protocol.terminal, "has_pty", True) else "?"
        uname = str(self.user["username"])

        every = any(c in std for c in "eA") or ("a" in bsd and "x" in bsd)
        if pids is not None or users is not None or names is not None:
            selected = [
                r
                for r in rows
                if (pids is not None and r["pid"] in pids)
                or (users is not None and (r["user"] in users or str(r["uid"]) in users))
                or (names is not None and r["comm"] in names)
            ]
        elif every:
            selected = rows
        elif bsd and "x" in bsd:
            selected = [r for r in rows if r["user"] == uname]
        elif bsd and "a" in bsd:
            selected = [r for r in rows if r["tty"] != "?"]
        else:
            selected = [
                r for r in rows if r["user"] == uname and r["tty"] == me_tty
            ]
            if me_tty == "?":
                selected = [r for r in selected if r["pid"] >= self.shell.pid]

        if sort_key:
            key = sort_key.lstrip("+-")
            key = _ALIASES.get(key, key)
            field = {
                "pcpu": "cpu", "pmem": "mem", "time": "seconds",
                "start": "started", "start_time": "started", "lstart": "started",
                "etime": "started", "etimes": "started",
            }.get(key, key)
            descending = sort_key.startswith("-")
            if key in ("etime", "etimes"):
                # Longest elapsed first is earliest started first.
                descending = not descending
            if selected and all(field in r for r in selected):
                selected.sort(key=lambda r: r[field], reverse=descending)

        if out_fields:
            self._custom(selected, out_fields, headers)
        elif "u" in bsd:
            self._bsd_user(selected, headers)
        elif "f" in std or "F" in std:
            self._full(selected, headers)
        elif bsd:
            self._bsd_plain(selected, headers)
        else:
            self._plain(selected, headers)

    @staticmethod
    def _parse_fields(spec: str, out: list[tuple[str, str | None]]) -> None:
        for part in spec.replace(" ", ",").split(","):
            if not part:
                continue
            name, eq, header = part.partition("=")
            out.append((_ALIASES.get(name.lower(), name.lower()), header if eq else None))

    def _emit(self, line: str) -> None:
        # ps cuts BSD-style output at the terminal width; piped, it does not.
        if self.stdout_is_tty() and "w" not in "".join(self.args):
            try:
                width = int(self.protocol.user.windowSize[1])
            except (AttributeError, IndexError, TypeError, ValueError):
                width = 80
            line = line[:width]
        self.write(line + "\n")

    def _custom(self, rows: list[dict[str, Any]], fields: list[tuple[str, str | None]], headers: bool) -> None:
        known = [(f, h) for f, h in fields if f in _FIELDS]
        unknown = next((f for f, _ in fields if f not in _FIELDS), None)
        if unknown is not None or not known:
            self.errorWrite(f"error: unknown user-defined format specifier \"{unknown or ''}\"\n\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n")
            self.exit_code = 1
            return
        show_header = headers and any(h != "" for _, h in known)
        if show_header:
            cells = []
            for i, (f, h) in enumerate(known):
                title, width, right, _ = _FIELDS[f]
                title = title if h is None else h
                last = i == len(known) - 1
                cells.append(title.rjust(width) if right else (title if last else title.ljust(width)))
            self._emit(" ".join(cells))
        for r in rows:
            cells = []
            for i, (f, _h) in enumerate(known):
                _, width, right, getter = _FIELDS[f]
                text = getter(r)
                last = i == len(known) - 1
                cells.append(text.rjust(width) if right else (text if last else text.ljust(width)))
            self._emit(" ".join(cells))

    def _bsd_user(self, rows: list[dict[str, Any]], headers: bool) -> None:
        if headers:
            self._emit("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
        for r in rows:
            user = r["user"] if len(r["user"]) <= 8 else r["user"][:7] + "+"
            self._emit(
                f"{user:<8} {r['pid']:>7} {r['cpu']:>4.1f} {r['mem']:>4.1f} "
                f"{r['vsz']:>6} {r['rss']:>5} {r['tty']:<8} {r['stat']:<4} "
                f"{r['start']:<5} {jobmod.cpu_time(r['seconds']):>6} {r['args']}"
            )

    def _bsd_plain(self, rows: list[dict[str, Any]], headers: bool) -> None:
        if headers:
            self._emit("    PID TTY      STAT   TIME COMMAND")
        for r in rows:
            self._emit(f"{r['pid']:>7} {r['tty']:<8} {r['stat']:<4} {jobmod.cpu_time(r['seconds']):>6} {r['args']}")

    def _full(self, rows: list[dict[str, Any]], headers: bool) -> None:
        if headers:
            self._emit("UID          PID    PPID  C STIME TTY          TIME CMD")
        for r in rows:
            user = r["user"] if len(r["user"]) <= 8 else r["user"][:7] + "+"
            self._emit(
                f"{user:<8} {r['pid']:>7} {r['ppid']:>7} {min(int(r['cpu']), 99):>2} "
                f"{r['start']:<5} {r['tty']:<8} {_hms(r['seconds']):>8} {r['args']}"
            )

    def _plain(self, rows: list[dict[str, Any]], headers: bool) -> None:
        if headers:
            self._emit("    PID TTY          TIME CMD")
        for r in rows:
            self._emit(f"{r['pid']:>7} {r['tty']:<8} {_hms(r['seconds']):>8} {r['comm']}")


class Command_kill(HoneyPotCommand):
    """kill [-s SIG | -SIG] PID...: a job the session started dies; the
    host's own processes belong to other users or are left alone."""

    def call(self) -> None:
        args = [a for a in self.args if a != "--"]
        if args and args[0] == "-l":
            self.write(
                " 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP\n"
                " 6) SIGABRT\t 7) SIGBUS\t 8) SIGFPE\t 9) SIGKILL\t10) SIGUSR1\n"
                "11) SIGSEGV\t12) SIGUSR2\t13) SIGPIPE\t14) SIGALRM\t15) SIGTERM\n"
            )
            return
        signal = "TERM"
        targets: list[str] = []
        idx = 0
        while idx < len(args):
            a = args[idx]
            idx += 1
            if a in ("-s", "-n") and idx < len(args):
                signal = args[idx]
                idx += 1
            elif a.startswith("-") and len(a) > 1 and not targets:
                signal = a[1:]  # -9, -KILL, -SIGKILL
            else:
                targets.append(a)
        if not targets:
            self.errorWrite("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
            self.exit_code = 2
            return
        server = self.protocol.user.server
        jobs = jobmod.alive(server)
        # init always exists, whatever the process table lists.
        known = {r["pid"] for r in process_table(self)} | {1}
        for t in targets:
            if not t.lstrip("-").isdigit():
                self.errorWrite(f"{self.shell.error_prefix()}kill: {t}: arguments must be process or job IDs\n")
                self.exit_code = 1
                continue
            pid = int(t)
            job = next((j for j in jobs if int(j["pid"]) == pid), None)
            if job is not None:
                if signal not in ("0", "CONT", "SIGCONT", "18"):
                    server.simulated_gpu_jobs.remove(job)
                    jobs.remove(job)
                continue
            if pid not in known:
                self.errorWrite(f"{self.shell.error_prefix()}kill: ({pid}) - No such process\n")
                self.exit_code = 1
            elif int(self.user.get("uid", 0)) != 0:
                self.errorWrite(f"{self.shell.error_prefix()}kill: ({pid}) - Operation not permitted\n")
                self.exit_code = 1
            elif pid == 1 and signal.upper().removeprefix("SIG") in ("INT", "2"):
                # SIGINT to systemd is Ctrl-Alt-Del: ctrl-alt-del.target reboots.
                from cowrie.commands.shutdown import take_down

                take_down(self.protocol, delay=0.5)
            elif pid > 2 and signal not in ("0", "CONT", "SIGCONT", "18"):
                kill_host_process(server, pid)


def kill_host_process(server: Any, pid: int) -> None:
    """Root killed one of the host's own processes: it is gone until the
    next reboot (vLLM's processes go down together)."""
    from cowrie.shell import gpuproc

    gpuproc.kill(server, pid)


commands["/bin/ps"] = Command_ps
commands["/usr/bin/ps"] = Command_ps
commands["ps"] = Command_ps
commands["/bin/kill"] = Command_kill
commands["/usr/bin/kill"] = Command_kill
commands["kill"] = Command_kill
