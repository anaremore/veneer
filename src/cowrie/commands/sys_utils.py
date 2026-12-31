# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
# SPDX-License-Identifier: BSD-3-Clause

"""
Standard Ubuntu 22.04 CLI utility emulations operating strictly on Cowrie's
in-memory virtual filesystem and simulated process table:
  stat, sysctl, pgrep, pkill, killall, timeout, dpkg, dpkg-query, lsof,
  file, gzip, gunzip, zcat, xargs
"""

from __future__ import annotations

import gzip
import io
import posixpath
import shlex
import stat as pystat
import time
import zlib
from typing import Any

from cowrie.shell import devices, fs
from cowrie.shell import pwd as pwdmod
from cowrie.core.node_profile import node_admin_user, node_beacon_ports, node_hostname, veneer_profile
from cowrie.commands import hwprofile
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands: dict[str, Any] = {}


# Mount points of the simulated host and the st_dev their files report.
_MOUNTS: list[tuple[str, int]] = [
    ("/dev/shm", 0x1A),
    ("/dev/pts", 0x19),
    ("/dev/mqueue", 0x14),
    ("/dev", 0x5),
    ("/proc", 0x16),
    ("/sys", 0x15),
    ("/run/lock", 0x1C),
    ("/run", 0x1B),
    ("/boot/efi", 0x10301),
    ("/raid", 0x97F),
    ("/", 0x900),
]

_FILE_TYPES = {
    fs.T_DIR: "directory",
    fs.T_LINK: "symbolic link",
    fs.T_CHR: "character special file",
    fs.T_BLK: "block special file",
    fs.T_SOCK: "socket",
    fs.T_FIFO: "fifo",
}

_STAT_DEFAULT = (
    "  File: %N\n"
    "  Size: %-10s\tBlocks: %-10b IO Block: %-6o %F\n"
    "Device: %Dh/%dd\tInode: %-10i  Links: %h\n"
    "Access: (%04a/%10.10A)  Uid: (%5u/%8U)   Gid: (%5g/%8G)\n"
    "Access: %x\n"
    "Modify: %y\n"
    "Change: %z\n"
    " Birth: %w\n"
)
_STAT_DEFAULT_DEVICE = _STAT_DEFAULT.replace(
    "Links: %h\n", "Links: %-5h Device type: %t,%T\n"
)
_STAT_TERSE = "%n %s %b %f %u %g %D %i %h %t %T %X %Y %Z %W %o\n"

# Upper bound on printf-style field widths such as stat -c '%999999999n'.
_MAX_FIELD_WIDTH = 4096
# Upper bound on gzip/gunzip/zcat output, so a small gzip bomb cannot
# exhaust memory.
_MAX_DECOMPRESS = 16 * 1024 * 1024
# Upper bound on the commands one xargs -I run starts.
_XARGS_MAX_ITEMS = 1024


def _gunzip_bounded(raw: bytes) -> bytes:
    """Decompress gzip data, refusing output larger than _MAX_DECOMPRESS."""
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        out = gz.read(_MAX_DECOMPRESS + 1)
    if len(out) > _MAX_DECOMPRESS:
        raise ValueError("decompressed data too large")
    return out


def _mount_of(path: str) -> tuple[str, int]:
    for mount, dev in _MOUNTS:
        if path == mount or path.startswith(mount.rstrip("/") + "/"):
            return mount, dev
    return "/", 0x900


def _printf_escapes(text: str) -> str:
    """The backslash escapes stat --printf interprets."""
    out = []
    i = 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b",
              "f": "\f", "v": "\v", '"': '"'}
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt in "01234567":
                digits = text[i + 1 : i + 4]
                j = 0
                while j < len(digits) and digits[j] in "01234567":
                    j += 1
                out.append(chr(int(digits[:j], 8)))
                i += 1 + j
                continue
        out.append(char)
        i += 1
    return "".join(out)


class Command_stat(HoneyPotCommand):
    """GNU coreutils 8.32 stat over the honeyfs."""

    def call(self) -> None:
        fmt: str | None = None
        printf = False
        terse = False
        follow = False
        targets: list[str] = []
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                targets.extend(args[i + 1 :])
                break
            if a in ("-c", "--format", "--printf") and i + 1 < len(args):
                fmt = args[i + 1]
                printf = a == "--printf"
                i += 2
                continue
            if a.startswith(("--format=", "--printf=")):
                printf = a.startswith("--printf=")
                fmt = a.split("=", 1)[1]
            elif a in ("-L", "--dereference"):
                follow = True
            elif a in ("-t", "--terse"):
                terse = True
            elif a == "--help":
                self.write("Usage: stat [OPTION]... FILE...\nDisplay file or file system status.\n")
                return
            elif a == "--version":
                self.write("stat (GNU coreutils) 8.32\n")
                return
            elif a.startswith("-") and a != "-" and len(a) > 1:
                if a.startswith("-c") and len(a) > 2:
                    fmt = a[2:]
                elif all(c in "Lt" for c in a[1:]):
                    follow = follow or "L" in a
                    terse = terse or "t" in a
                elif a not in ("-f", "--file-system"):
                    bad = a if a.startswith("--") else a[:2]
                    if bad.startswith("--"):
                        self.errorWrite(f"stat: unrecognized option '{bad}'\n")
                    else:
                        self.errorWrite(f"stat: invalid option -- '{bad[1]}'\n")
                    self.errorWrite("Try 'stat --help' for more information.\n")
                    self.exit_code = 1
                    return
            else:
                targets.append(a)
            i += 1

        if not targets:
            self.errorWrite("stat: missing operand\nTry 'stat --help' for more information.\n")
            self.exit_code = 1
            return

        users, groups = pwdmod.session_accounts(self.fs)
        self._users = {uid: name for name, uid, _gid, _home in users}
        self._groups = {gid: name for name, gid, _members in groups}

        for t in targets:
            p = self.fs.resolve_path(t, self.cwd)
            fobj = self.fs.getfile(p, follow_symlinks=follow)
            if fobj is None:
                self.errorWrite(
                    f"stat: cannot statx '{t}': No such file or directory\n"
                )
                self.exit_code = 1
                continue
            if fmt is not None:
                text = self._render(fmt, t, p, fobj)
                self.write(_printf_escapes(text) if printf else text + "\n")
            elif terse:
                self.write(self._render(_STAT_TERSE, t, p, fobj))
            else:
                device = fobj[fs.A_TYPE] in (fs.T_CHR, fs.T_BLK)
                template = _STAT_DEFAULT_DEVICE if device else _STAT_DEFAULT
                self.write(self._render(template, t, p, fobj, default=True))

    def _links(self, fobj: Any) -> int:
        if fobj[fs.A_TYPE] != fs.T_DIR:
            return 1
        return 2 + sum(1 for c in fobj[fs.A_CONTENTS] if c[fs.A_TYPE] == fs.T_DIR)

    def _render(
        self, fmt: str, name: str, path: str, fobj: Any, default: bool = False
    ) -> str:
        kind = fobj[fs.A_TYPE]
        size = int(fobj[fs.A_SIZE] or 0)
        mode = int(fobj[fs.A_MODE] or 0)
        uid = int(fobj[fs.A_UID] or 0)
        gid = int(fobj[fs.A_GID] or 0)
        ctime = int(fobj[fs.A_CTIME] or 0)
        mount, dev = _mount_of(path)
        virtual = mount in ("/dev", "/proc", "/sys", "/dev/pts", "/dev/shm", "/dev/mqueue")
        if kind in (fs.T_LINK, fs.T_CHR, fs.T_BLK) or virtual:
            blocks = 0
        elif kind == fs.T_DIR:
            blocks = 8
        else:
            blocks = -(-size // 4096) * 8
        number = devices.device_number(path) if kind in (fs.T_CHR, fs.T_BLK) else None
        major, minor = number or (0, 0)
        seed = zlib.crc32(path.encode("utf-8", errors="ignore"))
        if virtual:
            ino = (seed & 0x3FFF) | 3
        else:
            ino = (seed & 0x7FFFFF) | 2
        nanos = 0 if virtual else (seed * 7919) % 1_000_000_000
        type_name = _FILE_TYPES.get(kind)
        if type_name is None:
            type_name = "regular empty file" if size == 0 else "regular file"
        target = self.fs.link_text(path, fobj) if kind == fs.T_LINK else None

        def stamp(epoch: int) -> str:
            base = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(epoch))
            return f"{base}.{nanos:09d} +0000"

        def quoted(text: str) -> str:
            return "'" + text.replace("'", "'\\''") + "'"

        def directive(conv: str) -> str:
            if conv == "a":
                return f"{pystat.S_IMODE(mode):o}"
            if conv == "A":
                return pystat.filemode(mode)
            if conv == "b":
                return str(blocks)
            if conv == "B":
                return "512"
            if conv == "d":
                return str(dev)
            if conv == "D":
                return f"{dev:x}"
            if conv == "f":
                return f"{mode:x}"
            if conv == "F":
                return type_name
            if conv == "g":
                return str(gid)
            if conv == "G":
                return self._groups.get(gid, "UNKNOWN")
            if conv == "h":
                return str(self._links(fobj))
            if conv == "i":
                return str(ino)
            if conv == "m":
                return mount
            if conv == "n":
                return name
            if conv == "N":
                if default:
                    return f"{name} -> {target}" if target else name
                return f"{quoted(name)} -> {quoted(target)}" if target else quoted(name)
            if conv == "o":
                return "4096"
            if conv == "s":
                return str(size)
            if conv == "t":
                return f"{major:x}"
            if conv == "T":
                return f"{minor:x}"
            if conv == "u":
                return str(uid)
            if conv == "U":
                return self._users.get(uid, "UNKNOWN")
            if conv == "w":
                return "-" if virtual else stamp(ctime)
            if conv == "W":
                return "0" if virtual else str(ctime)
            if conv in "xyz":
                return stamp(ctime)
            if conv in "XYZ":
                return str(ctime)
            return "?"

        out = []
        i = 0
        while i < len(fmt):
            char = fmt[i]
            if char != "%" or i + 1 >= len(fmt):
                out.append(char)
                i += 1
                continue
            if fmt[i + 1] == "%":
                out.append("%")
                i += 2
                continue
            j = i + 1
            while j < len(fmt) and fmt[j] in "-+ #0'":
                j += 1
            while j < len(fmt) and (fmt[j].isdigit() or fmt[j] == "."):
                j += 1
            if j >= len(fmt):
                out.append(fmt[i:])
                break
            spec, conv = fmt[i + 1 : j], fmt[j]
            value = directive(conv)
            if value == "?" and conv not in "aAbBdDfFgGhimnNostTuUwWxXyYzZ":
                out.append(fmt[i : j + 1])
            else:
                out.append(_apply_width(value, spec))
            i = j + 1
        return "".join(out)


def _apply_width(value: str, spec: str) -> str:
    """printf-style flags, width and precision for one stat directive."""
    if not spec:
        return value
    left = "-" in spec
    zero = "0" in spec.split(".")[0].lstrip("-+ #'")[:1] or spec.startswith("0")
    numbers = spec.lstrip("-+ #0'")
    width_text, _, precision_text = numbers.partition(".")
    if precision_text:
        value = value[: min(int(precision_text), _MAX_FIELD_WIDTH)]
    width = min(int(width_text), _MAX_FIELD_WIDTH) if width_text else 0
    if len(value) >= width:
        return value
    if left:
        return value.ljust(width)
    if zero and value.isdigit():
        return value.zfill(width)
    return value.rjust(width)


class Command_sysctl(HoneyPotCommand):
    """sysctl: reads /proc/sys, and -w / -p write through to it (as root), so
    `sysctl x`, `cat /proc/sys/x` and the next session agree until reboot."""

    _DEFAULTS: dict[str, str] = {
        "kernel.ostype": "Linux",
        "kernel.osrelease": "5.15.0-122-generic",  # read from uname below
        "kernel.version": "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024",  # likewise
        "kernel.hostname": node_hostname(),
        "kernel.pid_max": "4194304",
        "kernel.sysrq": "176",
        "kernel.randomize_va_space": "2",
        "kernel.panic": "0",
        "kernel.nmi_watchdog": "0",
        "kernel.numa_balancing": "0",
        "kernel.yama.ptrace_scope": "1",
        "kernel.dmesg_restrict": "1",
        "kernel.kptr_restrict": "1",
        "vm.nr_hugepages": "0",
        "vm.swappiness": "10",
        "vm.overcommit_memory": "0",
        "vm.max_map_count": "65530",
        "vm.drop_caches": "0",
        "net.ipv4.ip_forward": "1",
        "net.core.somaxconn": "4096",
        "net.ipv4.tcp_congestion_control": "cubic",
        "fs.file-max": "9223372036854775807",
        "fs.inotify.max_user_watches": "1048576",
    }

    def _read(self, key: str) -> str | None:
        from cowrie.shell import procwrite

        over = procwrite.sysctl_values(self.protocol).get(key)
        if over is not None:
            return over
        if key == "kernel.hostname":
            return self.protocol.hostname
        if key in ("kernel.osrelease", "kernel.version"):
            from cowrie.commands.uname import kernel_build_string, kernel_version

            return kernel_version() if key == "kernel.osrelease" else kernel_build_string()
        if key in self._DEFAULTS:
            return self._DEFAULTS[key]
        path = "/proc/sys/" + key.replace(".", "/")
        try:
            return self.fs.file_contents(path).decode("utf-8", "replace").strip()
        except Exception:
            return None

    def call(self) -> None:
        from cowrie.shell import procwrite

        args = list(self.args)
        if "--version" in args or "-V" in args:
            self.write("sysctl from procps-ng 3.3.17\n")
            return
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        values_only = "n" in flags
        write_mode = "w" in flags or "--write" in args
        quiet = "q" in flags or "--quiet" in args
        show_all = "a" in flags or "A" in flags or "X" in flags or "--all" in args
        load = "p" in flags or "--load" in args or "--system" in args
        pos = [a for a in args if not a.startswith("-")]

        if show_all:
            keys = set(self._DEFAULTS) | set(procwrite.sysctl_values(self.protocol))
            for k in sorted(keys):
                v = self._read(k)
                self.write(f"{v}\n" if values_only else f"{k} = {v}\n")
            return
        if load:
            files = pos or ["/etc/sysctl.conf"]
            pos = []
            for f in files:
                try:
                    text = self.fs.file_contents(self.fs.resolve_path(f, self.cwd)).decode("utf-8", "replace")
                except Exception:
                    self.errorWrite(f"sysctl: cannot open \"{f}\": No such file or directory\n")
                    self.exit_code = 255
                    return
                for line in text.splitlines()[:256]:
                    line = line.strip()
                    if line and not line.startswith(("#", ";")) and "=" in line:
                        pos.append(line.replace(" ", ""))
            write_mode = True
        if not pos:
            if load:
                return
            self.errorWrite("sysctl: no variables specified\nTry `sysctl --help' for more information.\n")
            self.exit_code = 255
            return

        for item in pos:
            if "=" in item or write_mode:
                k, eq, v = item.partition("=")
                k, v = k.strip().replace("/", "."), v.strip()
                if not eq:
                    self.errorWrite(f'sysctl: "{k}" must be of the form name=value\n')
                    self.exit_code = 255
                    continue
                if self._read(k) is None:
                    self.errorWrite(f'sysctl: cannot stat /proc/sys/{k.replace(".", "/")}: No such file or directory\n')
                    self.exit_code = 255
                    continue
                if int(self.user.get("uid", 0)) != 0:
                    self.errorWrite(f'sysctl: permission denied on key "{k}"\n')
                    self.exit_code = 255
                    continue
                if k == "kernel.hostname":
                    self.protocol.hostname = v
                procwrite.set_value(self.protocol, k, v)
                procwrite.register(self.protocol, k)
                if not quiet:
                    self.write(f"{v}\n" if values_only else f"{k} = {v}\n")
            else:
                k = item.replace("/", ".")
                v = self._read(k)
                if v is None:
                    self.errorWrite(f'sysctl: cannot stat /proc/sys/{k.replace(".", "/")}: No such file or directory\n')
                    self.exit_code = 255
                else:
                    self.write(f"{v}\n" if values_only else f"{k} = {v}\n")


_KILLALL_USAGE = """Usage: killall [ -Z CONTEXT ] [ -u USER ] [ -y TIME ] [ -o TIME ] [ -eIgiqrvw ]
               [ -s SIGNAL | -SIGNAL ] NAME...
       killall -l, --list
       killall -V, --version

  -e,--exact          require exact match for very long names
  -I,--ignore-case    case insensitive process name match
  -g,--process-group  kill process group instead of process
  -y,--younger-than   kill processes younger than TIME
  -o,--older-than     kill processes older than TIME
  -i,--interactive    ask for confirmation before killing
  -l,--list           list all known signal names
  -q,--quiet          don't print complaints
  -r,--regexp         interpret NAME as an extended regular expression
  -s,--signal SIGNAL  send this signal instead of SIGTERM
  -u,--user USER      kill only process(es) running as USER
  -v,--verbose        report if the signal was successfully sent
  -V,--version        display version information
  -w,--wait           wait for processes to die
  -n,--ns PID         match processes that belong to the same namespaces
                      as PID
  -Z,--context REGEXP kill only process(es) having context
                      (must precede other arguments)

"""


class Command_pgrep(HoneyPotCommand):
    """procps pgrep/pkill and psmisc killall over the process table ps
    shows. PATTERN is an extended regex matched against the process name
    (its first 15 characters), or the whole command line with -f."""

    kills = False
    killall = False

    def _usage(self, message: str) -> None:
        if self.killall:
            # psmisc killall prints its usage rather than a one-line hint.
            self.errorWrite(_KILLALL_USAGE)
            self.exit_code = 1
            return
        name = "pkill" if self.kills else "pgrep"
        self.errorWrite(f"{name}: {message}\nTry `{name} --help' for more information.\n")
        self.exit_code = 2

    def call(self) -> None:
        from cowrie.commands.ps import kill_host_process, process_table
        from cowrie.shell import jobs as jobmod
        from cowrie.shell import matching

        full = exact = newest = oldest = count = False
        list_name = list_full = False
        users: set[str] = set()
        signal = "TERM"
        patterns: list[str] = []
        args = list(self.args)
        idx = 0
        while idx < len(args):
            a = args[idx]
            idx += 1
            if a == "--":
                patterns.extend(args[idx:])
                break
            if a in ("-u", "-U", "--euid", "--uid", "-s", "--signal") and idx < len(args):
                value = args[idx]
                idx += 1
                if a in ("-s", "--signal"):
                    signal = value
                else:
                    users |= set(value.split(","))
                continue
            if a.startswith("--signal="):
                signal = a.split("=", 1)[1]
                continue
            if a.startswith("--"):
                full |= a == "--full"
                exact |= a == "--exact"
                list_full |= a == "--list-full"
                list_name |= a == "--list-name"
                count |= a == "--count"
                continue
            if a.startswith("-") and len(a) > 1:
                body = a[1:]
                if self.kills and (body.isdigit() or body.upper().removeprefix("SIG") in ("KILL", "TERM", "HUP", "INT", "QUIT", "USR1", "USR2", "STOP", "CONT")):
                    signal = body
                    continue
                for flag in body:
                    if flag == "f":
                        full = True
                    elif flag == "x" or (flag == "e" and self.killall):
                        exact = True
                    elif flag == "n":
                        newest = True
                    elif flag == "o":
                        oldest = True
                    elif flag == "c":
                        count = True
                    elif flag == "l":
                        list_name = True
                    elif flag == "a":
                        list_full = True
                    elif flag in "9" and self.kills:
                        signal = "9"
                continue
            patterns.append(a)
        if not patterns and not users:
            self._usage("no matching criteria specified")
            return

        rows = [r for r in process_table(self) if r["pid"] != self.pid]
        # The process table holds attacker-chosen command lines (bash -c ...),
        # and the pattern is attacker input too: match within a time budget.
        budget = matching.MatchBudget()
        matchers = []
        for pat in patterns:
            try:
                matchers.append(
                    budget.compile(pat if not exact else f"\\A(?:{pat})\\Z")
                )
            except matching.error:
                self._usage(f"invalid regular expression: {pat}")
                return
        hits = []
        for r in rows:
            if users and r["user"] not in users and str(r["uid"]) not in users:
                continue
            if self.killall:
                hay = r["comm"]
                ok = all(hay == p or posixpath.basename(r["args"].split()[0] if r["args"].split() else "") == p for p in patterns) if patterns else True
            else:
                hay = r["args"] if full else r["comm"]
                ok = all(m.search(hay) for m in matchers)
            if ok:
                hits.append(r)
        if hits and (newest or oldest):
            hits = [max(hits, key=lambda r: r["pid"]) if newest else min(hits, key=lambda r: r["pid"])]

        if not self.kills:
            if count:
                self.write(f"{len(hits)}\n")
            else:
                for r in hits:
                    if list_full:
                        self.write(f"{r['pid']} {r['args']}\n")
                    elif list_name:
                        self.write(f"{r['pid']} {r['comm']}\n")
                    else:
                        self.write(f"{r['pid']}\n")
            self.exit_code = 0 if hits else 1
            return

        server = self.protocol.user.server
        root = int(self.user.get("uid", 0)) == 0
        me = str(self.user["username"])
        killed_any = False
        jobs = jobmod.alive(server)
        fatal = {"9": 9, "KILL": 9, "SIGKILL": 9, "TERM": 15, "SIGTERM": 15, "15": 15, "HUP": 1, "SIGHUP": 1, "1": 1, "INT": 2, "SIGINT": 2, "2": 2}
        for r in hits:
            if r["pid"] in (getattr(self.protocol, "login_pid", -1), getattr(self.protocol, "login_pid", -1) + 1):
                continue
            if r["pid"] == self.shell.pid:
                # pkill -f matched the shell running it (its "bash -c ..."
                # command line holds the pattern too): the shell dies. An
                # interactive bash ignores SIGTERM, so only a -c shell does
                # for that.
                number = fatal.get(signal.upper())
                interactive = getattr(self.protocol, "execcmd", None) is None
                if number is not None and not (interactive and number in (15, 2)):
                    self.shell.killed_by_signal = number
                    killed_any = True
                continue
            if not root and r["user"] != me:
                if self.killall:
                    self.errorWrite(f"{r['comm']}({r['pid']}): Operation not permitted\n")
                else:
                    self.errorWrite(f"pkill: killing pid {r['pid']} failed: Operation not permitted\n")
                continue
            killed_any = True
            if signal in ("0", "CONT", "SIGCONT", "18", "STOP", "SIGSTOP", "19"):
                continue
            job = r.get("job")
            if job is not None and job in jobs:
                server.simulated_gpu_jobs.remove(job)
                jobs.remove(job)
            elif r["pid"] > 2 and not r["args"].startswith("["):
                kill_host_process(server, r["pid"])
        if self.killall and not hits:
            for p in patterns:
                self.errorWrite(f"{p}: no process found\n")
        self.exit_code = 0 if killed_any else 1


class Command_pkill(Command_pgrep):
    kills = True


class Command_killall(Command_pgrep):
    kills = True
    killall = True


class Command_timeout(HoneyPotCommand):
    def start(self) -> None:
        idx = 0
        while idx < len(self.args) and self.args[idx].startswith("-"):
            opt = self.args[idx]
            idx += 1
            if opt in ("-s", "-k", "--signal", "--kill-after") and idx < len(self.args):
                idx += 1
            elif opt == "--":
                break
        # Skip the DURATION token (e.g. 5, 10s, 2m)
        if idx < len(self.args):
            idx += 1
        rest = self.args[idx:]
        if not rest:
            self.errorWrite("timeout: missing operand\n")
            self.exit_code = 125
            self.exit()
            return
        cmd = rest[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"timeout: failed to run command '{cmd}': No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return
        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            rest[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = cmd
        self.exec_command(pp, cmdclass, *rest[1:])


class Command_dpkg(HoneyPotCommand):
    latency_range = (0.04, 0.085)

    _PACKAGES: tuple[tuple[str, str, str, str], ...] = (
        ("bash", "5.1-6ubuntu1.1", "amd64", "GNU Bourne Again SHell"),
        ("coreutils", "8.32-4.1ubuntu1.2", "amd64", "GNU core utilities"),
        ("cuda-toolkit-12-4", "12.4.1-1", "amd64", "CUDA Toolkit 12.4 meta-package"),
        ("curl", "7.81.0-1ubuntu1.18", "amd64", "command line tool for transferring data with URL syntax"),
        ("datacenter-gpu-manager", "1:3.3.8", "amd64", "NVIDIA Data Center GPU Manager"),
        ("docker-ce", "5:27.3.1-1~ubuntu.22.04~jammy", "amd64", "Docker: the open-source application container engine"),
        ("docker-ce-cli", "5:27.3.1-1~ubuntu.22.04~jammy", "amd64", "Docker CLI: the open-source application container engine"),
        ("gcc-11", "11.4.0-1ubuntu1~22.04", "amd64", "GNU C compiler"),
        ("nvidia-compute-utils-550-server", "550.127.05-0ubuntu1", "amd64", "NVIDIA compute utilities"),
        ("nvidia-container-toolkit", "1.16.2-1", "amd64", "NVIDIA Container toolkit"),
        ("nvidia-driver-550-server", "550.127.05-0ubuntu1", "amd64", "NVIDIA Server Driver metapackage"),
        ("nvidia-fabricmanager-550", "550.127.05-1", "amd64", "Fabric Manager for NVSwitch based systems"),
        ("nvidia-utils-550-server", "550.127.05-0ubuntu1", "amd64", "NVIDIA Server Driver support binaries"),
        ("openssh-server", "1:8.9p1-3ubuntu0.10", "amd64", "secure shell (SSH) server, for secure access from remote machines"),
        ("procps", "2:3.3.17-6ubuntu2.1", "amd64", "/proc file system utilities"),
        ("python3", "3.10.6-1~22.04.1", "amd64", "interactive high-level object-oriented language"),
        ("tar", "1.34+dfsg-1ubuntu0.1.22.04.2", "amd64", "GNU version of the tar archiving utility"),
        ("wget", "1.21.2-2ubuntu1.1", "amd64", "retrieves files from the web"),
    )

    # The files dpkg records for each package, as its database lists them:
    # Ubuntu 22.04 is merged-/usr, but packages still record /bin/... paths,
    # so `dpkg -S /usr/bin/bash` finds nothing while `dpkg -S /bin/bash` does.
    _FILES: dict[str, tuple[str, ...]] = {
        "bash": ("/bin/bash", "/usr/bin/bashbug", "/etc/bash.bashrc", "/usr/share/man/man1/bash.1.gz"),
        "coreutils": ("/bin/cat", "/bin/cp", "/bin/ls", "/bin/mkdir", "/bin/mv", "/bin/rm", "/usr/bin/sha256sum", "/usr/bin/md5sum", "/usr/bin/head", "/usr/bin/tail", "/usr/bin/nproc"),
        "curl": ("/usr/bin/curl", "/usr/share/man/man1/curl.1.gz"),
        "datacenter-gpu-manager": ("/usr/bin/dcgmi", "/usr/bin/nv-hostengine", "/lib/systemd/system/nvidia-dcgm.service"),
        "docker-ce": ("/usr/bin/dockerd", "/lib/systemd/system/docker.service", "/lib/systemd/system/docker.socket"),
        "docker-ce-cli": ("/usr/bin/docker", "/usr/share/man/man1/docker.1.gz"),
        "nvidia-compute-utils-550-server": ("/usr/bin/nvidia-cuda-mps-control", "/usr/bin/nvidia-cuda-mps-server", "/usr/bin/nvidia-persistenced", "/usr/share/man/man1/nvidia-persistenced.1.gz"),
        "nvidia-container-toolkit": ("/usr/bin/nvidia-ctk",),
        "nvidia-fabricmanager-550": ("/usr/bin/nv-fabricmanager", "/usr/share/nvidia/nvswitch/fabricmanager.cfg", "/lib/systemd/system/nvidia-fabricmanager.service"),
        "nvidia-utils-550-server": ("/usr/bin/nvidia-bug-report.sh", "/usr/bin/nvidia-debugdump", "/usr/bin/nvidia-smi", "/usr/share/man/man1/nvidia-smi.1.gz"),
        "openssh-server": ("/usr/sbin/sshd", "/etc/ssh/moduli", "/lib/systemd/system/ssh.service"),
        "procps": ("/bin/kill", "/bin/ps", "/usr/bin/free", "/usr/bin/pgrep", "/usr/bin/pkill", "/usr/bin/top", "/usr/bin/uptime", "/usr/bin/watch"),
        "tar": ("/bin/tar", "/usr/share/man/man1/tar.1.gz"),
        "wget": ("/usr/bin/wget", "/etc/wgetrc", "/usr/share/man/man1/wget.1.gz"),
    }

    def _installed(self) -> list[tuple[str, str, str, str, str]]:
        """(name, version, arch, description, base name) of every package
        on this host, with the GPU stack's names and versions following the
        persona's driver and CUDA, and absent on a host without GPUs."""
        from cowrie.commands import debpkg

        out = []
        prof = veneer_profile()
        gpus = hwprofile.gpus() if prof else [{}]
        drv = hwprofile.gpu_driver() if prof else "550.127.05"
        major = drv.split(".")[0]
        cuda = hwprofile.gpu_cuda() if prof else "12.4"
        for base, ver, arch, desc in self._PACKAGES:
            name = base
            if base.startswith(("cuda-", "datacenter-gpu", "nvidia-")):
                if not gpus:
                    continue
                if prof:
                    if base == "nvidia-fabricmanager-550" and not hwprofile.has_nvswitch():
                        continue
                    if base == "datacenter-gpu-manager" and hwprofile.gpu_pci_info(gpus[0]["model"])["class_id"] == "0300":
                        continue
                name = base.replace("550", major).replace("12-4", cuda.replace(".", "-"))
                ver = ver.replace("550.127.05", drv).replace("12.4.1", f"{cuda}.1")
                desc = desc.replace("12.4", cuda)
            if base.startswith("docker-ce") and prof and not hwprofile.gpus() and not prof.get("services", {}).get("docker", {}).get("enabled", False):
                continue
            if base.startswith("openssh-"):
                ver = debpkg.openssh_version(ver)
            out.append((name, ver, arch, desc, base))

        have = {row[0] for row in out}
        for name, ver, desc in debpkg.BASE:
            if name not in have:
                if name.startswith("openssh-"):
                    ver = debpkg.openssh_version(ver)
                out.append((name, ver, "all" if name in ("adduser", "base-passwd", "bash-completion", "ca-certificates", "debconf", "lsb-release", "netbase", "python3-pip", "software-properties-common", "tzdata", "locales") else "amd64", desc, name))
                have.add(name)
        for name, ver, desc, _files in debpkg.kernel_packages():
            if name not in have:
                out.append((name, ver, "amd64", desc, name))
                have.add(name)
        for name, info in debpkg.installed(self.protocol).items():
            if name not in have:
                out.append((name, str(info.get("version", "")), "amd64", str(info.get("desc", "")), name))
        return sorted(out)

    def _files_of(self, base: str) -> tuple[str, ...]:
        from cowrie.commands import debpkg

        extra = debpkg.installed(self.protocol).get(base)
        if extra is not None:
            return tuple(extra.get("files") or ())
        for name, _ver, _desc, files in debpkg.kernel_packages():
            if name == base:
                return files
        return self._FILES.get(base, ())

    def _search(self, patterns: list[str]) -> None:
        import fnmatch

        owners = [(name, path) for name, _v, _a, _d, base in self._installed() for path in self._files_of(base)]
        status = 0
        for pat in patterns:
            glob = pat if any(c in pat for c in "*?[") else (pat if pat.startswith("/") else f"*{pat}*")
            hits = [(n, p) for n, p in owners if fnmatch.fnmatchcase(p, glob)]
            if not hits:
                self.errorWrite(f"dpkg-query: no path found matching pattern {pat}\n")
                status = 1
            for name, path in hits:
                self.write(f"{name}: {path}\n")
        self.exit_code = status

    def _not_installed(self, pkg: str) -> None:
        self.errorWrite(
            f"dpkg-query: package '{pkg}' is not installed and no information is available\n"
            "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n"
        )
        self.exit_code = 1

    def _list_files(self, pkgs: list[str]) -> None:
        by_name = {row[0]: row for row in self._installed()}
        for pkg in pkgs:
            row = by_name.get(pkg)
            if row is None:
                self.errorWrite(
                    f"dpkg-query: package '{pkg}' is not installed\n"
                    "Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n"
                )
                self.exit_code = 1
                continue
            paths = self._files_of(row[4])
            dirs: set[str] = set()
            for path in paths:
                parent = posixpath.dirname(path)
                while parent not in ("/", ""):
                    dirs.add(parent)
                    parent = posixpath.dirname(parent)
            self.write("/.\n")
            for entry in sorted(dirs | set(paths)):
                self.write(entry + "\n")

    def _status(self, pkgs: list[str]) -> None:
        by_name = {row[0]: row for row in self._installed()}
        for i, pkg in enumerate(pkgs):
            row = by_name.get(pkg)
            if row is None:
                self._not_installed(pkg)
                continue
            name, ver, arch, desc, _base = row
            if i:
                self.write("\n")
            section = "devel" if name.startswith(("cuda-", "gcc")) else ("admin" if name.startswith(("nvidia-", "datacenter", "docker", "procps")) else "utils")
            self.write(
                f"Package: {name}\nStatus: install ok installed\nPriority: optional\nSection: {section}\n"
                f"Installed-Size: {1024 + zlib.crc32(name.encode()) % 40000}\n"
                f"Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
                f"Architecture: {arch}\nVersion: {ver}\nDescription: {desc}\n"
            )

    def _install(self, debs: list[str]) -> None:
        _dpkg_install(self, debs)

    def _remove(self, names: list[str], purge: bool) -> None:
        from cowrie.commands import debpkg
        from cowrie.shell import instance_state

        pkgs = instance_state.of(self.protocol).get("packages") or {}
        base = {row[0] for row in self._installed()}
        self.write(f"(Reading database ... {194812 + len(pkgs) * 37} files and directories currently installed.)\n")
        for n in names:
            if n in pkgs:
                info = pkgs.pop(n)
                self.write(f"Removing {n} ({info.get('version')}) ...\n")
                for f in info.get("files") or []:
                    try:
                        if self.fs.isfile(f):
                            self.fs.remove(f)
                    except Exception:
                        pass
            elif n in base:
                self.errorWrite(f"dpkg: dependency problems prevent removal of {n}:\n ubuntu-server depends on {n}.\n\ndpkg: error processing package {n} (--{'purge' if purge else 'remove'}):\n dependency problems - not removing\nErrors were encountered while processing:\n {n}\n")
                self.exit_code = 1
            else:
                self.errorWrite(f"dpkg: warning: ignoring request to remove {n} which isn't installed\n")
        _ = debpkg

    def call(self) -> None:
        args = list(self.args)
        if "--print-architecture" in args:
            self.write("amd64\n")
            return
        if "--version" in args:
            self.write(
                "Debian 'dpkg' package management program version 1.21.1 (amd64).\n"
                "This is free software; see the GNU General Public License version 2 or\n"
                "later for copying conditions. There is NO warranty.\n"
            )
            return
        for flag in ("-i", "--install", "--unpack"):
            if flag in args:
                self._install([a for a in args if not a.startswith("-")])
                return
        for flag in ("-r", "--remove", "-P", "--purge"):
            if flag in args:
                self._remove([a for a in args if not a.startswith("-")], purge=flag in ("-P", "--purge"))
                return
        if "--info" in args or "-I" in args or "--contents" in args or "-c" in args:
            Command_dpkg_deb.call(self)  # type: ignore[arg-type]
            return
        for flag, handler in (("-S", self._search), ("--search", self._search),
                              ("-L", self._list_files), ("--listfiles", self._list_files),
                              ("-s", self._status), ("--status", self._status)):
            if flag in args:
                operands = [a for a in args[args.index(flag) + 1:] if not a.startswith("-")]
                if not operands:
                    self.errorWrite(f"dpkg-query: error: {flag} needs at least one package name argument\n\nUse --help for help about querying packages.\n")
                    self.exit_code = 2
                    return
                handler(operands)
                return
        if "-l" in args or "--list" in args or "-W" in args or "--show" in args:
            import fnmatch

            pats = [a for a in args if not a.startswith("-")]
            rows = self._installed()
            chosen = [r for r in rows if not pats or any(fnmatch.fnmatchcase(r[0], p) for p in pats)]
            missing = [p for p in pats if not any(fnmatch.fnmatchcase(r[0], p) for r in rows)]
            if "-W" in args or "--show" in args:
                for name, ver, _arch, _desc, _base in chosen:
                    self.write(f"{name}\t{ver}\n")
            elif chosen:
                self.write(
                    "Desired=Unknown/Install/Remove/Purge/Hold\n"
                    "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
                    "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
                    "||/ Name                       Version                        Architecture Description\n"
                    "+++-==========================-==============================-============-========================================\n"
                )
                for name, ver, arch, desc, _base in chosen:
                    self.write(f"ii  {name:<26} {ver:<30} {arch:<12} {desc}\n")
            for p in missing:
                self.errorWrite(f"dpkg-query: no packages found matching {p}\n")
                self.exit_code = 1
            return
        self.errorWrite(
            "dpkg: error: need an action option\n\n"
            "Type dpkg --help for help about installing and deinstalling packages [*];\n"
            "Use 'apt' or 'aptitude' for user-friendly package management;\n"
            "Type dpkg -Dhelp for a list of dpkg debug flag values;\n"
            "Type dpkg --force-help for a list of forcing options;\n"
            "Type dpkg-deb --help for help about manipulating *.deb files;\n\n"
            "Options marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n"
        )
        self.exit_code = 2


def _dpkg_install(cmd: HoneyPotCommand, debs: list[str]) -> None:
    from cowrie.commands import debpkg

    if not debs:
        cmd.errorWrite("dpkg: error: --install needs at least one package archive file argument\n\nType dpkg --help for help about installing and deinstalling packages [*];\nUse 'apt' or 'aptitude' for user-friendly package management;\nType dpkg -Dhelp for a list of dpkg debug flag values;\nType dpkg --force-help for a list of forcing options;\nType dpkg-deb --help for help about manipulating *.deb files;\n\nOptions marked [*] produce a lot of output - pipe it through 'less' or 'more' !\n")
        cmd.exit_code = 2
        return
    if int(cmd.user.get("uid", 0)) != 0:
        cmd.errorWrite("dpkg: error: requested operation requires superuser privilege\n")
        cmd.exit_code = 2
        return
    failed: list[str] = []
    first = True
    for deb in debs:
        path = cmd.fs.resolve_path(deb, cmd.cwd)
        if not cmd.fs.exists(path) or cmd.fs.isdir(path):
            cmd.errorWrite(f"dpkg: error: cannot access archive '{deb}': No such file or directory\n")
            cmd.exit_code = 2
            return
        try:
            raw = cmd.fs.file_contents(path)
            control, data = debpkg.read_deb(raw)
        except debpkg.NotADeb:
            cmd.errorWrite(
                f"dpkg-deb: error: '{deb}' is not a Debian format archive\n"
                f"dpkg: error processing archive {deb} (--install):\n"
                " dpkg-deb --control subprocess returned error exit status 2\n"
            )
            failed.append(deb)
            continue
        except Exception:
            cmd.errorWrite(
                f"dpkg-deb: error: unexpected end of file in archive member header in {deb}\n"
                f"dpkg: error processing archive {deb} (--install):\n"
                " dpkg-deb --control subprocess returned error exit status 2\n"
            )
            failed.append(deb)
            continue
        name = control.get("Package", "unknown")
        ver = control.get("Version", "0")
        arch = control.get("Architecture", "amd64")
        if arch not in ("amd64", "all"):
            cmd.errorWrite(
                f"dpkg: error processing archive {deb} (--install):\n"
                f" package architecture ({arch}) does not match system (amd64)\n"
            )
            failed.append(deb)
            continue
        have = debpkg.installed(cmd.protocol).get(name)
        if have is None:
            cmd.write(f"Selecting previously unselected package {name}.\n")
        if first:
            cmd.write(f"(Reading database ... {194812 + len(debpkg.installed(cmd.protocol)) * 37} files and directories currently installed.)\n")
            first = False
        cmd.write(f"Preparing to unpack {deb} ...\n")
        if have is not None:
            cmd.write(f"Unpacking {name} ({ver}) over ({have.get('version')}) ...\n")
        else:
            cmd.write(f"Unpacking {name} ({ver}) ...\n")
        files = debpkg.unpack(cmd, data)
        desc = control.get("Description", "").split("\n")[0]
        debpkg.record(cmd.protocol, name, ver, desc, [f for f in files if not f.endswith("/")])
        cmd.write(f"Setting up {name} ({ver}) ...\n")
        if any(f.startswith("/usr/share/man/") for f in files):
            cmd.write("Processing triggers for man-db (2.10.2-1) ...\n")
    if failed:
        cmd.errorWrite("Errors were encountered while processing:\n" + "".join(f" {d}\n" for d in failed))
        cmd.exit_code = 1


class Command_dpkg_deb(HoneyPotCommand):
    """dpkg-deb -c/--contents, -x/--extract, -I/--info, -f/--field, --version."""

    def call(self) -> None:
        from cowrie.commands import debpkg

        args = list(self.args)
        if "--version" in args:
            self.write("Debian 'dpkg-deb' package management program version 1.21.1 (amd64).\n"
                       "This is free software; see the GNU General Public License version 2 or\n"
                       "later for copying conditions. There is NO warranty.\n")
            return
        action = next((a for a in args if a in ("-c", "--contents", "-x", "--extract", "-X", "--vextract", "-I", "--info", "-f", "--field", "-W", "--show")), None)
        operands = [a for a in args if not a.startswith("-")]
        if action is None or not operands:
            self.errorWrite("dpkg-deb: error: need an action option\n\nType dpkg-deb --help for help.\n")
            self.exit_code = 2
            return
        deb = operands[0]
        path = self.fs.resolve_path(deb, self.cwd)
        if not self.fs.exists(path) or self.fs.isdir(path):
            self.errorWrite(f"dpkg-deb: error: failed to read archive '{deb}': No such file or directory\n")
            self.exit_code = 2
            return
        try:
            control, data = debpkg.read_deb(self.fs.file_contents(path))
        except Exception:
            self.errorWrite(f"dpkg-deb: error: '{deb}' is not a Debian format archive\n")
            self.exit_code = 2
            return
        if action in ("-c", "--contents"):
            from cowrie.commands.tar import Command_tar

            for m in debpkg.list_data(data):
                line = Command_tar._long(m)
                self.write(line.replace(f"{m.uname or m.uid}/{m.gname or m.gid}", "root/root", 1))
        elif action in ("-x", "--extract", "-X", "--vextract"):
            if len(operands) < 2:
                self.errorWrite("dpkg-deb: error: --extract needs a target directory.\nPerhaps you should be using dpkg --install ?\n")
                self.exit_code = 2
                return
            target = self.fs.resolve_path(operands[1], self.cwd)
            if not self.fs.exists(target):
                self.fs.mkdir(target, self.user["uid"], self.user["gid"], 4096, 0o40755)
            files = debpkg.unpack(self, data, target)
            if action in ("-X", "--vextract"):
                for f in files:
                    self.write("." + f + "\n")
        elif action in ("-f", "--field"):
            wanted = operands[1:]
            for k, v in control.items():
                if not wanted or k in wanted:
                    self.write((f"{k}: {v}" if not wanted or len(wanted) > 1 else v) + "\n")
        elif action in ("-W", "--show"):
            self.write(f"{control.get('Package')}\t{control.get('Version')}\n")
        else:
            raw = self.fs.file_contents(path)
            self.write(f" new Debian package, version 2.0.\n size {len(raw)} bytes: control archive=1024 bytes.\n")
            for k, v in control.items():
                self.write(f" {k}: {v}\n")


class Command_lsof(HoneyPotCommand):
    def call(self) -> None:
        self.write("COMMAND     PID    USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n")
        bports = node_beacon_ports()
        admin = node_admin_user()
        rows = [
            "sshd       1204    root    3u  IPv4  19412      0t0  TCP *:ssh (LISTEN)",
        ]
        has_gpu = bool(hwprofile.gpus())
        if has_gpu:
            rows.append("nv-hosten  1412    root    7u  IPv4  21408      0t0  TCP 127.0.0.1:5555 (LISTEN)")
        if 2375 in bports:
            rows.append("dockerd    2045    root    8u  IPv4  22910      0t0  TCP *:2375 (LISTEN)")
        if 9400 in bports:
            rows.append("dcgm-expo  2891    root    6u  IPv4  24810      0t0  TCP *:9400 (LISTEN)")
        if 11434 in bports:
            rows.append("ollama     3108  ollama    5u  IPv4  27310      0t0  TCP *:11434 (LISTEN)")
        if 8265 in bports:
            rows.append(f"ray-dash   3914 {admin:<9s} 11u  IPv4  34120      0t0  TCP *:8265 (LISTEN)")
        if 8000 in bports:
            rows.append(f"python3    4182 {admin:<9s} 14u  IPv4  38920      0t0  TCP *:8000 (LISTEN)")
            if has_gpu:
                rows.append(f"python3    4182 {admin:<9s} 22u   CHR  195,0      0t0  412 /dev/nvidia0")
        if 8888 in bports:
            rows.append(f"jupyter-l  4210 {admin:<9s}  9u  IPv4  41012      0t0  TCP *:8888 (LISTEN)")
        filt = next((a for a in self.args if a.startswith(":") or a.startswith("/dev/")), None)
        for r in rows:
            if filt is None or filt in r:
                self.write(r + "\n")


class Command_file(HoneyPotCommand):
    def call(self) -> None:
        flags = "".join(a[1:] for a in self.args if a.startswith("-") and not a.startswith("--"))
        brief = "b" in flags or "--brief" in self.args
        follow = "L" in flags or "--dereference" in self.args
        targets = [a for a in self.args if not a.startswith("-")]
        if not targets:
            self.errorWrite(
                "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n"
                "            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n"
                "            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n"
                "            <file> ...\n"
                "       file -C [-m <magicfiles>]\n"
                "       file [--help]\n"
            )
            self.exit_code = 1
            return
        # file pads every name to the longest one unless told not to (-N).
        pad = 0 if ("N" in flags or "--no-pad" in self.args) else max(len(t) for t in targets) + 1
        for t in targets:
            p = self.fs.resolve_path(t, self.cwd)
            if not follow and self.fs.islink(p):
                desc = f"symbolic link to {self.fs.link_text(p)}"
            elif not self.fs.exists(p):
                desc = f"cannot open `{t}' (No such file or directory)"
            elif self.fs.isdir(p):
                node = self.fs.getfile(p)
                sticky = bool(node and node[fs.A_MODE] & pystat.S_ISVTX)
                desc = "sticky, directory" if sticky else "directory"
            elif (node := self.fs.getfile(p)) is not None and node[fs.A_TYPE] in (
                fs.T_CHR,
                fs.T_BLK,
            ):
                major, minor = devices.device_number(p) or (0, 0)
                special = "character" if node[fs.A_TYPE] == fs.T_CHR else "block"
                desc = f"{special} special ({major}/{minor})"
            else:
                desc = self._describe(self.fs.file_contents(p))
            label = f"{t}:".ljust(pad) if pad else f"{t}:"
            self.write(f"{desc}\n" if brief else f"{label} {desc}\n")

    @staticmethod
    def _describe(raw: bytes) -> str:
        if raw[:4] == b"\x7fELF":
            from cowrie.shell.elfsynth import describe

            return describe(raw)
        if not raw:
            return "empty"
        if raw[:2] == b"#!":
            interp = raw[2:].split(b"\n", 1)[0].strip().split()
            prog = posixpath.basename(interp[-1] if interp and interp[0].endswith(b"env") and len(interp) > 1 else (interp[0] if interp else b"")).decode("latin-1")
            kind = {
                "sh": "POSIX shell script",
                "dash": "POSIX shell script",
                "bash": "Bourne-Again shell script",
                "zsh": "Paul Falstad's zsh script",
                "perl": "Perl script text",
            }.get(prog)
            if kind is None and prog.startswith("python"):
                kind = "Python script"
            if kind is None:
                kind = f"a {prog} script" if prog else "a script"
            return f"{kind}, ASCII text executable" if kind != "Perl script text" else "Perl script text executable"
        if raw[:2] == b"\x1f\x8b":
            return "gzip compressed data, from Unix"
        if raw[:4] == b"PK\x03\x04":
            return "Zip archive data, at least v2.0 to extract"
        if raw[:3] == b"BZh":
            return "bzip2 compressed data, block size = 900k"
        if raw[:6] == b"\xfd7zXZ\x00":
            return "XZ compressed data, checksum CRC64"
        if len(raw) >= 4096 and raw[4086:4096] == b"SWAPSPACE2":
            import struct
            import uuid

            version, last_page, nr_bad = struct.unpack_from("<III", raw, 1024)
            swap_uuid = uuid.UUID(bytes=raw[1036:1052])
            label_raw = raw[1052:1068].split(b"\x00", 1)[0]
            label_str = (
                f"LABEL={label_raw.decode('latin-1')}"
                if label_raw
                else "no label"
            )
            return (
                f"Linux swap file, 4k page size, little endian, "
                f"version {version}, size {last_page} pages, "
                f"{nr_bad} bad pages, {label_str}, UUID={swap_uuid}"
            )
        if len(raw) > 262 and raw[257:262] == b"ustar":
            return "POSIX tar archive (GNU)"
        sample = raw[:8192]
        if b"\x00" in sample:
            return "data"
        try:
            text = sample.decode("utf-8")
        except UnicodeDecodeError:
            return "ISO-8859 text" if all(b >= 0x20 or b in (9, 10, 13) for b in sample) else "data"
        kind = "ASCII text" if text.isascii() else "Unicode text, UTF-8 text"
        if any(len(line) > 300 for line in text.split("\n")):
            kind += ", with very long lines"
        if not text.endswith("\n") and "\n" not in text:
            kind += ", with no line terminators"
        return kind


class Command_gzip(HoneyPotCommand):
    consumes_stdin = True
    decompress_default: bool = False
    stdout_default: bool = False

    def call(self) -> None:
        decompress = self.decompress_default
        to_stdout = self.stdout_default
        keep = False
        test = False
        listing = False
        force = False
        files: list[str] = []
        prog = "zcat" if self.stdout_default else ("gunzip" if self.decompress_default else "gzip")
        for a in self.args:
            if a == "-" or not a.startswith("-"):
                files.append(a)
            elif a.startswith("--"):
                if a in ("--version",):
                    self.write(
                        "gzip 1.10\nCopyright (C) 2018 Free Software Foundation, Inc.\n"
                        "Copyright (C) 1993 Jean-loup Gailly.\n"
                        "This is free software.  You may redistribute copies of it under the terms of\n"
                        "the GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\n"
                        "There is NO WARRANTY, to the extent permitted by law.\n\n"
                        "Written by Jean-loup Gailly.\n"
                    )
                    return
                if a == "--help":
                    self.write(f"Usage: {prog} [OPTION]... [FILE]...\nCompress or uncompress FILEs (by default, compress FILES in-place).\n")
                    return
                decompress |= a in ("--decompress", "--uncompress")
                to_stdout |= a in ("--stdout", "--to-stdout")
                keep |= a == "--keep"
                test |= a == "--test"
                listing |= a == "--list"
                force |= a == "--force"
            else:
                # Short flags may be clustered: -dc, -cd, -dkf ...
                decompress |= "d" in a[1:]
                to_stdout |= "c" in a[1:]
                keep |= "k" in a[1:]
                test |= "t" in a[1:]
                listing |= "l" in a[1:]
                force |= "f" in a[1:]
                if "V" in a[1:]:
                    self.write("gzip 1.10\n")
                    return
        if test or listing:
            self._test_or_list(files, listing)
            return
        if not files:
            data = self.input_data or b""
            try:
                out = _gunzip_bounded(data) if decompress else gzip.compress(data)
                self.writeBytes(out)
            except Exception:
                self.errorWrite("gzip: stdin: not in gzip format\n")
                self.exit_code = 1
            return
        for f in files:
            p = self.fs.resolve_path(f, self.cwd)
            if not self.fs.exists(p) or self.fs.isdir(p):
                self.errorWrite(f"gzip: {f}: No such file or directory\n")
                self.exit_code = 1
                continue
            suffix = next((x for x in (".gz", ".tgz", ".taz", ".z", "-gz", ".Z") if p.endswith(x)), None)
            if decompress and not to_stdout and suffix is None:
                self.errorWrite(f"gzip: {f}: unknown suffix -- ignored\n")
                self.exit_code = 2
                continue
            if not decompress and not to_stdout and p.endswith((".gz", ".tgz")) and not force:
                self.errorWrite(f"gzip: {f} already has {'.gz' if p.endswith('.gz') else '.tgz'} suffix -- unchanged\n")
                self.exit_code = 2
                continue
            raw = self.fs.file_contents(p)
            try:
                out = _gunzip_bounded(raw) if decompress else gzip.compress(raw)
            except Exception:
                self.errorWrite(f"gzip: {f}: not in gzip format\n")
                self.exit_code = 1
                continue
            if to_stdout:
                self.writeBytes(out)
            else:
                if decompress:
                    repl = ".tar" if suffix in (".tgz", ".taz") else ""
                    dest = p[: -len(suffix or ".gz")] + repl
                    dest_disp = f[: -len(suffix or ".gz")] + repl
                else:
                    dest, dest_disp = p + ".gz", f + ".gz"
                if self.fs.exists(dest) and not force:
                    self.errorWrite(f"gzip: {dest_disp} already exists;\tnot overwritten\n")
                    self.exit_code = 2
                    continue
                try:
                    self.fs.mkfile(dest, self.user["uid"], self.user["gid"], len(out), 33188)
                except fs.OperationNotPermitted:
                    self.errorWrite(f"gzip: {dest_disp}: Operation not permitted\n")
                    self.exit_code = 1
                    continue
                fobj = self.fs.getfile(dest)
                if fobj is not None:
                    fobj[fs.A_CONTENTS] = out
                    fobj[fs.A_SIZE] = len(out)
                if not keep:
                    try:
                        self.fs.remove(p)
                    except Exception:
                        pass


    def _test_or_list(self, files: list[str], listing: bool) -> None:
        """gzip -t (check integrity, change nothing) and gzip -l."""
        if listing:
            self.write("         compressed        uncompressed  ratio uncompressed_name\n")
        tot_c = tot_u = 0
        for f in files or ["-"]:
            if f == "-":
                raw = self.input_data or b""
                shown = "stdin"
            else:
                p = self.fs.resolve_path(f, self.cwd)
                if not self.fs.exists(p) or self.fs.isdir(p):
                    self.errorWrite(f"gzip: {f}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                raw = self.fs.file_contents(p)
                shown = f
            try:
                out = _gunzip_bounded(raw)
            except EOFError:
                self.errorWrite(f"gzip: {shown}: unexpected end of file\n")
                self.exit_code = 1
                continue
            except Exception:
                self.errorWrite(f"gzip: {shown}: not in gzip format\n")
                self.exit_code = 1
                continue
            if listing:
                size_u = int.from_bytes(raw[-4:], "little") if len(raw) >= 4 else len(out)
                ratio = (1 - len(raw) / size_u) * 100 if size_u else 0.0
                name = shown[:-3] if shown.endswith(".gz") else (shown[:-4] + ".tar" if shown.endswith(".tgz") else shown)
                self.write(f"{len(raw):>19} {size_u:>19} {ratio:5.1f}% {name}\n")
                tot_c += len(raw)
                tot_u += size_u


class Command_gunzip(Command_gzip):
    decompress_default = True


class Command_zcat(Command_gzip):
    decompress_default = True
    stdout_default = True


class Command_xargs(HoneyPotCommand):
    consumes_stdin = True

    def start(self) -> None:
        idx = 0
        replace: str | None = None
        while idx < len(self.args) and self.args[idx].startswith("-"):
            opt = self.args[idx]
            idx += 1
            if opt == "-I" and idx < len(self.args):
                replace = self.args[idx]
                idx += 1
            elif opt.startswith("-I") and len(opt) > 2:
                replace = opt[2:]
            elif opt.startswith("--replace="):
                replace = opt[len("--replace=") :]
            elif opt in ("-n", "-P", "-d") and idx < len(self.args):
                idx += 1
            elif opt == "--":
                break
        cmd_parts = self.args[idx:] or ["echo"]
        text = (self.input_data or b"").decode("utf-8", errors="replace")
        if replace is not None:
            # -I: one command per input line, each placeholder substituted.
            stdin_tokens = [ln.lstrip() for ln in text.splitlines() if ln.strip()]
        else:
            stdin_tokens = text.split()
        if not stdin_tokens and ("-r" in self.args or replace is not None):
            self.exit()
            return
        cmd = cmd_parts[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"xargs: {cmd}: No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return
        if replace is not None:
            invocations = [
                [part.replace(replace, item) for part in cmd_parts]
                for item in stdin_tokens[:_XARGS_MAX_ITEMS]
            ]
            if len(invocations) > 1:
                # Several commands run in sequence through a quoted sh -c
                # script, so items are passed literally, never re-parsed.
                shclass = self.protocol.getCommand("sh", ["/bin"], self.cwd)
                if shclass:
                    script = "\n".join(shlex.join(argv) for argv in invocations)
                    sh_args = ["-c", script]
                    pp = PipeProtocol(
                        self.protocol,
                        shclass,
                        sh_args,
                        b"",
                        self.pp.targets,
                        cwd=self.cwd,
                        user=self.user,
                    )
                    pp.argv0 = "sh"
                    self.exec_command(pp, shclass, *sh_args)
                    return
            full_args = invocations[0][1:]
        else:
            full_args = cmd_parts[1:] + stdin_tokens
        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            full_args,
            b"",
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.argv0 = cmd
        self.exec_command(pp, cmdclass, *full_args)


for _name, _cls in (
    ("stat", Command_stat),
    ("sysctl", Command_sysctl),
    ("pgrep", Command_pgrep),
    ("pkill", Command_pkill),
    ("killall", Command_killall),
    ("timeout", Command_timeout),
    ("dpkg", Command_dpkg),
    ("dpkg-query", Command_dpkg),
    ("dpkg-deb", Command_dpkg_deb),
    ("lsof", Command_lsof),
    ("file", Command_file),
    ("gzip", Command_gzip),
    ("gunzip", Command_gunzip),
    ("zcat", Command_zcat),
    ("xargs", Command_xargs),
):
    commands[_name] = _cls
    commands[f"/usr/bin/{_name}"] = _cls
    commands[f"/bin/{_name}"] = _cls
    if _name in ("sysctl", "lsof"):
        commands[f"/usr/sbin/{_name}"] = _cls
        commands[f"/sbin/{_name}"] = _cls
