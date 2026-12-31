# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import functools
import os
import random
import socket
import time
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from twisted.conch import recvline
from twisted.conch.insults import insults
from twisted.internet import defer
from twisted.internet.protocol import connectionDone
from twisted.logger import Logger
from twisted.protocols.policies import TimeoutMixin

import cowrie.commands
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import list_data_files, read_data_bytes
from cowrie.shell import command, devices, fs, honeypot, instance_state, procfs
from cowrie.shell.script import run_script_file

if TYPE_CHECKING:
    from twisted.python import failure

    from cowrie.core.events import EventLog


@functools.cache
def boot_offset() -> float:
    """Seconds between the emulated machine's boot and cowrie's start, from
    [honeypot] boot_offset. Unset, it is chosen once per process between one
    and ninety days, so a restarted honeypot does not report seconds of
    uptime and installs do not share one value."""
    configured = CowrieConfig.getint("honeypot", "boot_offset", fallback=-1)
    if configured >= 0:
        return float(configured)
    return float(random.randint(86400, 90 * 86400))


@functools.cache
def bundled_text_commands() -> list[str]:
    """Paths, relative to /, of the bundled commands that print canned
    output."""
    return list_data_files("txtcmds")


_ELF_ANALYSIS = defer.DeferredSemaphore(1)


class HoneyPotBaseProtocol(insults.TerminalProtocol, TimeoutMixin):
    """
    Base protocol for interactive and non-interactive use
    """

    _log = Logger()

    # The session's event emitter, set from the transport in connectionMade.
    events: EventLog

    # True once end_process() has run. Class-level so it holds even for
    # instances created without __init__ (tests).
    _process_ended: bool = False

    commands: ClassVar[dict[str, type[command.HoneyPotCommand]]] = {}
    for c in cowrie.commands.command_modules:
        try:
            module = import_module(f"cowrie.commands.{c}")
            commands.update(module.commands)
        except ImportError:
            _log.failure("Failed to import command {cmd}", cmd=c)

    def __init__(self, avatar):
        self.user = avatar
        self.environ = avatar.environ
        self.hostname: str = self.user.server.hostname
        self.fs = self.user.server.fs
        # The stdio wiring being handed to the command now starting, which the
        # command keeps as its own (HoneyPotCommand.pp). It stays set to the
        # most recently started command's afterwards, which is what a capture
        # shell reads to collect a command's captured output. Only ever one at
        # a time: commands run strictly in sequence.
        self.pp = None
        self.logintime: float
        self.realClientIP: str
        self.realClientPort: int
        self.kippoIP: str
        self.kippoIPv6: str = ""
        self.clientIP: str
        self.sessionno: int
        self.factory = None

        self.data = None
        self.password_input = False
        self.cmdstack = []
        # The last process ID handed out in this session. Each new shell takes
        # the next one, so $$ grows the way PIDs do on a busy host.
        self.last_pid: int = random.randint(2000, 30000)
        # A PID set aside for the next process: the one a backgrounded
        # command will get ($!), or the PID an exec keeps.
        self.reserved_pid: int | None = None
        # How many backgrounded statements are running: inside one, sleep
        # does not hold up the session (bash would not wait for it).
        self.background_depth: int = 0
        # The session's sshd processes: privileged monitor (login_pid) and
        # user child (login_pid + 1), which is the parent of the login shell.
        self.login_pid: int = self.next_pid()
        # Reserve login_pid + 1 so the login shell's PID never collides with it.
        self.last_pid = max(self.last_pid, self.login_pid + 1)
        _server = getattr(getattr(self, "user", None), "server", None)
        if getattr(_server, "last_pid", None) is not None:
            _server.last_pid = max(_server.last_pid, self.login_pid + 1)

    def next_pid(self) -> int:
        """Allocate a process ID for a new process in this session, from
        the machine's counter when there is one."""
        server = getattr(getattr(self, "user", None), "server", None)
        allocate = getattr(server, "next_pid", None)
        if callable(allocate):
            pid = allocate()
            if isinstance(pid, int):
                self.last_pid = pid
                return pid
        self.last_pid += random.randint(1, 8)
        return self.last_pid

    def process_pid(self) -> int:
        """The PID for a new process: a reserved one if set, else the next."""
        pid = self.reserved_pid
        if pid is not None:
            self.reserved_pid = None
            return pid
        return self.next_pid()

    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need provide how we grab
        the proper transport to access underlying SSH information. Meant to be
        overridden for other protocols.
        """
        return self.terminal.transport.session.conn.transport

    def connectionMade(self) -> None:
        pt = self.getProtoTransport()

        self.factory = pt.factory
        # The session's event emitter, owned by the transport. Kept across
        # connectionLost so a command's deferred callback that outlives the
        # session (a download completing after disconnect) can still emit an
        # attributed, late-flagged event.
        self.events = pt.events
        self.sessionno = pt.transport.sessionno
        self.realClientIP = pt.transport.getPeer().host
        self.realClientPort = pt.transport.getPeer().port
        self.logintime = time.time()

        self.events.dispatch("cowrie.session.params", "", arch=self.user.server.arch)
        self._server = self.user.server
        procfs.track_protocol(self)
        session = functools.partial(procfs.session_generator, self)
        self.fs.generated_files["/proc/uptime"] = session(lambda p: p.proc_uptime())
        self.fs.generated_files["/proc/loadavg"] = session(lambda p: p.proc_loadavg())
        # Character devices: reads return their endless stream, cut to a
        # size that serves head -c, dd count=N and od -N.
        self.fs.generated_files["/dev/zero"] = lambda: bytes(1 << 20)
        self.fs.generated_files["/dev/urandom"] = lambda: os.urandom(1 << 20)
        self.fs.generated_files["/dev/random"] = lambda: os.urandom(1 << 20)
        self.fs.generated_files["/dev/null"] = lambda: b""
        devices.stamp_boot_times(self.fs, self.boot_time())
        for path, generate in (
            ("/proc/self/stat", procfs.self_stat),
            ("/proc/self/status", procfs.self_status),
            ("/proc/self/cmdline", procfs.self_cmdline),
            ("/proc/self/comm", procfs.self_comm),
            ("/proc/self/cgroup", procfs.self_cgroup),
            ("/proc/self/loginuid", procfs.self_loginuid),
            ("/proc/self/sessionid", procfs.self_sessionid),
            ("/proc/self/environ", procfs.self_environ),
            ("/proc/self/maps", procfs.self_maps),
            ("/proc/self/limits", procfs.self_limits),
        ):
            self.fs.generated_files[path] = session(generate, needs_process=True)
        self.fs.generated_files["/proc/1/cgroup"] = procfs.init_cgroup
        self.fs.generated_files["/proc/1/environ"] = session(procfs.init_environ)
        self.fs.generated_files["/proc/1/limits"] = session(procfs.self_limits)
        procfs.populate_proc_links(self)
        for path, generate in (
            ("/proc/sys/kernel/hostname", procfs.kernel_hostname),
            ("/proc/sys/kernel/random/boot_id", procfs.boot_id),
            ("/proc/meminfo", procfs.meminfo),
            ("/proc/self/mountinfo", procfs.self_mountinfo),
            ("/proc/self/mounts", procfs.self_mounts),
            ("/proc/1/mountinfo", procfs.self_mountinfo),
            ("/proc/1/mounts", procfs.self_mounts),
            ("/swap.img", procfs.swap_image),
        ):
            self.fs.generated_files[path] = session(generate)
        self.fs.generated_files["/proc/sys/kernel/osrelease"] = procfs.kernel_osrelease
        self.fs.generated_files["/proc/sys/kernel/version"] = procfs.kernel_version_string
        self.fs.generated_files["/proc/sys/kernel/random/uuid"] = procfs.random_uuid
        from cowrie.shell import procwrite

        procwrite.register_all(self)

        idle_timeout = CowrieConfig.getint("honeypot", "idle_timeout", fallback=180)
        self.setTimeout(idle_timeout)

        # Source IP of client in user visible reports (can be fake or real)
        self.clientIP = CowrieConfig.get(
            "honeypot", "fake_addr", fallback=self.realClientIP
        )

        # Source IP of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ip"):
            self.kippoIP = CowrieConfig.get("honeypot", "internet_facing_ip")
        else:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("8.8.8.8", 80))
                    self.kippoIP = s.getsockname()[0]
            except Exception:
                self.kippoIP = "192.168.0.1"

        # IPv6 GUA of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ipv6"):
            self.kippoIPv6 = CowrieConfig.get("honeypot", "internet_facing_ipv6")
        else:
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.connect(
                        ("2001:4860:4860::8888", 80)
                    )  # NOSONAR - probe target to detect host GUA, not a secret
                    addr = s.getsockname()[0]
                    # Only use GUA, not link-local
                    self.kippoIPv6 = addr if not addr.lower().startswith("fe80") else ""
            except Exception:
                self.kippoIPv6 = ""

    def end_process(self, code: int) -> None:
        """
        End the session's process with exit status ``code``, once.

        Every path that ends the process comes through here: the exec queue
        draining, ``exit``, ``exec``, EOF, a command finishing with no shell
        left, and the idle timeout. Only the first call reaches the channel.
        A later one would report a second, possibly different, exit status:
        a channel EOF that arrives after an exec command already finished
        reaches the finished shell still on the cmdstack, and input queued
        behind ``exit`` is still read before a telnet connection closes.
        """
        if self._process_ended:
            return
        self._process_ended = True
        terminal = self.terminal
        if terminal is None or terminal.transport is None:
            # The client already disconnected: there is no channel to tell.
            return
        terminal.transport.processEnded(command.process_status(code))

    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        self.end_process(1)

    def connectionLost(self, reason: failure.Failure = connectionDone) -> None:
        """
        Called when the connection is shut down.
        Clear any circular references here, and any external references to
        this Protocol. The connection has been closed.
        """
        self.setTimeout(None)
        insults.TerminalProtocol.connectionLost(self, reason)
        self.terminal = None  # (this should be done by super above)
        for cmd in self.cmdstack:
            if isinstance(cmd, command.HoneyPotCommand):
                cmd.connectionLost()
            elif isinstance(cmd, honeypot.HoneyPotShell) and getattr(
                cmd, "_proc_registered", False
            ):
                # /proc/<pid>/ callbacks capture this protocol; drop them
                # before the shared filesystem outlives the session.
                procfs.unregister_shell_proc(self, cmd)
                cmd._proc_registered = False
        server = getattr(self, "_server", None)
        if server is not None:
            procfs.untrack_protocol(self, server)
        self.cmdstack = []
        self.fs = None
        self.pp = None
        self.user = None
        self.environ = None

    def txtcmd(self, txt: bytes) -> object:
        class Command_txtcmd(command.HoneyPotCommand):
            def call(self):
                self.writeBytes(txt)

        return Command_txtcmd

    def scriptcmd(self, path: str, name: str) -> object:
        """Return a command class that executes a shell script from the virtual filesystem."""

        class Command_scriptcmd(command.HoneyPotCommand):
            # Set when the program holds the terminal for a while; it then
            # exits from a timer rather than as soon as call() returns.
            _waiting = False

            def start(self) -> None:
                self.call()
                if not self._waiting:
                    self.exit()

            def call(self):
                # Running ./file or /path/file: the kernel rejects a binary with
                # ENOEXEC ("cannot execute binary file"); a shell script is run
                # through the parser (the shebang is parsed as a comment).
                prefix = self.shell.error_prefix()
                # exec() refuses a file without an applicable execute bit
                # (EACCES) before it looks at the contents.
                if not self.fs.is_executable(path, self.user["uid"], self.user["gid"]):
                    self.errorWrite(f"{prefix}{name}: Permission denied\n")
                    self.exit_code = 126
                    return
                from cowrie.shell import fs as _fs

                fnode = self.fs.getfile(path)
                is_uploaded = fnode is not None and (
                    bool(fnode[_fs.A_REALFILE]) or bool(fnode[_fs.A_CONTENTS])
                )
                if fnode is not None and not is_uploaded and fnode[_fs.A_SIZE] > 0:
                    # A stock binary from the base filesystem without a command
                    # emulation or txtcmd: return authentic Ubuntu 22.04 usage
                    # for known binaries when invoked with no-args / --help /
                    # --version / unknown option, otherwise exit 0 silently.
                    import posixpath as _posixpath
                    from cowrie.shell import stock_usage as _stock_usage

                    cmd_input = " ".join([name, *self.args]) if self.args else name
                    self.protocol.events.dispatch(
                        "cowrie.command.success",
                        "Stock unimplemented binary: %(input)s",
                        input=cmd_input,
                        path=path,
                        stock_unimplemented=True,
                    )
                    usage_res = _stock_usage.lookup(
                        _posixpath.basename(path),
                        list(self.args),
                        argv0=getattr(self.pp, "argv0", None) or name,
                        path=path,
                    )
                    if usage_res is not None:
                        out_s, err_s, rc = usage_res
                        # The one table entry using both streams (getent with
                        # no arguments) writes its error before the hint.
                        if err_s:
                            self.errorWrite(err_s)
                        if out_s:
                            self.write(out_s)
                        self.exit_code = rc
                    else:
                        self.exit_code = 0
                    return
                try:
                    raw = self.fs.file_contents(path)
                except Exception:
                    raw = b""
                from cowrie.commands import fetch as _fetch

                known = _fetch.identify(raw) if raw else None
                if known is None:
                    from cowrie.commands import pkgbin as _pkgbin

                    known = _pkgbin.lookup(self.protocol, path)
                if known is not None:
                    # A tool we emulate, unpacked from its release or
                    # installed from a package: run the emulation instead
                    # of a silent job or the script through our shell.
                    sub = known(self.protocol, *self.args)
                    sub.write = self.write  # type: ignore[method-assign]
                    sub.errorWrite = self.errorWrite  # type: ignore[method-assign]
                    sub.input_data = getattr(self, "input_data", None)
                    sub.call()
                    self.exit_code = getattr(sub, "exit_code", 0)
                    return
                if is_uploaded and raw[:4] == b"\x7fELF":
                    if self._try_emulate_elf(path, raw, prefix, fnode):
                        return
                    self._start_job(path, raw, fnode)
                    return
                run_script_file(
                    self,
                    path,
                    name=name,
                    args=self.args,
                    not_found_message=f"{prefix}{name}: No such file or directory\n",
                    binary_message=(
                        f"{prefix}{name}: cannot execute binary file: "
                        "Exec format error\n"
                    ),
                )

            def connectionLost(self) -> None:
                self._lost = True
                super().connectionLost()

            def _try_emulate_elf(
                self, path: str, raw: bytes, prefix: str, fnode: Any = None
            ) -> bool:
                """Handle foreign-arch ELF errors and safe Unicorn emulation of small static probes.

                Returns True when the command is handled here: either at once
                (Exec format error) or by an emulation request running off the
                reactor thread, which finishes the command (or falls back to
                ``_start_job``) when the daemon answers.
                """
                import posixpath
                from cowrie.commands import ps as psmod
                from cowrie.core.node_profile import veneer_profile
                from cowrie.shell import elfemu
                from twisted.internet import threads

                prof = veneer_profile()
                if prof.get("services", {}).get("elf_emulation") is False:
                    return False

                cls = elfemu.classify_elf(raw)
                if cls.action != "emulate":
                    self._analyze_elf(raw, cls)
                if cls.action == "exec_format_error":
                    self.errorWrite(
                        f"{prefix}{name}: cannot execute binary file: Exec format error\n"
                    )
                    self.exit_code = 126
                    return True
                if cls.action != "emulate":
                    import hashlib

                    self.protocol.events.dispatch(
                        "cowrie.elf.skipped",
                        "ELF not emulated (%(arch)s, %(reason)s, %(size)d bytes)",
                        sha256=hashlib.sha256(raw).hexdigest(),
                        arch=str(cls.arch),
                        reason=str(cls.reason),
                        size=len(raw),
                    )
                    return False

                vfiles: dict[str, bytes] = {}
                for vpath in (
                    "/etc/os-release",
                    "/etc/hostname",
                    "/proc/version",
                    "/proc/uptime",
                    "/proc/cpuinfo",
                    "/sys/class/dmi/id/sys_vendor",
                    "/sys/class/dmi/id/product_name",
                    "/sys/class/dmi/id/bios_vendor",
                    "/sys/class/dmi/id/board_vendor",
                ):
                    try:
                        vfiles[vpath] = self.fs.file_contents(vpath)[:65536]
                    except Exception:
                        pass
                from cowrie.commands.uname import kernel_build_string, kernel_version

                vfiles["/proc/sys/kernel/osrelease"] = f"{kernel_version()}\n".encode()
                vfiles["/proc/sys/kernel/version"] = f"{kernel_build_string()}\n".encode()

                emu_pid = int(self.pid)
                emu_uid = int(self.user["uid"])
                emu_argv = [name, *self.args]
                procs: list[dict[str, Any]] = []
                seen_self = False
                try:
                    for r in psmod.process_table(self):
                        rpid = int(r["pid"])
                        if rpid == emu_pid:
                            seen_self = True
                            procs.append(
                                {
                                    "pid": emu_pid,
                                    "ppid": int(r["ppid"]),
                                    "uid": emu_uid,
                                    "comm": posixpath.basename(name)[:15],
                                    "args": " ".join(emu_argv)[:256],
                                    "state": "R",
                                }
                            )
                        else:
                            procs.append(
                                {
                                    "pid": rpid,
                                    "ppid": int(r["ppid"]),
                                    "uid": int(r["uid"]),
                                    "comm": str(r["comm"])[:15],
                                    "args": str(r["args"])[:256],
                                    "state": (str(r["stat"]) or "S")[0],
                                }
                            )
                except Exception:
                    procs = []
                if not seen_self:
                    procs.append(
                        {
                            "pid": emu_pid,
                            "ppid": int(self.ppid),
                            "uid": emu_uid,
                            "comm": posixpath.basename(name)[:15],
                            "args": " ".join(emu_argv)[:256],
                            "state": "R",
                        }
                    )

                # The daemon round trip can take seconds: never block the
                # reactor on it.
                self._waiting = True
                d = threads.deferToThread(
                    elfemu.emulate_via_socket,
                    raw,
                    argv=emu_argv,
                    hostname=self.protocol.hostname,
                    cwd=self.cwd,
                    uid=emu_uid,
                    gid=int(self.user["gid"]),
                    pid=emu_pid,
                    vfiles=vfiles,
                    procs=procs,
                )
                d.addErrback(
                    lambda f: elfemu.EmuResult("error", error=f"thread:{f.getErrorMessage()}")
                )
                d.addCallback(self._emu_finished, path, raw, fnode, str(cls.arch), emu_uid)
                d.addErrback(self._emu_crashed)
                return True

            def _emu_crashed(self, f: failure.Failure) -> None:
                from twisted.python import log as twisted_log

                twisted_log.err(f, "ELF emulation result handling failed")
                if not getattr(self, "_lost", False) and not self.exited:
                    self.exit(126)

            def _emu_finished(
                self,
                res: Any,
                path: str,
                raw: bytes,
                fnode: Any,
                arch: str,
                emu_uid: int,
            ) -> None:
                if getattr(self, "_lost", False) or self.exited:
                    return
                self._waiting = False
                if self._apply_emu_result(res, raw, arch, emu_uid):
                    self.exit()
                    return
                self._start_job(path, raw, fnode)
                if not self._waiting:
                    self.exit()

            def _apply_emu_result(self, res: Any, raw: bytes, arch: str, emu_uid: int) -> bool:
                import hashlib
                from cowrie.commands import ps as psmod

                if res.kills and emu_uid == 0 and res.status in ("ok", "timeout"):
                    server = self.protocol.user.server
                    for kpid, ksig in res.kills:
                        if kpid > 2 and ksig not in (0, 18):
                            psmod.kill_host_process(server, kpid)
                if res.status in ("ok", "timeout", "error") and res.error != "daemon_unavailable":
                    self.protocol.events.dispatch(
                        "cowrie.elf.emulated",
                        (
                            "ELF emulated (%(arch)s, status=%(status)s, rc=%(exit_code)d, "
                            "stdout=%(stdout_len)dB, connects=%(connects)s)"
                        ),
                        sha256=hashlib.sha256(raw).hexdigest(),
                        arch=arch,
                        status=str(res.status),
                        exit_code=int(res.exit_code),
                        stdout_len=len(res.stdout),
                        syscalls=[str(s) for s in res.syscalls[:32]],
                        connects=[str(c) for c in res.connects[:16]],
                        forks=int(res.forks),
                        kills=[[int(p), int(s)] for p, s in res.kills[:32]],
                    )
                if res.status == "ok":
                    if res.stdout:
                        self.writeBytes(res.stdout)
                    if res.stderr:
                        self.errorWrite(res.stderr.decode("utf-8", errors="replace"))
                    self.exit_code = res.exit_code
                    return True
                return False

            def _analyze_elf(self, raw: bytes, cls: Any) -> None:
                """Read a binary we will not emulate for what it says about
                itself (pools, wallets, algorithms, C2 addresses), off the
                reactor thread: log it, and make the job it runs as the kind
                it turned out to be."""
                import hashlib

                from cowrie.shell import elfstatic
                from cowrie.shell import jobs as jobmod
                from twisted.internet import threads

                def done(found: dict[str, Any]) -> None:
                    self._static_kind = found["kind"]
                    job = getattr(self, "_job", None)
                    if job is not None:
                        server = self.protocol.user.server
                        jobmod.reclassify(
                            job,
                            found["kind"],
                            gpus=jobmod.free_gpus(server, list(job.get("argv") or ())),
                            nproc=procfs.cpu_count(self.fs),
                        )
                    if not elfstatic.has_indicators(found):
                        return
                    self.protocol.events.dispatch(
                        "cowrie.elf.analyzed",
                        "ELF indicators: %(pools)s %(wallets)s %(families)s",
                        sha256=hashlib.sha256(raw).hexdigest(),
                        arch=str(cls.arch),
                        reason=str(cls.reason),
                        **found,
                    )

                def failed(f: Any) -> None:
                    from twisted.python import log as twisted_log

                    twisted_log.err(f, "static ELF analysis failed")

                # One at a time: a flood of uploads queues here instead of
                # filling the reactor's thread pool.
                d = _ELF_ANALYSIS.run(threads.deferToThread, elfstatic.analyze, raw)
                d.addCallback(done)
                d.addErrback(failed)

            def _start_job(self, path: str, raw: bytes, fnode: Any) -> None:
                """Run an uploaded program as a job on the host.

                Started with "&" (or under setsid / nohup) it keeps running
                as a background process. Run in the foreground, a program
                that says it stops within a minute (``--deadline 6``) holds
                the terminal that long and is gone; anything else is taken to
                daemonize, as most bots and miners do: the command returns at
                once and the process lives on with no terminal.
                """
                from cowrie.shell import jobs as jobmod

                server = self.protocol.user.server
                argv = [name, *self.args]
                detached = bool(getattr(self.pp, "detached", False))
                backgrounded = getattr(self.protocol, "background_depth", 0) > 0
                tty = (
                    "pts/0"
                    if getattr(self.protocol.terminal, "has_pty", False)
                    else "?"
                )
                life = jobmod.lifetime(argv)
                if not (backgrounded or detached or getattr(self.pp, "nohup", False)):
                    if life is not None and life <= jobmod.FOREGROUND_WAIT_LIMIT:
                        self._waiting = True
                        self.callLater(life, self.exit, 0)
                        return
                    # Daemonized: the forked child lives on, detached.
                    detached = True
                    pid = self.protocol.next_pid()
                else:
                    pid = self.pid
                job = jobmod.new_job(
                    kind=getattr(self, "_static_kind", None),
                    gpus=jobmod.free_gpus(server, argv),
                    pid=pid,
                    ppid=self.ppid,
                    user=str(self.user["username"]),
                    argv=argv,
                    path=path,
                    size=len(raw) if raw else int(fnode[_fs.A_SIZE]) if fnode else 0,
                    tty=tty,
                    detached=detached,
                    nproc=procfs.cpu_count(self.fs),
                )
                # A terminal belongs to the session that ran the job; seen
                # from another session it is gone ("?").
                job["session"] = id(self.protocol)
                if len(jobmod.alive(server)) >= 16:
                    del server.simulated_gpu_jobs[0]
                server.simulated_gpu_jobs.append(job)
                self._job = job
                self.exit_code = 0

        return Command_scriptcmd

    def isCommand(self, cmd):
        """
        Check if cmd (the argument of a command) is a command, too.
        """
        return True if cmd in self.commands else False

    def getCommand(self, cmd, paths, cwd):
        if not cmd.strip():
            return None
        path = None
        if cmd in self.commands:
            return self.commands[cmd]
        if cmd[0] in (".", "/"):
            path = self.fs.resolve_path(cmd, cwd)
            if not self.fs.exists(path):
                return None
        else:
            for i in [f"{self.fs.resolve_path(x, cwd)}/{cmd}" for x in paths if x]:
                if self.fs.exists(i):
                    path = i
                    break

        if path is None:
            return None

        emulation = self._emulation(path)
        if emulation is not None:
            return emulation

        output = self._text_command_output(path)
        if output is not None:
            return self.txtcmd(output)

        if self.fs.isfile(path):
            # bash names a command typed with a slash as typed, and one found
            # through PATH by its full path.
            return self.scriptcmd(path, cmd if "/" in cmd else path)

        self._log.info("Can't find command {cmd}", cmd=cmd)
        return None

    def _same_file(self, a: str, b: str) -> bool:
        """Whether two paths reach one node of the fake filesystem, as
        /bin/cat and /usr/bin/cat do through the /bin -> usr/bin symlink."""
        node = self.fs.getfile(a)
        return node is not None and node is self.fs.getfile(b)

    def _emulation(self, path: str) -> type[command.HoneyPotCommand] | None:
        """The emulated command registered under any path to this file, or
        under the original a copy or hard link of it was made from (cp
        /bin/uname /tmp/x runs as uname until something is written over it)."""
        emulation = self._registered_emulation(path)
        if emulation is not None:
            return emulation
        node = self.fs.getfile(path)
        if node is None:
            return None
        origin = self.fs.content_origin(path, node)
        original = self.fs.getfile(origin) if origin != path else None
        if (
            original is not None
            and original is not node
            and original[fs.A_SIZE] == node[fs.A_SIZE]
            and original[fs.A_REALFILE] == node[fs.A_REALFILE]
        ):
            return self._registered_emulation(origin)
        return self._emulation_by_contents(path, node)

    def _emulation_by_contents(
        self, path: str, node: Any
    ) -> type[command.HoneyPotCommand] | None:
        """The emulated command whose binary this file is a byte-for-byte
        copy of (`cat /bin/uname > x`, a full dd, a copy written by a
        script). Only same-size stock binaries are compared, so an unrelated
        file costs one dict lookup."""
        size = node[fs.A_SIZE]
        if node[fs.A_TYPE] != fs.T_FILE or not size:
            return None
        if not (isinstance(node[fs.A_CONTENTS], bytes) or node[fs.A_REALFILE]):
            return None
        candidates = self._emulations_by_size().get(size)
        if not candidates:
            return None
        try:
            data = self.fs.file_contents(path)
        except Exception:
            return None
        for key in candidates:
            try:
                if self.fs.file_contents(key) == data:
                    return self.commands[key]
            except Exception:
                continue
        return None

    def _emulations_by_size(self) -> dict[int, list[str]]:
        """Registered absolute command paths grouped by their file's size,
        built once per session (one path per distinct file)."""
        index = getattr(self, "_emulation_size_index", None)
        if index is None:
            index = {}
            seen: set[int] = set()
            for key in self.commands:
                if not key.startswith("/"):
                    continue
                node = self.fs.getfile(key)
                if node is None or node[fs.A_TYPE] != fs.T_FILE or not node[fs.A_SIZE]:
                    continue
                if id(node) in seen:
                    continue
                seen.add(id(node))
                index.setdefault(node[fs.A_SIZE], []).append(key)
            self._emulation_size_index = index
        return index

    def _registered_emulation(
        self, path: str
    ) -> type[command.HoneyPotCommand] | None:
        """The emulated command registered under any path to this file."""
        if path in self.commands:
            return self.commands[path]
        name = path.rsplit("/", 1)[-1]
        for key, emulation in self.commands.items():
            if (
                key.startswith("/")
                and key.rsplit("/", 1)[-1] == name
                and self._same_file(key, path)
            ):
                return emulation
        return None

    def _operator_text_command_output(self, path: str) -> bytes | None:
        """The canned output stored under the operator's [honeypot] txtcmds_path,
        if configured and present for any path reaching this file."""
        if "\\" in path or "\x00" in path or ".." in path.split("/"):
            return None
        name = path.rsplit("/", 1)[-1]
        if not name:
            return None
        txtcmds_path = CowrieConfig.get("honeypot", "txtcmds_path", fallback="")
        if not txtcmds_path:
            return None
        root = Path(txtcmds_path)
        try:
            root_resolved = root.resolve()
            exact = root / path.lstrip("/")
            exact_resolved = exact.resolve()
        except OSError:
            return None
        if exact_resolved.is_relative_to(root_resolved) and exact_resolved.is_file():
            return exact_resolved.read_bytes().replace(b"\r\n", b"\n")
        if root_resolved.is_dir():
            for candidate in sorted(root.rglob("*")):
                try:
                    cand_resolved = candidate.resolve()
                except OSError:
                    continue
                if (
                    cand_resolved.is_relative_to(root_resolved)
                    and candidate.name == name
                    and cand_resolved.is_file()
                    and self._same_file(
                        "/" + candidate.relative_to(root).as_posix(), path
                    )
                ):
                    return cand_resolved.read_bytes().replace(b"\r\n", b"\n")
        return None

    def _text_command_output(self, path: str) -> bytes | None:
        """The canned output stored for any path to this file: the operator's
        txtcmds_path first, then the bundled txtcmds."""
        name = path.rsplit("/", 1)[-1]
        # A directory such as `/` has no name to match; the caller reports
        # "Is a directory".
        if not name:
            return None
        operator_output = self._operator_text_command_output(path)
        if operator_output is not None:
            return operator_output
        for relpath in bundled_text_commands():
            if relpath.rsplit("/", 1)[-1] == name and self._same_file(
                "/" + relpath, path
            ):
                return read_data_bytes("txtcmds", *relpath.split("/")).replace(
                    b"\r\n", b"\n"
                )
        return None

    def lineReceived(self, line: bytes) -> None:
        """
        IMPORTANT
        Before this, all data is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.

        Invalid UTF-8 (binary piped or pasted into the shell) becomes
        replacement characters: the line must not raise out of the protocol
        and kill the session.
        """
        string = line.decode("utf8", errors="replace")

        if self.cmdstack:
            self.cmdstack[-1].lineReceived(string)
        else:
            self._log.info("discarding input {input}", input=string)
            self.end_process(0)

    def call_command(self, pp, cmd, *args):
        """Run a command with the stdio wiring ``pp``. A command that runs
        another synchronously during ``start()`` (``su -c``, ``sh -c``, a
        nested shell, busybox) reaches back here and executes it inline.

        A connection that has used up its CPU allowance is ended instead, as
        a process over its CPU limit is killed. The command does not start,
        so the line it belongs to stops there."""
        if self.user.server.cpu.spent():
            if not self._process_ended:
                self._log.info("Session CPU limit reached, closing session")
            self.end_process(137)
            return
        self.pp = pp
        obj = cmd(self, *args)
        self.cmdstack.append(obj)
        stdin_path = getattr(pp, "stdin_path", None)
        if (
            stdin_path
            and stdin_path.startswith("/proc/self/")
            and stdin_path in self.fs.generated_files
        ):
            # Re-read /proc/self/* after the command is on the cmdstack so
            # redirected input (`cat < /proc/self/cmdline`) describes the
            # exec'd command, while builtins still read the shell's own data.
            obj.set_input_data(self.fs.file_contents(stdin_path))
        else:
            obj.set_input_data(pp.input_data)
        try:
            obj.start()
        except fs.OperationNotPermitted as err:
            self._log.info(
                "Operation not permitted in command {cmd}: {path}",
                cmd=cmd,
                path=str(err),
            )
            if self.cmdstack and self.cmdstack[-1] is obj:
                obj.exit(1)
            return
        except Exception:
            self._log.failure("Unhandled error starting command {cmd}", cmd=cmd)
            if self.cmdstack and self.cmdstack[-1] is obj:
                obj.exit(1)
            return

        # Mirror ProcessProtocol.transport.closeStdin(): if the command parked
        # waiting for stdin but nothing will ever write to it, signal EOF so it
        # terminates instead of leaking on the cmdstack. Stdin is left open when
        # a live source will deliver its own EOF later: an interactive terminal,
        # or the SSH exec channel feeding the top-level command (e.g. `scp -t`,
        # whose pushed bytes arrive after the command has started). A piped
        # command reads buffered output, so it gets EOF here.
        if self.cmdstack and self.cmdstack[-1] is obj:
            parent = self.cmdstack[-2] if len(self.cmdstack) >= 2 else None
            # A child shell that inherits its parent's stdin (a pipeline's
            # first stage, a "(...)" group) is looked through to the shell
            # that owns the stdin.
            while parent is not None and getattr(parent, "inherits_stdin", False):
                index = self.cmdstack.index(parent)
                parent = self.cmdstack[index - 1] if index > 0 else None
            live_stdin = (
                not getattr(pp, "stdin_from_pipe", False)
                and parent is not None
                and (
                    getattr(parent, "interactive", False)
                    or (
                        isinstance(self, HoneyPotExecProtocol)
                        and parent is self.cmdstack[0]
                    )
                )
            )
            if not live_stdin:
                obj.eofReceived()

    def first_boot_time(self) -> float:
        """When the machine booted before any reboot inside this instance:
        what container creation dates and old log lines are anchored to."""
        override = instance_state.boot_override(instance_state.server_of(self))
        if override is None:
            return self.boot_time()
        state = instance_state.server_of(self).instance_state
        saved = state.pop("boot_time", None)
        try:
            return self.boot_time()
        finally:
            if saved is not None:
                state["boot_time"] = saved

    def boot_time(self) -> float:
        """When the emulated machine booted: boot_offset before cowrie
        started."""
        factory = None
        if getattr(self, "terminal", None) is not None:
            try:
                factory = self.getProtoTransport().factory
            except AttributeError:
                factory = None
        if factory is None:
            factory = getattr(self, "factory", None)
        starttime = getattr(factory, "starttime", None)
        if starttime is None:
            starttime = time.time()
        base = float(starttime) - boot_offset()
        # A reboot inside this instance moves its boot time forward.
        override = instance_state.boot_override(instance_state.server_of(self))
        if override is None:
            return base
        # While the machine is still "down" the new boot is in the future;
        # a session that outlives the cut never sees a negative uptime.
        return max(base, min(override, time.time() - 1.0))

    def uptime(self):
        """
        Uptime
        """
        return time.time() - self.boot_time()

    def proc_loadavg(self) -> bytes:
        """/proc/loadavg: the load averages, runnable/total tasks and the
        last PID handed out."""
        from cowrie.shell import jobs as jobmod

        server = getattr(getattr(self, "user", None), "server", None) or getattr(
            self, "_server", None
        )
        if server is None:
            return f"0.42 0.38 0.35 1/1184 {getattr(self, 'last_pid', 4120)}\n".encode()
        return jobmod.proc_loadavg(server, self.last_pid)

    def proc_uptime(self) -> bytes:
        """/proc/uptime: seconds since boot, and idle seconds summed over the
        CPUs listed in /proc/cpuinfo, as a lightly loaded machine reports."""
        uptime = self.uptime()
        cpus = procfs.cpu_count(self.fs)
        return f"{uptime:.2f} {uptime * cpus * 0.97:.2f}\n".encode()

    def eofReceived(self) -> None:
        """
        EOF on stdin, from a terminal CTRL-D or a closed SSH channel. Deliver it
        to the command currently reading stdin; with no command running the
        shell handles it (logout). If the cmdstack is gone, end the session.
        """
        if self.cmdstack:
            self.cmdstack[-1].eofReceived()
        else:
            self.end_process(0)


class HoneyPotExecProtocol(HoneyPotBaseProtocol):
    _log = Logger()

    # Maximum raw stdin bytes buffered in input_data to prevent OOM and O(N^2)
    # concatenation on endless exec streams.
    STDIN_DATA_MAX = 1024 * 1024

    # Longest accepted stdin line in line mode, bash's per-argument limit
    # (MAX_ARG_STRLEN). Bytes beyond it are dropped so an endless
    # unterminated stream cannot grow memory without bound.
    STDIN_LINE_MAX = 131072

    def __init__(self, avatar, execcmd):
        """
        IMPORTANT
        Before this, execcmd is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.
        """
        # The exec command is attacker input and need not be valid UTF-8.
        # Every caller reads execcmd right after construction, so it must
        # always be set.
        self.execcmd = execcmd.decode("utf8", errors="replace")

        # When the exec'd command is a shell reading commands from the channel
        # (`ssh host bash`), stdin is delivered to the cmdstack line by line
        # instead of being buffered raw in input_data.
        self.stdin_line_mode: bool = False
        self._input_buf = bytearray()
        self._stdin_line = bytearray()
        self._stdin_last_cr: bool = False

        HoneyPotBaseProtocol.__init__(self, avatar)

    @property
    def input_data(self) -> bytes:
        return bytes(self._input_buf)

    @input_data.setter
    def input_data(self, value: bytes) -> None:
        self._input_buf = bytearray(value[: self.STDIN_DATA_MAX])

    def connectionMade(self) -> None:
        HoneyPotBaseProtocol.connectionMade(self)
        self.start_shell()

    def start_shell(self) -> None:
        """Run the exec command in a non-interactive shell, within the exec
        channel's fixed time limit."""
        self.setTimeout(60)
        self.cmdstack = [honeypot.HoneyPotShell(self, interactive=False)]
        # The parser treats newlines as statement separators, so a multi-line
        # exec payload (including loops/conditionals) is run as written.
        self.cmdstack[0].lineReceived(self.execcmd)

    def keystrokeReceived(self, keyID, modifier):
        if not self.stdin_line_mode:
            if isinstance(keyID, bytes):
                remaining = self.STDIN_DATA_MAX - len(self._input_buf)
                if remaining > 0:
                    self._input_buf.extend(keyID[:remaining])
                if self.cmdstack and hasattr(self.cmdstack[-1], "byteReceived"):
                    self.cmdstack[-1].byteReceived(keyID)
            return
        if not isinstance(keyID, bytes):
            # A function key parsed from an escape sequence has no place in a
            # line-based stdin stream.
            return
        last_cr = self._stdin_last_cr
        self._stdin_last_cr = keyID == b"\r"
        if keyID == b"\n" and last_cr:
            # The \n of a \r\n pair; the \r already dispatched the line.
            return
        # Control bytes are handled as a tty's line discipline would, with or
        # without a pty. Without a pty this is lenient by choice: a real pipe
        # passes \r, ^C, ^H/DEL and ^D to bash as plain bytes, so a CRLF
        # script fails there (`$'\r': command not found`, arguments ending in
        # \r) and ^D mid-stream is just data. Here a lone \r ends the line, ^C
        # drops it, backspace edits it and ^D on an empty line is EOF. That
        # keeps scripts saved with Windows line endings running, so their
        # downloads and later stages are still captured. The cost is a tell
        # for a client that sends a CRLF script on purpose to compare.
        # With a pty the input is also echoed, as bash 5.3 shows it.
        pty = self.terminal.has_pty
        if keyID in (b"\r", b"\n"):
            if pty:
                self.terminal.write(b"\n")
            self._dispatch_stdin_line()
        elif keyID == b"\x04" and not self._stdin_line:
            # CTRL-D on an empty line is EOF for the shell reading stdin.
            HoneyPotBaseProtocol.eofReceived(self)
        elif keyID in (b"\x08", b"\x7f"):
            # Backspace / delete: drop the last byte of the pending line. On
            # a pty, step back and clear to the end of the line, or ring the
            # bell when there is nothing to delete.
            if pty:
                self.terminal.write(b"\x08\x1b[K" if self._stdin_line else b"\x07")
            del self._stdin_line[-1:]
        elif keyID == b"\x03":
            # CTRL-C: discard the pending line. On a pty it is an interrupt:
            # the command reading stdin, or else the shell, handles it.
            self._stdin_line.clear()
            if pty and self.cmdstack:
                self.cmdstack[-1].handle_CTRL_C()
        elif len(self._stdin_line) < self.STDIN_LINE_MAX:
            if pty:
                self.terminal.write(keyID)
            self._stdin_line += keyID

    def _dispatch_stdin_line(self) -> None:
        """Run the accumulated stdin line through the command stack."""
        line = bytes(self._stdin_line)
        self._stdin_line.clear()
        self.lineReceived(line)

    def setInsertMode(self) -> None:
        """Insert-mode toggle requested when an interactive shell resumes; an
        exec channel has no recvline editor, so there is no mode to switch."""

    def eofReceived(self) -> None:
        if self.stdin_line_mode:
            if self._stdin_line:
                # A final line without a terminator still runs, as bash does
                # when its stdin ends without a newline.
                self._dispatch_stdin_line()
            readers = [
                item for item in self.cmdstack if getattr(item, "reads_stdin", False)
            ]
            if not readers:
                # The stdin-reading shell already exited (e.g. `exit`) and
                # ended the process; nothing is left to deliver EOF to.
                return
            # The shell learns of the EOF now even when a running command
            # receives it: once that command exits, the shell has nothing
            # more to read and must finish its buffered lines, then end.
            for shell in readers:
                shell.stdin_eof = True
        HoneyPotBaseProtocol.eofReceived(self)


class HoneyPotStdinShellProtocol(HoneyPotExecProtocol):
    """A shell session without a pty (`ssh -T host`). Real sshd then runs the
    login shell with the channel as its stdin, so it is not interactive: it
    reads command lines until EOF and shows no motd, prompt, echo or line
    editing."""

    def __init__(self, avatar):
        # There is no exec command: the commands come from stdin.
        HoneyPotExecProtocol.__init__(self, avatar, b"")
        self.stdin_line_mode = True

    def start_shell(self) -> None:
        # The base protocol's idle timeout applies, reset by each input line,
        # rather than the exec channel's fixed limit.
        shell = honeypot.HoneyPotShell(self, interactive=False, reads_stdin=True)
        # A login shell reading stdin names itself "-bash" in its errors.
        shell.name = "-bash"
        shell.syntax_label = None
        self.cmdstack = [shell]

    def keystrokeReceived(self, keyID, modifier):
        self.resetTimeout()
        HoneyPotExecProtocol.keystrokeReceived(self, keyID, modifier)


class HoneyPotInteractiveProtocol(HoneyPotBaseProtocol, recvline.HistoricRecvLine):
    def __init__(self, avatar):
        recvline.HistoricRecvLine.__init__(self)
        HoneyPotBaseProtocol.__init__(self, avatar)

    def connectionMade(self) -> None:
        self.displayMOTD()

        HoneyPotBaseProtocol.connectionMade(self)
        recvline.HistoricRecvLine.connectionMade(self)

        self.cmdstack = [honeypot.HoneyPotShell(self)]
        # Show the first prompt now that the interactive shell is on the stack.
        self.cmdstack[0].showPrompt()

        self.keyHandlers.update(
            {
                b"\x00": self.handle_NUL,  # NUL (NVT line ending, keepalive padding)
                b"\x01": self.handle_HOME,  # CTRL-A
                b"\x02": self.handle_LEFT,  # CTRL-B
                b"\x03": self.handle_CTRL_C,  # CTRL-C
                b"\x04": self.handle_CTRL_D,  # CTRL-D
                b"\x05": self.handle_END,  # CTRL-E
                b"\x06": self.handle_RIGHT,  # CTRL-F
                b"\x08": self.handle_BACKSPACE,  # CTRL-H
                b"\x09": self.handle_TAB,
                b"\x0b": self.handle_CTRL_K,  # CTRL-K
                b"\x0c": self.handle_CTRL_L,  # CTRL-L
                b"\x0e": self.handle_DOWN,  # CTRL-N
                b"\x10": self.handle_UP,  # CTRL-P
                b"\x15": self.handle_CTRL_U,  # CTRL-U
                b"\x16": self.handle_CTRL_V,  # CTRL-V
                b"\x1b": self.handle_ESC,  # ESC
            }
        )

    def displayMOTD(self) -> None:
        try:
            self.terminal.write(self.fs.file_contents("/etc/motd"))
        except Exception:
            pass

    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        assert self.terminal is not None
        self.terminal.write(b"timed out waiting for input: auto-logout\n")
        HoneyPotBaseProtocol.timeoutConnection(self)

    def connectionLost(self, reason: failure.Failure = connectionDone) -> None:
        HoneyPotBaseProtocol.connectionLost(self, reason)
        recvline.HistoricRecvLine.connectionLost(self, reason)
        self.keyHandlers = {}

    def initializeScreen(self) -> None:
        """
        Overriding super to prevent terminal.reset()
        """
        self.setInsertMode()

    def call_command(self, pp, cmd, *args):
        self.pp = pp
        self.setTypeoverMode()
        HoneyPotBaseProtocol.call_command(self, pp, cmd, *args)

    def characterReceived(self, ch, moreCharactersComing):
        """
        Easier way to implement password input?
        """
        self.resetTimeout()  # Reset the idle timeout
        if self.mode == "insert":
            self.lineBuffer.insert(self.lineBufferIndex, ch)
        else:
            self.lineBuffer[self.lineBufferIndex : self.lineBufferIndex + 1] = [ch]
        self.lineBufferIndex += 1
        if not self.password_input:
            assert self.terminal is not None
            self.terminal.write(ch)

    def handle_RETURN(self) -> None:
        if len(self.cmdstack) == 1:
            if self.lineBuffer:
                self.historyLines.append(b"".join(self.lineBuffer))
            self.historyPosition = len(self.historyLines)
        recvline.RecvLine.handle_RETURN(self)

    def handle_NUL(self) -> None:
        """
        Ignore NUL bytes. They are routine NVT traffic: telnet clients send
        CR NUL as the line ending per RFC 854, and some clients send stray NUL
        bytes as keepalive padding.
        """

    def handle_CTRL_C(self) -> None:
        if self.cmdstack:
            self.cmdstack[-1].handle_CTRL_C()

    def handle_CTRL_D(self) -> None:
        # CTRL-D at the terminal signals end-of-file on stdin.
        self.eofReceived()

    def handle_TAB(self) -> None:
        if self.cmdstack:
            self.cmdstack[-1].handle_TAB()

    def handle_CTRL_K(self) -> None:
        assert self.terminal is not None
        self.terminal.eraseToLineEnd()
        self.lineBuffer = self.lineBuffer[0 : self.lineBufferIndex]

    def handle_CTRL_L(self) -> None:
        """
        Handle a 'form feed' byte - generally used to request a screen
        refresh/redraw.
        """
        assert self.terminal is not None
        self.terminal.eraseDisplay()
        self.terminal.cursorHome()
        self.drawInputLine()

    def handle_CTRL_U(self) -> None:
        assert self.terminal is not None
        for _ in range(self.lineBufferIndex):
            self.terminal.cursorBackward()
            self.terminal.deleteCharacter()
        self.lineBuffer = self.lineBuffer[self.lineBufferIndex :]
        self.lineBufferIndex = 0

    def handle_CTRL_V(self) -> None:
        pass

    def handle_ESC(self) -> None:
        pass


class HoneyPotInteractiveTelnetProtocol(HoneyPotInteractiveProtocol):
    """
    Specialized HoneyPotInteractiveProtocol that provides Telnet specific
    overrides.
    """

    def __init__(self, avatar):
        HoneyPotInteractiveProtocol.__init__(self, avatar)

    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need to override how we grab
        the proper transport to access underlying Telnet information.
        """
        return self.terminal.transport.session.transport
