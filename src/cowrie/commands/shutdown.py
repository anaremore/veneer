# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""shutdown, reboot, poweroff, halt -- and the reboot they all lead to.

A reboot used to print its broadcast and drop the session while the machine
carried on: the next login found the same uptime, the same processes and
the same ``last``. Now a reboot (from any of these, ``systemctl reboot``,
the magic SysRq ``b``, or ``kill -INT 1``) takes the whole instance down: its
live sessions are cut, SSH from its clients is refused for about a minute,
and it comes back with a fresh boot time, so ``uptime``, ``/proc/uptime``,
``last -x reboot`` and process start times all agree it restarted. The
attacker's background jobs and killed services are back to how a boot
leaves them. A power-off keeps the instance down for longer.
"""

from __future__ import annotations

import random
import time
from typing import TYPE_CHECKING, Any

from cowrie.shell import instance_state
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

# How long the machine stays unreachable: firmware POST on a DGX-class box
# plus the OS boot takes a minute or two.
REBOOT_DOWNTIME = (75.0, 140.0)
POWEROFF_DOWNTIME = (1800.0, 3600.0)


def _wall(protocol: Any, message: str) -> str:
    stamp = time.strftime("%a %Y-%m-%d %H:%M:%S %Z", time.localtime())
    return (
        f"\nBroadcast message from root@{protocol.hostname} on pts/0 ({stamp}):\n\n"
        f"{message}\n\n"
    )


def take_down(protocol: Any, *, poweroff: bool = False, delay: float = 1.0) -> None:
    """Mark the instance as going down now and cut every live session of it
    after ``delay`` seconds."""
    from twisted.internet import reactor

    server = instance_state.server_of(protocol)
    now = time.time()
    lo, hi = POWEROFF_DOWNTIME if poweroff else REBOOT_DOWNTIME
    down = random.uniform(lo, hi)
    if server is not None:
        state = instance_state.get(server)
        state["down_until"] = now + down
        # The kernel's clock starts a few seconds before sshd accepts again.
        state["boot_time"] = now + down - random.uniform(18.0, 30.0)
        # A boot starts every service again and ends the attacker's jobs.
        state.pop("killed", None)
        state.pop("sysctl", None)
        conts = state.get("containers")
        if isinstance(conts, dict):
            for info in conts.values():
                if info.get("state") == "exited":
                    # restart=unless-stopped/always policies bring them back
                    # unless docker stop marked them stopped by the user.
                    if not info.get("user_stopped"):
                        info["state"] = "running"
                        info["since"] = state["boot_time"] + random.uniform(20.0, 40.0)
            from cowrie.shell import gpuproc

            info = gpuproc.vllm(server)
            if info and info["container"]:
                st = conts.get(info["container"]) or {}
                if st.get("state") != "running":
                    # docker stop/rm'd by the user: it does not come back.
                    state["killed"] = info["pids"] + ([info["shim"]] if info["shim"] else [])
        jobs = getattr(server, "simulated_gpu_jobs", None)
        if isinstance(jobs, list):
            jobs.clear()
        live = list(getattr(server, "live_protocols", None) or [])
    else:
        live = [protocol]

    def _cut() -> None:
        for proto in live:
            try:
                transport = proto.getProtoTransport()
                transport.transport.loseConnection()
            except Exception:
                try:
                    proto.end_process(0)
                except Exception:
                    pass

    reactor.callLater(delay, _cut)  # type: ignore[attr-defined]


class SystemGoingDown(HoneyPotCommand):
    """A command that announces the system is going down and, a moment
    later, takes the instance down."""

    poweroff = False

    def go_down(self, message: str | None, delay: float = 1.0) -> None:
        if self.user.get("uid", 0) != 0:
            self.errorWrite(
                "Failed to set wall message, ignoring: Interactive authentication required.\n"
                f"Failed to {'power off' if self.poweroff else 'reboot'} system via logind: Interactive authentication required.\n"
                "Failed to start reboot.target: Interactive authentication required.\n"
                "See system logs and 'systemctl status reboot.target' for details.\n"
            )
            self.exit_code = 1
            self.exit()
            return
        if message:
            self.write(_wall(self.protocol, message))
        take_down(self.protocol, poweroff=self.poweroff, delay=delay)
        # The command never returns: the session dies with the machine.

    def handle_CTRL_C(self) -> None:
        # The shutdown is under way; Ctrl-C does not stop it.
        pass


class Command_shutdown(SystemGoingDown):
    def start(self) -> None:
        args = list(self.args)
        if "--help" in args:
            self.write(
                "shutdown [OPTIONS...] [TIME] [WALL...]\n\n"
                "Shut down the system.\n\n"
                "     --help      Show this help\n"
                "  -H --halt      Halt the machine\n"
                "  -P --poweroff  Power-off the machine\n"
                "  -r --reboot    Reboot the machine\n"
                "  -h             Equivalent to --poweroff, overridden by --halt\n"
                "  -k             Don't halt/power-off/reboot, just send warnings\n"
                "     --no-wall   Don't send wall message before halt/power-off/reboot\n"
                "  -c             Cancel a pending shutdown\n"
                "     --show      Show pending shutdown\n\n"
                "See the shutdown(8) man page for details.\n"
            )
            self.exit()
            return
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--"))
        longs = {a for a in args if a.startswith("--")}
        rest = [a for a in args if not a.startswith("-")]
        if "c" in flags:
            self.exit()
            return
        reboot = "r" in flags or "--reboot" in longs
        self.poweroff = not reboot
        when = rest[0] if rest else "+1"
        if when not in ("now", "+0", "0") and "k" not in flags:
            # A delayed shutdown schedules and returns, as systemd does.
            target = time.localtime(time.time() + 60 * _minutes(when))
            kind = "Reboot" if reboot else "Shutdown"
            self.write(
                f"{kind} scheduled for {time.strftime('%a %Y-%m-%d %H:%M:%S %Z', target)}, use 'shutdown -c' to cancel.\n"
            )
            self.exit()
            return
        if "k" in flags:
            self.exit()
            return
        msg = None if "--no-wall" in longs else (
            "The system will reboot now!" if reboot else "The system will power off now!"
        )
        self.go_down(msg)


def _minutes(when: str) -> int:
    if when.startswith("+") and when[1:].isdigit():
        return int(when[1:])
    if ":" in when:
        try:
            hh, mm = (int(x) for x in when.split(":", 1))
            now = time.localtime()
            delta = (hh * 60 + mm) - (now.tm_hour * 60 + now.tm_min)
            return delta if delta > 0 else delta + 1440
        except ValueError:
            return 1
    return 1


commands["/sbin/shutdown"] = Command_shutdown
commands["/usr/sbin/shutdown"] = Command_shutdown
commands["shutdown"] = Command_shutdown


class Command_reboot(SystemGoingDown):
    """reboot / poweroff / halt (systemctl symlinks)."""

    def start(self) -> None:
        args = list(self.args)
        if "--help" in args:
            self.write(
                "reboot [OPTIONS...] [ARG]\n\n"
                "Reboot the system.\n\n"
                "     --help      Show this help\n"
                "     --halt      Halt the machine\n"
                "  -p --poweroff  Switch off the machine\n"
                "     --reboot    Reboot the machine\n"
                "  -f --force     Force immediate halt/power-off/reboot\n"
                "  -w --wtmp-only Don't halt/power-off/reboot, just write wtmp record\n"
                "  -d --no-wtmp   Don't write wtmp record\n"
                "     --no-wall   Don't send wall message before halt/power-off/reboot\n\n"
                "See the halt(8) man page for details.\n"
            )
            self.exit()
            return
        if "-w" in args or "--wtmp-only" in args:
            self.exit()
            return
        force = any(a in ("-f", "--force", "-ff") for a in args)
        if force or "--no-wall" in args:
            # A forced reboot skips systemd and logind: no wall message.
            self.go_down(None, delay=0.3)
            return
        self.go_down(
            "The system will power off now!" if self.poweroff else "The system will reboot now!"
        )


class Command_poweroff(Command_reboot):
    poweroff = True


commands["/sbin/reboot"] = Command_reboot
commands["/usr/sbin/reboot"] = Command_reboot
commands["reboot"] = Command_reboot
commands["/sbin/poweroff"] = Command_poweroff
commands["/usr/sbin/poweroff"] = Command_poweroff
commands["poweroff"] = Command_poweroff
commands["/sbin/halt"] = Command_poweroff
commands["/usr/sbin/halt"] = Command_poweroff
commands["halt"] = Command_poweroff
