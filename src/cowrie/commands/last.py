# SPDX-FileCopyrightText: 2009-2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import time

from cowrie.core.node_profile import (
    node_admin_user,
    node_bastion_ip,
    node_bastion_ip2,
)
from cowrie.shell.command import HoneyPotCommand

commands = {}


def last_date(stamp: float, *, seconds: bool) -> str:
    """A date as util-linux last prints it: the day padded with a space, and
    with seconds and year for the wtmp start."""
    t = time.localtime(stamp)
    text = time.strftime("%a %b ", t) + f"{t.tm_mday:2d}" + time.strftime(" %H:%M", t)
    if seconds:
        text += time.strftime(":%S %Y", t)
    return text


class Command_last(HoneyPotCommand):
    # Realistic historical sessions from internal cluster bastion / ops hosts.
    # (username, tty, host, age_seconds_before_login, duration_seconds)
    _HISTORICAL_SESSIONS: tuple[tuple[str, str, str, int, int], ...] = (
        ("mladmin", "pts/1", "10.24.0.50", 14_400, 2_700),
        ("mladmin", "pts/0", "10.24.0.50", 46_800, 5_160),
        ("ubuntu", "pts/2", "10.24.0.12", 104_400, 1_920),
        ("root", "pts/0", "10.24.0.50", 190_800, 840),
        ("mladmin", "pts/1", "10.24.0.50", 284_400, 7_380),
        ("ubuntu", "pts/0", "10.24.0.12", 410_400, 3_420),
        ("mladmin", "pts/0", "10.24.0.50", 583_200, 4_680),
    )

    def call(self) -> None:
        limit: int | None = None
        line = list(self.args)
        while len(line):
            arg = line.pop(0)
            if not arg.startswith("-"):
                continue
            elif arg == "-n" and len(line) and line[0].isdigit():
                limit = int(line.pop(0))
            elif arg[1:].isdigit():
                limit = int(arg[1:])

        boot = self.protocol.boot_time()
        rows: list[str] = [
            "{:8s} {:12s} {:16s} {}   still logged in\n".format(
                self.user["username"],
                "pts/0",
                self.protocol.clientIP,
                last_date(self.protocol.logintime, seconds=False),
            )
        ]

        # Populate lived-in historical logins that fall strictly after boot
        # when the host filesystem includes lived-in auth history.
        if self.fs.exists("/var/log/auth.log"):
            admin_user = node_admin_user()
            bastion1 = node_bastion_ip()
            bastion2 = node_bastion_ip2()
            for uname, tty, host, age_s, dur_s in self._HISTORICAL_SESSIONS:
                uname = admin_user if uname == "mladmin" else uname
                host = bastion1 if host == "10.24.0.50" else (bastion2 if host == "10.24.0.12" else host)
                start_ts = self.protocol.logintime - age_s
                end_ts = start_ts + dur_s
                if start_ts <= boot + 600 or end_ts >= self.protocol.logintime - 60:
                    continue
                end_hm = time.strftime("%H:%M", time.localtime(end_ts))
                hours, rem = divmod(dur_s, 3600)
                mins = rem // 60
                rows.append(
                    "{:8s} {:12s} {:16s} {} - {}  ({:02d}:{:02d})\n".format(
                        uname,
                        tty,
                        host,
                        last_date(start_ts, seconds=False),
                        end_hm,
                        hours,
                        mins,
                    )
                )

            if self.protocol.logintime - boot > 86_400:
                rows.append(
                    "{:8s} {:12s} {:16s} {}   still running\n".format(
                        "reboot",
                        "system boot",
                        "5.15.0-122-gener",
                        last_date(boot, seconds=False),
                    )
                )

        if limit is not None:
            rows = rows[:limit]

        for row in rows:
            self.write(row)

        # wtmp starts at the emulated boot, the same clock uptime reports.
        self.write("\n")
        self.write(f"wtmp begins {last_date(boot, seconds=True)}\n")


commands["/usr/bin/last"] = Command_last
commands["last"] = Command_last
