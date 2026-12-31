# SPDX-FileCopyrightText: 2009-2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import hashlib
import time

from cowrie.core.node_profile import (
    node_admin_user,
    node_bastion_ip,
    node_bastion_ip2,
    veneer_profile,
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
    # (username, tty, host, age_seconds_before_login, duration_seconds); the
    # names "admin"/"ops" and hosts "bastion1"/"bastion2" are resolved
    # from the node profile when rendered.
    _HISTORICAL_SESSIONS: tuple[tuple[str, str, str, int, int], ...] = (
        ("admin", "pts/1", "bastion1", 14_400, 2_700),
        ("admin", "pts/0", "bastion1", 46_800, 5_160),
        ("ops", "pts/2", "bastion2", 104_400, 1_920),
        ("root", "pts/0", "bastion1", 190_800, 840),
        ("admin", "pts/1", "bastion1", 284_400, 7_380),
        ("ops", "pts/0", "bastion2", 410_400, 3_420),
        ("admin", "pts/0", "bastion1", 583_200, 4_680),
    )

    def call(self) -> None:
        limit: int | None = None
        names: list[str] = []
        extended = False
        line = list(self.args)
        while len(line):
            arg = line.pop(0)
            if not arg.startswith("-"):
                names.append(arg)
                continue
            elif arg == "-n" and len(line) and line[0].isdigit():
                limit = int(line.pop(0))
            elif arg[1:].isdigit():
                limit = int(arg[1:])
            elif arg in ("-x", "--system"):
                extended = True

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
            prof = veneer_profile()
            os_id = str(prof.get("os", {}).get("id", "ubuntu")).lower()
            ops_user = "ubuntu" if (not prof or os_id == "ubuntu") else admin_user
            seed = str(prof.get("seed") or prof.get("hostname") or "")
            for i, (uname, tty, host, age_s, dur_s) in enumerate(self._HISTORICAL_SESSIONS):
                # Per-sensor jitter (0.75x-1.25x) keeps the order but not the fleet-wide offsets.
                j = hashlib.sha256(f"{seed}:last:{i}".encode()).digest()
                age_s = int(age_s * (0.75 + j[0] / 510)) + j[1] * 7
                dur_s = int(dur_s * (0.6 + j[2] / 320))
                uname = admin_user if uname == "admin" else (ops_user if uname == "ops" else uname)
                host = bastion1 if host == "bastion1" else bastion2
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

        kernel = str(veneer_profile().get("os", {}).get("kernel_release") or veneer_profile().get("os", {}).get("kernel_version") or "5.15.0-122-generic")[:16]
        if extended:
            rows.append("{:8s} {:12s} {:16s} {}   still running\n".format(
                "runlevel", "(to lvl 5)", kernel, last_date(boot + 14, seconds=False)))
        rows.append("{:8s} {:12s} {:16s} {}   still running\n".format(
            "reboot", "system boot", kernel, last_date(boot, seconds=False)))
        if names:
            rows = [r for r in rows if r.split(" ", 1)[0] in names
                    or ("reboot" in names and r.startswith("runlevel"))
                    or any(r[9:21].strip() == n or r[9:21].strip() == f"pts/{n}" for n in names)]
        if limit is not None:
            rows = rows[:limit]

        for row in rows:
            self.write(row)

        # wtmp starts at the emulated boot, the same clock uptime reports.
        self.write("\n")
        self.write(f"wtmp begins {last_date(boot, seconds=True)}\n")


commands["/usr/bin/last"] = Command_last
commands["last"] = Command_last
