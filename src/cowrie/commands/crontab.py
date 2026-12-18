# SPDX-FileCopyrightText: 2019 NunoNovais <nuno@novais.me>
# SPDX-FileCopyrightText: 2019 Nuno Novais <nuno@noais.me>
# SPDX-FileCopyrightText: 2020-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains the crontab command (Debian cron 3.0pl1).
"""

from __future__ import annotations

import getopt
import re
import stat

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Group, Passwd

commands = {}

_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
_SPECIALS = frozenset(
    {
        "@reboot",
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
    }
)
_MONTH_NAMES = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
_DOW_NAMES = {
    "sun": 0,
    "mon": 1,
    "tue": 2,
    "wed": 3,
    "thu": 4,
    "fri": 5,
    "sat": 6,
}

# (error_label, low, high, name_map)
_FIELD_SPECS: tuple[tuple[str, int, int, dict[str, int] | None], ...] = (
    ("bad minute", 0, 59, None),
    ("bad hour", 0, 23, None),
    ("bad day-of-month", 1, 31, None),
    ("bad month", 1, 12, _MONTH_NAMES),
    ("bad day-of-week", 0, 7, _DOW_NAMES),
)


def _parse_atom(
    atom: str, low: int, high: int, names: dict[str, int] | None
) -> int | None:
    if atom.isdigit():
        val = int(atom)
        return val if low <= val <= high else None
    if names is not None:
        return names.get(atom.lower())
    return None


def _valid_field(
    field: str, low: int, high: int, names: dict[str, int] | None
) -> bool:
    if not field:
        return False
    for part in field.split(","):
        if not part:
            return False
        slash_parts = part.split("/")
        if len(slash_parts) > 2:
            return False
        base = slash_parts[0]
        if len(slash_parts) == 2:
            step_str = slash_parts[1]
            if not step_str.isdigit() or int(step_str) <= 0:
                return False
        if base == "*":
            continue
        if "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2:
                return False
            lo_val = _parse_atom(bounds[0], low, high, names)
            hi_val = _parse_atom(bounds[1], low, high, names)
            if lo_val is None or hi_val is None:
                return False
            if lo_val > hi_val:
                return False
        else:
            if _parse_atom(base, low, high, names) is None:
                return False
    return True


def _validate_crontab(lines: list[str], source: str) -> str | None:
    """Validate crontab lines. Return the first error line, or None if valid."""
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _ENV_RE.match(stripped):
            continue
        if stripped.startswith("@"):
            parts = stripped.split(None, 1)
            if parts[0].lower() not in _SPECIALS:
                return f'"{source}":{lineno}: bad minute\n'
            if len(parts) < 2 or not parts[1].strip():
                return f'"{source}":{lineno}: bad command\n'
            continue

        parts = stripped.split(None, 5)
        for idx, (err_label, low, high, names) in enumerate(_FIELD_SPECS):
            if idx >= len(parts) or not _valid_field(parts[idx], low, high, names):
                return f'"{source}":{lineno}: {err_label}\n'
        if len(parts) < 6 or not parts[5].strip():
            return f'"{source}":{lineno}: bad command\n'
    return None


class Command_crontab(HoneyPotCommand):
    consumes_stdin = True

    def help(self) -> None:
        output = (
            "usage:\tcrontab [-u user] file",
            "\tcrontab [ -u user ] [ -i ] { -e | -l | -r }",
            "\t\t(default operation is replace, per 1003.2)",
            "\t-e\t(edit user's crontab)",
            "\t-l\t(list user's crontab)",
            "\t-r\t(delete user's crontab)",
            "\t-i\t(prompt before deleting user's crontab)",
        )
        for line in output:
            self.errorWrite(line + "\n")

    def _crontab_gid(self) -> int:
        try:
            return int(Group().getgrnam("crontab")["gr_gid"])
        except Exception:
            return 104

    def _user_uid(self, username: str) -> int:
        try:
            return int(Passwd().getpwnam(username)["pw_uid"])
        except Exception:
            return int(self.user.get("uid", 0))

    def _spool_path(self, username: str) -> str:
        return f"/var/spool/cron/crontabs/{username}"

    def _ensure_spool_dir(self) -> None:
        gid = self._crontab_gid()
        for dpath, dgid, dmode in (
            ("/var", 0, 0o755),
            ("/var/spool", 0, 0o755),
            ("/var/spool/cron", 0, 0o755),
            ("/var/spool/cron/crontabs", gid, 0o1730),
        ):
            if not self.fs.isdir(dpath):
                self.fs.mkdir(dpath, 0, dgid, 4096, stat.S_IFDIR | dmode)

    def _log_lines(self, lines: list[str]) -> None:
        for line in lines:
            self.protocol.events.dispatch(
                "cowrie.command.input",
                "INPUT (%(realm)s): %(input)s",
                realm="crontab",
                input=line,
            )

    def _install(self, text: str, source: str, user: str) -> None:
        lines = text.splitlines()
        err = _validate_crontab(lines, source)
        if err is not None:
            self.errorWrite(err)
            self.errorWrite("errors in crontab file, can't install.\n")
            self.exit_code = 1
            return

        try:
            self._ensure_spool_dir()
            raw = text.encode("utf-8", errors="surrogateescape")
            if raw and not raw.endswith(b"\n"):
                raw += b"\n"
            path = self._spool_path(user)
            uid = self._user_uid(user)
            gid = self._crontab_gid()
            self.fs.mkfile(path, uid, gid, len(raw), stat.S_IFREG | 0o600)
            node = self.fs.getfile(path)
            if node is not None:
                node[fs.A_CONTENTS] = raw
                node[fs.A_SIZE] = len(raw)
        except (fs.OperationNotPermitted, PermissionError):
            self.errorWrite(f"crontabs/{user}: Operation not permitted\n")
            self.exit_code = 1

    def start(self) -> None:
        try:
            opts, args = getopt.getopt(self.args, "u:elri")
        except getopt.GetoptError as err:
            self.errorWrite(f"crontab: invalid option -- '{err.opt}'\n")
            self.errorWrite("crontab: usage error: unrecognized option\n")
            self.help()
            self.exit_code = 1
            self.exit()
            return

        current_user = self.user.get("username") or self.protocol.user.avatar.username
        user = current_user
        specified_user = False
        opt = ""
        for o, a in opts:
            if o == "-u":
                user = a
                specified_user = True
            elif o in ("-e", "-l", "-r"):
                opt = o

        if specified_user and self.user.get("uid", 0) != 0 and user != current_user:
            self.errorWrite("must be privileged to use -u\n")
            self.exit_code = 1
            self.exit()
            return

        self._target_user = user

        # Debian cron 3.0pl1 parse_args(): -e/-l/-r take no operands; replace
        # mode needs a file name ("-" for stdin) and ignores extra operands.
        if opt and args:
            self.errorWrite("crontab: usage error: no arguments permitted after this option\n")
            self.help()
            self.exit_code = 1
            self.exit()
            return
        if not opt and not args:
            self.errorWrite("crontab: usage error: file name must be specified for replace\n")
            self.help()
            self.exit_code = 1
            self.exit()
            return

        if opt == "-e":
            self.write(
                f"no crontab for {user} - using an empty one\n"
                "crontab: no changes made to crontab\n"
            )
            self.exit()
            return

        if opt == "-l":
            path = self._spool_path(user)
            if not self.fs.isfile(path):
                self.errorWrite(f"no crontab for {user}\n")
                self.exit_code = 1
            else:
                self.writeBytes(self.fs.file_contents(path))
            self.exit()
            return

        if opt == "-r":
            path = self._spool_path(user)
            if not self.fs.isfile(path):
                self.errorWrite(f"no crontab for {user}\n")
                self.exit_code = 1
            else:
                try:
                    self.fs.remove(path)
                except fs.OperationNotPermitted:
                    self.errorWrite(f"crontabs/{user}: Operation not permitted\n")
                    self.exit_code = 1
            self.exit()
            return

        if args[0] != "-":
            filename = args[0]
            resolved = self.fs.resolve_path(filename, self.cwd)
            if not self.fs.isfile(resolved):
                self.errorWrite(f"{filename}: No such file or directory\n")
                self.exit_code = 1
                self.exit()
                return
            text = self.fs.file_contents(resolved).decode("utf-8", errors="replace")
            self._log_lines(text.splitlines())
            self._install(text, filename, user)
            self.exit()
            return

        # Stdin mode: `crontab -`.
        if self.input_data is not None:
            text = self.input_data.decode("utf-8", errors="replace")
            self._log_lines(text.splitlines())
            self._install(text, "-", user)
            self.exit()
            return

        self._stdin_lines: list[str] = []

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="crontab",
            input=line,
        )
        self._stdin_lines.append(line)

    def handle_CTRL_D(self) -> None:
        self.eofReceived()

    def eofReceived(self) -> None:
        text = "\n".join(self._stdin_lines)
        if text:
            text += "\n"
        self._install(text, "-", self._target_user)
        self.exit()


commands["/usr/bin/crontab"] = Command_crontab
commands["crontab"] = Command_crontab
