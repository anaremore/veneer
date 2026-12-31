# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Small built-in commands (whoami, id, date, yes, history, set, ...)
# ABOUTME: that do not need a module of their own.

# coding=utf-8

from __future__ import annotations

import datetime
import getopt
import posixpath
import re
import time
from typing import TYPE_CHECKING, Any

from cowrie.core import utils
from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.honeypot import LoopSignal

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_whoami(HoneyPotCommand):
    def call(self) -> None:
        self.write(f"{self.user['username']}\n")


commands["/usr/bin/whoami"] = Command_whoami
commands["whoami"] = Command_whoami
commands["/usr/bin/users"] = Command_whoami
commands["users"] = Command_whoami


class Command_help(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            """GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)
These shell commands are defined internally.  Type `help' to see this list.
Type `help name' to find out more about the function `name'.
Use `info bash' to find out more about the shell in general.
Use `man -k' or `info' to find out more about commands not in this list.

A star (*) next to a name means that the command is disabled.

 job_spec [&]                                                                                   history [-c] [-d offset] [n] or history -anrw [filename] or history -ps arg [arg...]
 (( expression ))                                                                               if COMMANDS; then COMMANDS; [ elif COMMANDS; then COMMANDS; ]... [ else COMMANDS; ] fi
 . filename [arguments]                                                                         jobs [-lnprs] [jobspec ...] or jobs -x command [args]
 :                                                                                              kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]
 [ arg... ]                                                                                     let arg [arg ...]
 [[ expression ]]                                                                               local [option] name[=value] ...
 alias [-p] [name[=value] ... ]                                                                 logout [n]
 bg [job_spec ...]                                                                              mapfile [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]
 bind [-lpvsPVS] [-m keymap] [-f filename] [-q name] [-u name] [-r keyseq] [-x keyseq:shell-c>  popd [-n] [+N | -N]
 break [n]                                                                                      printf [-v var] format [arguments]
 builtin [shell-builtin [arg ...]]                                                              pushd [-n] [+N | -N | dir]
 caller [expr]                                                                                  pwd [-LP]
 case WORD in [PATTERN [| PATTERN]...) COMMANDS ;;]... esac                                     read [-ers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars] [-p prompt] [-t timeout>
 cd [-L|[-P [-e]]] [dir]                                                                        readarray [-n count] [-O origin] [-s count] [-t] [-u fd] [-C callback] [-c quantum] [array]>
 command [-pVv] command [arg ...]                                                               readonly [-aAf] [name[=value] ...] or readonly -p
 compgen [-abcdefgjksuv] [-o option]  [-A action] [-G globpat] [-W wordlist]  [-F function] [>  return [n]
 complete [-abcdefgjksuv] [-pr] [-DE] [-o option] [-A action] [-G globpat] [-W wordlist]  [-F>  select NAME [in WORDS ... ;] do COMMANDS; done
 compopt [-o|+o option] [-DE] [name ...]                                                        set [-abefhkmnptuvxBCHP] [-o option-name] [--] [arg ...]
 continue [n]                                                                                   shift [n]
 coproc [NAME] command [redirections]                                                           shopt [-pqsu] [-o] [optname ...]
 declare [-aAfFgilrtux] [-p] [name[=value] ...]                                                 source filename [arguments]
 dirs [-clpv] [+N] [-N]                                                                         suspend [-f]
 disown [-h] [-ar] [jobspec ...]                                                                test [expr]
 echo [-neE] [arg ...]                                                                          time [-p] pipeline
 enable [-a] [-dnps] [-f filename] [name ...]                                                   times
 eval [arg ...]                                                                                 trap [-lp] [[arg] signal_spec ...]
 exec [-cl] [-a name] [command [arguments ...]] [redirection ...]                               true
 exit [n]                                                                                       type [-afptP] name [name ...]
 export [-fn] [name[=value] ...] or export -p                                                   typeset [-aAfFgilrtux] [-p] name[=value] ...
 false                                                                                          ulimit [-SHacdefilmnpqrstuvx] [limit]
 fc [-e ename] [-lnr] [first] [last] or fc -s [pat=rep] [command]                               umask [-p] [-S] [mode]
 fg [job_spec]                                                                                  unalias [-a] name [name ...]
 for NAME [in WORDS ... ] ; do COMMANDS; done                                                   unset [-f] [-v] [name ...]
 for (( exp1; exp2; exp3 )); do COMMANDS; done                                                  until COMMANDS; do COMMANDS; done
 function name { COMMANDS ; } or name () { COMMANDS ; }                                         variables - Names and meanings of some shell variables
 getopts optstring name [arg]                                                                   wait [id]
 hash [-lr] [-p pathname] [-dt] [name ...]                                                      while COMMANDS; do COMMANDS; done
 help [-dms] [pattern ...]                                                                      { COMMANDS ; }\n"""
        )


commands["help"] = Command_help


class Command_w(HoneyPotCommand):
    def call(self) -> None:
        from cowrie.commands.uptime import load_text, users_text

        self.write(
            f" {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},"
            f"  {users_text(self)},  load average: {load_text(self)}\n"
        )
        self.write(
            "USER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        )
        self.write(
            f"{self.user['username']:8s} pts/0    {self.protocol.clientIP[:17].ljust(17)} {time.strftime('%H:%M', time.localtime(self.protocol.logintime))}    0.00s  0.00s  0.00s w\n"
        )


commands["/usr/bin/w"] = Command_w
commands["w"] = Command_w


class Command_who(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            f"{self.user['username']:8s} pts/0        {time.strftime('%Y-%m-%d', time.localtime(self.protocol.logintime))} {time.strftime('%H:%M', time.localtime(self.protocol.logintime))} ({self.protocol.clientIP})\n"
        )


commands["/usr/bin/who"] = Command_who
commands["who"] = Command_who


class Command_clear(HoneyPotCommand):
    def call(self) -> None:
        self.protocol.terminal.reset()


commands["/usr/bin/clear"] = Command_clear
commands["clear"] = Command_clear
commands["/usr/bin/reset"] = Command_clear
commands["reset"] = Command_clear


class Command_hostname(HoneyPotCommand):
    """net-tools hostname: print the name (-s short, -f/-A FQDN, -d domain,
    -i/-I address) or, as root, set it. Options never become the new name."""

    def _hosts_info(self, short: str) -> tuple[str, str, str]:
        """(first address, first non-loopback address, FQDN) for ``short``
        from the persona's /etc/hosts, read the way glibc resolves it."""
        try:
            raw = self.fs.file_contents("/etc/hosts").decode("utf-8", "replace")
        except Exception:
            return "", "", short
        first = lan = ""
        fqdn = short
        for line in raw.splitlines():
            fields = line.split("#", 1)[0].split()
            if len(fields) < 2 or ":" in fields[0]:
                continue
            names = fields[1:]
            if not any(n == short or n.startswith(short + ".") for n in names):
                continue
            first = first or fields[0]
            if not lan and not fields[0].startswith("127."):
                lan = fields[0]
            if fqdn == short:
                fqdn = next((n for n in names if n.startswith(short + ".")), short)
        return first, lan, fqdn

    def call(self) -> None:
        mode = ""
        names: list[str] = []
        for arg in self.args:
            if arg in ("-s", "--short"):
                mode = "s"
            elif arg in ("-f", "--fqdn", "--long"):
                mode = "f"
            elif arg in ("-A", "--all-fqdns"):
                mode = "A"
            elif arg in ("-d", "--domain"):
                mode = "d"
            elif arg in ("-i", "--ip-address"):
                mode = "i"
            elif arg in ("-I", "--all-ip-addresses"):
                mode = "I"
            elif arg in ("-V", "--version"):
                self.write("hostname 3.23\n")
                return
            elif arg.startswith("-") and len(arg) > 1:
                self.errorWrite(f"hostname: invalid option -- '{arg.lstrip('-')[:1]}'\n")
                self.errorWrite(
                    "Usage: hostname [-b] {hostname|-F file}         set host name (from file)\n"
                    "       hostname [-a|-A|-d|-f|-i|-I|-s|-y]       display formatted name\n"
                    "       hostname                                 display host name\n"
                )
                self.exit_code = 1
                return
            else:
                names.append(arg)
        if names and not mode:
            if self.user["uid"] == 0:
                self.protocol.hostname = names[0]
            else:
                self.errorWrite("hostname: you must be root to change the host name\n")
                self.exit_code = 1
            return
        current = str(self.protocol.hostname)
        short = current.split(".", 1)[0]
        if mode in ("", "s"):
            self.write(f"{current if mode == '' else short}\n")
            return
        ip, lan, fqdn = self._hosts_info(short)
        if mode == "f":
            self.write(f"{fqdn}\n")
        elif mode == "A":
            self.write(f"{fqdn} \n")
        elif mode == "d":
            self.write(f"{fqdn.split('.', 1)[1] if '.' in fqdn else ''}\n")
        elif mode == "i":
            self.write(f"{ip or '127.0.1.1'}\n")
        else:
            self.write(f"{lan + ' ' if lan else ''}\n")


commands["/bin/hostname"] = Command_hostname
commands["hostname"] = Command_hostname


class Command_id(HoneyPotCommand):
    """id [-u|-g|-G] [-n] [-r] [-z] [USER], from this session's /etc/passwd
    and /etc/group."""

    def call(self) -> None:
        from cowrie.shell.pwd import session_accounts, user_groups

        flags = ""
        operands: list[str] = []
        for a in self.args:
            if a == "--":
                continue
            if a.startswith("--"):
                flags += {"--user": "u", "--group": "g", "--groups": "G", "--name": "n", "--real": "r", "--zero": "z"}.get(a, "")
            elif a.startswith("-") and len(a) > 1:
                flags += a[1:]
            else:
                operands.append(a)
        users, groups = session_accounts(self.fs)
        group_names = {g: n for n, g, _ in reversed(groups)}
        if operands:
            name = operands[0]
            match = next((u for u in users if u[0] == name), None)
            if match is None and name.isdigit():
                match = next((u for u in users if u[1] == int(name)), None)
            if match is None:
                self.errorWrite(f"id: \u2018{name}\u2019: no such user\n")
                self.exit_code = 1
                return
            uname, uid, gid = match[0], match[1], match[2]
        else:
            uid = int(self.user["uid"])
            gid = int(self.user.get("gid", uid))
            uname = str(self.user["username"])
            own = next((u for u in users if u[1] == uid), None)
            if own is not None:
                uname = own[0]
        member_of = user_groups(uname, gid, groups)
        show_name = "n" in flags
        if "u" in flags:
            self.write(f"{uname if show_name else uid}\n")
            return
        if "g" in flags:
            self.write(f"{group_names.get(gid, gid) if show_name else gid}\n")
            return
        if "G" in flags:
            self.write(" ".join(str(n if show_name else g) for g, n in member_of) + "\n")
            return
        listed = ",".join(f"{g}({n})" for g, n in member_of)
        self.write(
            f"uid={uid}({uname}) gid={gid}({group_names.get(gid, gid)}) groups={listed}\n"
        )


commands["/usr/bin/id"] = Command_id
commands["id"] = Command_id


class Command_history(HoneyPotCommand):
    def call(self) -> None:
        try:
            if self.args and self.args[0] == "-c":
                self.protocol.historyLines = []
                self.protocol.historyPosition = 0
                return
            count = 1
            for line in self.protocol.historyLines:
                # A typed line need not be valid UTF-8.
                self.write(f" {count:4d}  {line.decode(errors='replace')}\n")
                count += 1
        except Exception:
            # Non-interactive shell, do nothing
            pass


commands["history"] = Command_history


class Command_date(HoneyPotCommand):
    """``date [+FORMAT]``: the current time in UTC. Scripts build file names
    from ``date +%s``, so a format operand is honoured."""

    def call(self) -> None:
        now = datetime.datetime.now(datetime.UTC)
        fmt = next((arg[1:] for arg in self.args if arg.startswith("+")), None)
        if fmt is None:
            self.write(f"{now.strftime('%a %b %d %H:%M:%S UTC %Y')}\n")
            return

        def convert(match: re.Match[str]) -> str:
            # %s and %N are GNU extensions strftime() does not have everywhere.
            if match.group(1) == "s":
                return str(int(now.timestamp()))
            if match.group(1) == "N":
                return f"{now.microsecond * 1000:09d}"
            return match.group(0)

        self.write(f"{now.strftime(re.sub('%(.)', convert, fmt))}\n")


commands["/bin/date"] = Command_date
commands["date"] = Command_date


class Command_yes(HoneyPotCommand):
    """yes: on a terminal it runs until interrupted; into a pipe or file it
    writes a bounded burst and ends, as the reader closing the pipe (SIGPIPE)
    ends the real one (`yes | head -3`, `yes | apt install x`)."""

    _PIPE_BYTES = 64 * 1024

    def start(self) -> None:
        if self.args and self.args[0] == "--version":
            self.write("yes (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\n"
                       "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                       "This is free software: you are free to change and redistribute it.\n"
                       "There is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie.\n")
            self.exit()
            return
        if self.args and self.args[0] == "--help":
            self.write("Usage: yes [STRING]...\n  or:  yes OPTION\nRepeatedly output a line with all specified STRING(s), or 'y'.\n\n"
                       "      --help     display this help and exit\n      --version  output version information and exit\n")
            self.exit()
            return
        self.line = (" ".join(self.args) if self.args else "y") + "\n"
        if not self.stdout_is_tty():
            reps = max(1, self._PIPE_BYTES // len(self.line))
            self.write(self.line * reps)
            self.exit()
            return
        self.y()

    def y(self) -> None:
        self.write(self.line * 32)
        self.callLater(0.02, self.y)


commands["/usr/bin/yes"] = Command_yes
commands["yes"] = Command_yes


class Command_chattr(HoneyPotCommand):
    _USAGE = (
        "Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] "
        "[-p project] [-v version] files...\n"
    )
    _VALID_ATTRS = frozenset("aAcCdDeijPsStTuFx")

    def call(self) -> None:
        if not self.args:
            self.errorWrite(self._USAGE)
            self.exit_code = 1
            return

        silent = False
        recursive = False
        add_attrs: set[str] = set()
        rem_attrs: set[str] = set()
        set_attrs: set[str] = set()
        has_add = False
        has_rem = False
        has_set = False
        has_version = False
        has_project = False

        idx = 0
        while idx < len(self.args):
            arg = self.args[idx]
            if arg == "--":
                idx += 1
                break
            if not arg or arg[0] not in ("-", "+", "="):
                break
            idx += 1
            prefix = arg[0]
            if prefix == "-":
                for ch in arg[1:]:
                    if ch == "R":
                        recursive = True
                        continue
                    if ch == "V":
                        continue
                    if ch == "f":
                        silent = True
                    elif ch == "v":
                        if idx >= len(self.args):
                            self.errorWrite(self._USAGE)
                            self.exit_code = 1
                            return
                        idx += 1
                        has_version = True
                    elif ch == "p":
                        if idx >= len(self.args):
                            self.errorWrite(self._USAGE)
                            self.exit_code = 1
                            return
                        idx += 1
                        has_project = True
                    elif ch in self._VALID_ATTRS:
                        has_rem = True
                        rem_attrs.add(ch)
                    else:
                        self.errorWrite(self._USAGE)
                        self.exit_code = 1
                        return
            elif prefix == "+":
                for ch in arg[1:]:
                    if ch in self._VALID_ATTRS:
                        has_add = True
                        add_attrs.add(ch)
                    else:
                        self.errorWrite(self._USAGE)
                        self.exit_code = 1
                        return
            else:  # "="
                has_set = True
                for ch in arg[1:]:
                    if ch not in self._VALID_ATTRS:
                        self.errorWrite(self._USAGE)
                        self.exit_code = 1
                        return
                    set_attrs.add(ch)

        files = self.args[idx:]
        if not files:
            self.errorWrite(self._USAGE)
            self.exit_code = 1
            return

        if has_set and (has_add or has_rem):
            self.errorWrite("= is incompatible with - and +\n")
            self.exit_code = 1
            return

        if not (has_set or has_add or has_rem or has_version or has_project):
            self.errorWrite("Must use '-v', =, - or +\n")
            self.exit_code = 1
            return

        for f in files:
            path = self.fs.resolve_path(f, self.cwd)
            if not self.fs.exists(path):
                if not silent:
                    self.errorWrite(
                        f"chattr: No such file or directory while trying to stat {f}\n"
                    )
                self.exit_code = 1
                continue
            self._apply(
                f,
                path,
                has_set=has_set,
                set_attrs=set_attrs,
                add_attrs=add_attrs,
                rem_attrs=rem_attrs,
                recursive=recursive,
                silent=silent,
            )

    def _apply(
        self,
        display: str,
        path: str,
        *,
        has_set: bool,
        set_attrs: set[str],
        add_attrs: set[str],
        rem_attrs: set[str],
        recursive: bool,
        silent: bool,
    ) -> None:
        if self.user["uid"] != 0:
            if not silent:
                self.errorWrite(
                    f"chattr: Operation not permitted while setting flags on {display}\n"
                )
            self.exit_code = 1
            return
        if has_set:
            self.fs.set_attrs(path, exact=set_attrs)
        else:
            self.fs.set_attrs(path, add=add_attrs, remove=rem_attrs)
        if recursive and self.fs.isdir(path):
            try:
                entries = list(self.fs.get_path(path))
            except Exception:
                return
            for entry in entries:
                name = entry[fs.A_NAME]
                if name in (".", ".."):
                    continue
                if entry[fs.A_TYPE] == fs.T_LINK:
                    continue
                child_path = posixpath.join(path, name)
                child_disp = posixpath.join(display, name)
                self._apply(
                    child_disp,
                    child_path,
                    has_set=has_set,
                    set_attrs=set_attrs,
                    add_attrs=add_attrs,
                    rem_attrs=rem_attrs,
                    recursive=recursive,
                    silent=silent,
                )


commands["/usr/bin/chattr"] = Command_chattr
commands["chattr"] = Command_chattr


class Command_chown(HoneyPotCommand):
    """GNU coreutils chown command (with chattr enforcement)."""

    def _lookup_uid(self, spec: str) -> int | None:
        if not spec:
            return -1
        if spec.isdigit():
            return int(spec)
        try:
            data = self.fs.file_contents("/etc/passwd").decode("utf-8", errors="replace")
        except Exception:
            data = ""
        for line in data.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[0] == spec:
                try:
                    return int(parts[2])
                except ValueError:
                    return None
        return None

    def _lookup_gid(self, spec: str) -> int | None:
        if not spec:
            return -1
        if spec.isdigit():
            return int(spec)
        try:
            data = self.fs.file_contents("/etc/group").decode("utf-8", errors="replace")
        except Exception:
            data = ""
        for line in data.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[0] == spec:
                try:
                    return int(parts[2])
                except ValueError:
                    return None
        return None

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "cfhvRHLP",
                [
                    "changes",
                    "silent",
                    "quiet",
                    "verbose",
                    "no-dereference",
                    "recursive",
                    "from=",
                    "reference=",
                    "preserve-root",
                    "no-preserve-root",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(
                f"chown: invalid option -- '{err.opt}'\n"
                "Try 'chown --help' for more information.\n"
            )
            self.exit_code = 1
            return

        recursive = False
        for opt, _ in optlist:
            if opt in ("-R", "--recursive"):
                recursive = True
            elif opt == "--help":
                self.write("Usage: chown [OPTION]... [OWNER][:[GROUP]] FILE...\n")
                return

        if not args:
            self.errorWrite(
                "chown: missing operand\nTry 'chown --help' for more information.\n"
            )
            self.exit_code = 1
            return
        if len(args) < 2:
            self.errorWrite(
                f"chown: missing operand after '{args[0]}'\n"
                "Try 'chown --help' for more information.\n"
            )
            self.exit_code = 1
            return

        owner_spec = args[0]
        files = args[1:]
        if ":" in owner_spec:
            user_part, group_part = owner_spec.split(":", 1)
        elif "." in owner_spec:
            user_part, group_part = owner_spec.split(".", 1)
        else:
            user_part, group_part = owner_spec, ""

        uid = self._lookup_uid(user_part)
        if uid is None:
            self.errorWrite(f"chown: invalid user: '{owner_spec}'\n")
            self.exit_code = 1
            return
        gid = self._lookup_gid(group_part)
        if gid is None:
            self.errorWrite(f"chown: invalid group: '{owner_spec}'\n")
            self.exit_code = 1
            return

        for f in files:
            path = self.fs.resolve_path(f, self.cwd)
            if not self.fs.exists(path):
                self.errorWrite(
                    f"chown: cannot access '{f}': No such file or directory\n"
                )
                self.exit_code = 1
                continue
            self._apply_chown(f, path, uid, gid, recursive)

    def _apply_chown(
        self, display: str, path: str, uid: int, gid: int, recursive: bool
    ) -> None:
        try:
            self.fs.chown(path, uid, gid)
        except fs.OperationNotPermitted:
            self.errorWrite(
                f"chown: changing ownership of '{display}': Operation not permitted\n"
            )
            self.exit_code = 1
            return
        if recursive and self.fs.isdir(path):
            try:
                entries = list(self.fs.get_path(path))
            except Exception:
                return
            for entry in entries:
                name = entry[fs.A_NAME]
                if name in (".", "..") or entry[fs.A_TYPE] == fs.T_LINK:
                    # chown -R does not traverse symlinks (-P); following one
                    # could loop forever through a link back up the tree.
                    continue
                self._apply_chown(
                    posixpath.join(display, name),
                    posixpath.join(path, name),
                    uid,
                    gid,
                    recursive,
                )


commands["/bin/chown"] = Command_chown
commands["/usr/bin/chown"] = Command_chown
commands["chown"] = Command_chown


class Command_set(HoneyPotCommand):
    """
    With operands, replace the positional parameters. -x / +x and
    -o xtrace / +o xtrace turn command tracing on and off; other options
    (-e, -u, -o pipefail ...) are accepted and ignored. With no arguments,
    list the shell's variables.
    """

    # This will show ALL environ vars, not only the global ones
    # With enhancements it should work like env when -o posix is used
    def call(self) -> None:
        if not self.args:
            self.list_variables()
            return
        args = iter(self.args)
        for arg in args:
            if arg == "--":
                self.shell.replace_positional_params(list(args))
                return
            if arg[:1] not in ("-", "+"):
                self.shell.replace_positional_params([arg, *args])
                return
            on = arg[0] == "-"
            if arg in ("-o", "+o"):
                if next(args, None) == "xtrace":
                    self.shell.xtrace = on
            elif "x" in arg[1:]:
                self.shell.xtrace = on

    def list_variables(self) -> None:
        for i in sorted(self.environ):
            # Positional parameters live in environ but are not variables.
            if i.isdigit() or i in ("#", "@", "*"):
                continue
            self.write(f"{i}={self.environ[i]}\n")


commands["set"] = Command_set


class Command_export(HoneyPotCommand):
    """
    Mark shell variables for export so they appear in the environment of
    child processes. With no operands, list the exported variables.
    """

    def call(self) -> None:
        args = [a for a in self.args if a != "-p"]
        if not args:
            for name in sorted(self.exported):
                self.write(f'declare -x {name}="{self.environ.get(name, "")}"\n')
            return
        for arg in args:
            if "=" in arg:
                key, val = arg.split("=", 1)
                self.environ[key] = val
                self.exported.add(key)
            else:
                self.exported.add(arg)


commands["export"] = Command_export


class Command_unset(HoneyPotCommand):
    """
    Remove variables from both the shell and the exported environment.
    """

    def call(self) -> None:
        unset_variable = getattr(self.shell, "unset_variable", None)
        for arg in self.args:
            if arg.startswith("-"):
                continue
            if arg in getattr(self.shell, "readonly", ()):
                self.errorWrite(
                    f"{self.shell.error_prefix()}unset: {arg}: cannot unset: readonly variable\n"
                )
                self.exit_code = 1
                continue
            if unset_variable is not None:
                unset_variable(arg)
                continue
            self.environ.pop(arg, None)
            self.exported.discard(arg)


commands["unset"] = Command_unset


class Command_nop(HoneyPotCommand):
    def call(self) -> None:
        pass


commands["umask"] = Command_nop
commands["alias"] = Command_nop
commands["jobs"] = Command_nop
# There is no job table to wait on: `wait` returns at once with status 0,
# as bash does once every background job has ended.
commands["wait"] = Command_nop
commands["kill"] = Command_nop
commands["/bin/kill"] = Command_nop
commands["/bin/pkill"] = Command_nop
commands["/bin/killall"] = Command_nop
commands["/bin/killall5"] = Command_nop
commands["/bin/chgrp"] = Command_nop
commands["chgrp"] = Command_nop
commands[":"] = Command_nop
commands["do"] = Command_nop
commands["done"] = Command_nop


class Command_true(HoneyPotCommand):
    """The ``true`` utility: do nothing, successfully (exit 0)."""

    def start(self) -> None:
        self.exit(0)


commands["true"] = Command_true
commands["/bin/true"] = Command_true


class Command_false(HoneyPotCommand):
    """The ``false`` utility: do nothing, unsuccessfully (exit 1)."""

    def start(self) -> None:
        self.exit(1)


commands["false"] = Command_false
commands["/bin/false"] = Command_false


class Command_break(HoneyPotCommand):
    """``break`` -- stop the innermost enclosing for/while/until loop.

    Signals the shell running it; the loop's executor consumes the signal at
    the end of the current body. Only loops of that shell in the running
    function count: a function call, a subshell and a child shell start with
    none. Without a loop, bash reports the misuse and carries on with status 0.
    """

    signal = LoopSignal.BREAK

    def call(self) -> None:
        if self.shell._loop_depth > 0:
            self.shell._loop_signal = self.signal
            return
        self.errorWrite(
            f"{self.shell.error_prefix()}{self.signal.value}: "
            "only meaningful in a `for', `while', or `until' loop\n"
        )


class Command_continue(Command_break):
    """``continue`` -- skip to the next iteration of the innermost loop."""

    signal = LoopSignal.CONTINUE


commands["break"] = Command_break
commands["continue"] = Command_continue
