# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands = {}

sudo_shorthelp = (
    (
        """
sudo: Only one of the -e, -h, -i, -K, -l, -s, -v or -V options may be specified
usage: sudo [-D level] -h | -K | -k | -V
usage: sudo -v [-AknS] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid]
usage: sudo -l[l] [-AknS] [-D level] [-g groupname|#gid] [-p prompt] [-U user name] [-u user name|#uid] [-g groupname|#gid] [command]
usage: sudo [-AbEHknPS] [-r role] [-t type] [-C fd] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid] [-g groupname|#gid] [VAR=value] [-i|-s] [<command>]
usage: sudo -e [-AknS] [-r role] [-t type] [-C fd] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid] file ...
"""
    )
    .strip()
    .split("\n")
)

sudo_longhelp = (
    (
        """
sudo - execute a command as another user

usage: sudo [-D level] -h | -K | -k | -V
usage: sudo -v [-AknS] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid]
usage: sudo -l[l] [-AknS] [-D level] [-g groupname|#gid] [-p prompt] [-U user name] [-u user name|#uid] [-g groupname|#gid] [command]
usage: sudo [-AbEHknPS] [-r role] [-t type] [-C fd] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid] [-g groupname|#gid] [VAR=value] [-i|-s] [<command>]
usage: sudo -e [-AknS] [-r role] [-t type] [-C fd] [-D level] [-g groupname|#gid] [-p prompt] [-u user name|#uid] file ...

Options:
  -a type       use specified BSD authentication type
  -b            run command in the background
  -C fd         close all file descriptors >= fd
  -E            preserve user environment when executing command
  -e            edit files instead of running a command
  -g group      execute command as the specified group
  -H            set HOME variable to target user's home dir.
  -h            display help message and exit
  -i [command]  run a login shell as target user
  -K            remove timestamp file completely
  -k            invalidate timestamp file
  -l[l] command list user's available commands
  -n            non-interactive mode, will not prompt user
  -P            preserve group vector instead of setting to target's
  -p prompt     use specified password prompt
  -r role       create SELinux security context with specified role
  -S            read password from standard input
  -s [command]  run a shell as target user
  -t type       create SELinux security context with specified role
  -U user       when listing, list specified user's privileges
  -u user       run command (or edit file) as specified user
  -V            display version information and exit
  -v            update user's timestamp without running a command
  --            stop processing command line arguments
"""
    )
    .strip()
    .split("\n")
)


class Command_sudo(HoneyPotCommand):
    consumes_stdin = True

    def short_help(self) -> None:
        for ln in sudo_shorthelp:
            self.errorWrite(f"{ln}\n")
        self.exit()

    def long_help(self) -> None:
        for ln in sudo_longhelp:
            self.errorWrite(f"{ln}\n")
        self.exit()

    def version(self) -> None:
        self.write(
            "Sudo version 1.9.9\n"
            "Sudoers policy plugin version 1.9.9\n"
            "Sudoers file grammar version 48\n"
            "Sudoers I/O plugin version 1.9.9\n"
            "Sudoers audit plugin version 1.9.9\n"
        )
        self.exit()

    def start(self) -> None:
        start_value = None
        parsed_arguments = []
        for count in range(0, len(self.args)):
            if self.args[count].startswith("-"):
                continue
            class_found = self.protocol.getCommand(
                self.args[count], self.environ.get("PATH", "").split(":"), self.cwd
            )
            if class_found:
                start_value = count
                break
        if start_value is not None:
            for index_2 in range(start_value, len(self.args)):
                parsed_arguments.append(self.args[index_2])

        try:
            optlist, _args = getopt.getopt(
                self.args[0:start_value], "bEeHhiKklnsPSVva:C:g:p:r:t:U:u:"
            )
        except getopt.GetoptError as err:
            self.errorWrite("sudo: illegal option -- " + err.opt + "\n")
            self.short_help()
            return

        target_user = {
            "uid": 0,
            "gid": 0,
            "username": "root",
            "home": "/root",
        }
        want_shell = False
        for o, _a in optlist:
            if o == "-V":
                self.version()
                return
            elif o == "-h":
                self.long_help()
                return
            elif o == "-l":
                uname = self.user.get("username", "root")
                self.write(
                    f"Matching Defaults entries for {uname} on {self.protocol.hostname}:\n"
                    "    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin\n\n"
                    f"User {uname} may run the following commands on {self.protocol.hostname}:\n"
                    "    (ALL : ALL) NOPASSWD: ALL\n"
                )
                self.exit()
                return
            elif o in ("-i", "-s"):
                want_shell = True

        if want_shell and not parsed_arguments:
            parsed_arguments = ["/bin/bash"]

        if len(parsed_arguments) > 0:
            cmd = parsed_arguments[0]
            cmdclass = self.protocol.getCommand(
                cmd, self.environ.get("PATH", "").split(":"), self.cwd
            )

            if cmdclass:
                # sudo execs the command elevated to root (uid 0).
                pp = PipeProtocol(
                    self.protocol,
                    cmdclass,
                    parsed_arguments[1:],
                    self.input_data,
                    self.pp.targets,
                    cwd=self.cwd,
                    user=target_user,
                )
                pp.stdin_from_pipe = self.pp.stdin_from_pipe
                self.exec_command(pp, cmdclass, *parsed_arguments[1:])
            else:
                self.errorWrite(f"sudo: {cmd}: command not found\n")
                self.exit_code = 1
                self.exit()
        else:
            self.short_help()


commands["/usr/bin/sudo"] = Command_sudo
commands["sudo"] = Command_sudo
