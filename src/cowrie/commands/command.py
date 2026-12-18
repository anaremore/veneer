# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The `command` shell builtin: `command -v NAME` says how a name would
# ABOUTME: be run, `command NAME ARGS` runs it past any shell function.

from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import BASH_BUILTINS, PipeProtocol

commands = {}

# Words bash reports as "a shell keyword".
KEYWORDS = frozenset(
    "! [[ ]] case coproc do done elif else esac fi for function if in select "
    "then time until while { }".split()
)

USAGE = "command: usage: command [-pVv] command [arg ...]\n"


class Command_command(HoneyPotCommand):
    """``command [-pVv] NAME [ARG ...]``.

    Scripts ask ``command -v wget`` before they pick a download tool.
    With ``-v`` the builtin prints what each name resolves to and fails when
    none of them is known; with ``-V`` it says so in words. Without either it
    runs NAME in its own place, ignoring shell functions of that name.
    """

    consumes_stdin = True

    def start(self) -> None:
        args = list(self.args)
        mode = ""
        while args and args[0].startswith("-") and len(args[0]) > 1:
            option = args.pop(0)
            if option == "--":
                break
            for flag in option[1:]:
                if flag in "vV":
                    mode = flag
                elif flag != "p":
                    self.errorWrite(
                        f"{self.shell.error_prefix()}command: -{flag}: invalid option\n"
                    )
                    self.errorWrite(USAGE)
                    self.exit(2)
                    return

        if not args:
            self.exit(0)
            return
        if mode:
            self.describe(args, verbose=mode == "V")
            return
        self.run(args)

    def lookup(self, name: str) -> tuple[str, str] | None:
        """What NAME resolves to, as (kind, path), or None when unknown."""
        if name in KEYWORDS:
            return "keyword", name
        if name in self.shell.functions:
            return "function", name
        if name in BASH_BUILTINS and name not in getattr(
            self.shell, "disabled_builtins", ()
        ):
            return "builtin", name
        path = self.find_file(name)
        return ("file", path) if path else None

    def find_file(self, name: str) -> str | None:
        """The path NAME is run from, or None when there is no such command."""
        if "/" in name:
            return (
                name if self.fs.isfile(self.fs.resolve_path(name, self.cwd)) else None
            )
        for directory in self.environ.get("PATH", "").split(":"):
            if directory and self.fs.isfile(self.fs.resolve_path(name, directory)):
                return f"{directory.rstrip('/')}/{name}"
        # A command without a file on PATH is reported where it is registered.
        if name in self.protocol.commands:
            for registered in sorted(self.protocol.commands):
                if registered.endswith(f"/{name}"):
                    return str(registered)
        return None

    def describe(self, names: list[str], *, verbose: bool) -> None:
        found = False
        for name in names:
            hit = self.lookup(name)
            if hit is None:
                if verbose:
                    self.errorWrite(
                        f"{self.shell.error_prefix()}command: {name}: not found\n"
                    )
                continue
            found = True
            kind, path = hit
            if not verbose:
                self.write(f"{path}\n")
            elif kind == "keyword":
                self.write(f"{name} is a shell keyword\n")
            elif kind == "function":
                self.write(f"{name} is a function\n")
            elif kind == "builtin":
                self.write(f"{name} is a shell builtin\n")
            else:
                self.write(f"{name} is {path}\n")
        self.exit(0 if found else 1)

    def run(self, args: list[str]) -> None:
        cmd = args[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.protocol.events.dispatch(
                "cowrie.command.failed",
                "Command not found: %(input)s",
                input=" ".join(args),
            )
            self.errorWrite(self.shell.command_not_found_message(cmd))
            self.exit(127)
            return

        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            args[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = cmd
        self.exec_command(pp, cmdclass, *args[1:])


class Command_type(Command_command):
    """Bash ``type`` builtin (supports -t, -p, -P, -a)."""

    def start(self) -> None:
        short_type = False
        path_only = False
        idx = 0
        while idx < len(self.args) and self.args[idx].startswith("-"):
            opt = self.args[idx]
            idx += 1
            if opt == "--":
                break
            if "t" in opt:
                short_type = True
            if "p" in opt or "P" in opt:
                path_only = True

        names = self.args[idx:]
        if not names:
            self.exit(0)
            return

        all_found = True
        for name in names:
            hit = self.lookup(name)
            if hit is None:
                all_found = False
                if not short_type and not path_only:
                    self.errorWrite(f"{self.shell.error_prefix()}type: {name}: not found\n")
                continue
            kind, path = hit
            if short_type:
                self.write(f"{'file' if kind == 'file' else kind}\n")
            elif path_only:
                if kind == "file":
                    self.write(f"{path}\n")
            elif kind == "keyword":
                self.write(f"{name} is a shell keyword\n")
            elif kind == "function":
                self.write(f"{name} is a function\n")
            elif kind == "builtin":
                self.write(f"{name} is a shell builtin\n")
            else:
                self.write(f"{name} is {path}\n")
        self.exit(0 if all_found else 1)


# POSIX special builtins listed by `enable -s` in bash 5.1.16.
POSIX_SPECIAL_BUILTINS = frozenset(
    ". : break continue eval exec exit export readonly return set shift "
    "source times trap unset".split()
)

ENABLE_USAGE = "enable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n"

ENABLE_HELP = (
    "enable: enable [-a] [-dnps] [-f filename] [name ...]\n"
    "    Enable and disable shell builtins.\n"
    "    \n"
    "    Enables and disables builtin shell commands.  Disabling allows you to\n"
    "    execute a disk command which has the same name as a shell builtin\n"
    "    without using a full pathname.\n"
    "    \n"
    "    Options:\n"
    "      -a\tprint a list of builtins showing whether or not each is enabled\n"
    "      -n\tdisable each NAME or display a list of disabled builtins\n"
    "      -p\tprint the list of builtins in a reusable format\n"
    "      -s\tprint only the names of Posix `special' builtins\n"
    "    \n"
    "    Options controlling dynamic loading:\n"
    "      -f\tLoad builtin NAME from shared object FILENAME\n"
    "      -d\tRemove a builtin loaded with -f\n"
    "    \n"
    "    Without options, each NAME is enabled.\n"
    "    \n"
    "    To use the `test' found in $PATH instead of the shell builtin\n"
    "    version, type `enable -n test'.\n"
    "    \n"
    "    Exit Status:\n"
    "    Returns success unless NAME is not a shell builtin or an error occurs.\n"
)


class Command_enable(HoneyPotCommand):
    """Bash 5.1.16 ``enable`` builtin."""

    def start(self) -> None:
        args = list(self.args)
        show_all = False
        disable = False
        special_only = False

        while args and args[0].startswith("-") and len(args[0]) > 1:
            option = args.pop(0)
            if option == "--":
                break
            if option == "--help":
                self.write(ENABLE_HELP)
                self.exit(2)
                return
            for idx, flag in enumerate(option[1:]):
                if flag == "a":
                    show_all = True
                elif flag == "n":
                    disable = True
                elif flag == "p":
                    pass
                elif flag == "s":
                    special_only = True
                elif flag == "f":
                    # Consume filename argument (attached or next arg).
                    if idx + 1 < len(option) - 1:
                        break
                    if not args:
                        self.errorWrite(
                            f"{self.shell.error_prefix()}enable: -f: option requires an argument\n"
                        )
                        self.errorWrite(ENABLE_USAGE)
                        self.exit(2)
                        return
                    args.pop(0)
                elif flag == "d":
                    pass
                else:
                    self.errorWrite(
                        f"{self.shell.error_prefix()}enable: -{flag}: invalid option\n"
                    )
                    self.errorWrite(ENABLE_USAGE)
                    self.exit(2)
                    return

        disabled: set[str] = getattr(self.shell, "disabled_builtins", set())
        if not hasattr(self.shell, "disabled_builtins"):
            self.shell.disabled_builtins = disabled

        if args:
            rc = 0
            for name in args:
                if name not in BASH_BUILTINS:
                    self.errorWrite(
                        f"{self.shell.error_prefix()}enable: {name}: not a shell builtin\n"
                    )
                    rc = 1
                elif disable:
                    disabled.add(name)
                else:
                    disabled.discard(name)
            self.exit(rc)
            return

        pool = (
            sorted(POSIX_SPECIAL_BUILTINS) if special_only else sorted(BASH_BUILTINS)
        )
        for name in pool:
            is_disabled = name in disabled
            if show_all:
                prefix = "enable -n " if is_disabled else "enable "
                self.write(f"{prefix}{name}\n")
            elif disable:
                if is_disabled:
                    self.write(f"enable -n {name}\n")
            elif not is_disabled:
                self.write(f"enable {name}\n")
        self.exit(0)


commands["command"] = Command_command
commands["enable"] = Command_enable
commands["type"] = Command_type
