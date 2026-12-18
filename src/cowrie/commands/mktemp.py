# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 mktemp command.
"""

from __future__ import annotations

import posixpath
import secrets
import stat
import string
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

_ALPHABET = string.ascii_letters + string.digits
_DEFAULT_TEMPLATE = "tmp.XXXXXXXXXX"


def _find_x_run(basename: str, explicit_suffix: str | None) -> tuple[str, int, str] | None:
    """Split a template basename into (prefix, num_x, suffix), or None if < 3 X's."""
    if explicit_suffix is not None:
        end = len(basename)
        start = end
        while start > 0 and basename[start - 1] == "X":
            start -= 1
        num_x = end - start
        if num_x < 3:
            return None
        return basename[:start], num_x, explicit_suffix

    # Without --suffix, GNU mktemp locates the rightmost run of X's in the basename.
    last_x = basename.rfind("X")
    if last_x == -1:
        return None
    start = last_x
    while start > 0 and basename[start - 1] == "X":
        start -= 1
    num_x = last_x - start + 1
    if num_x < 3:
        return None
    return basename[:start], num_x, basename[last_x + 1 :]


class Command_mktemp(HoneyPotCommand):
    """GNU coreutils 8.32 mktemp."""

    def _err(self, msg: str, quiet: bool) -> None:
        if not quiet:
            self.errorWrite(msg)
        self.exit_code = 1

    def call(self) -> None:
        make_dir = False
        dry_run = False
        quiet = False
        deprecated_t = False
        use_tmpdir = False
        tmpdir_arg: str | None = None
        suffix: str | None = None
        templates: list[str] = []

        args = list(self.args)
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                templates.extend(args[i + 1 :])
                break
            if arg == "--help":
                self.write(
                    "Usage: mktemp [OPTION]... [TEMPLATE]\n"
                    "Create a temporary file or directory, safely, and print its name.\n"
                    "TEMPLATE must contain at least 3 consecutive 'X's in last component.\n"
                    "If TEMPLATE is not specified, use tmp.XXXXXXXXXX, and --tmpdir is implied.\n"
                )
                return
            if arg == "--version":
                self.write("mktemp (GNU coreutils) 8.32\n")
                return
            if arg == "--directory":
                make_dir = True
                i += 1
                continue
            if arg == "--dry-run":
                dry_run = True
                i += 1
                continue
            if arg == "--quiet":
                quiet = True
                i += 1
                continue
            if arg == "--tmpdir":
                use_tmpdir = True
                tmpdir_arg = None
                i += 1
                continue
            if arg.startswith("--tmpdir="):
                use_tmpdir = True
                val = arg[len("--tmpdir=") :]
                tmpdir_arg = val if val else None
                i += 1
                continue
            if arg == "--suffix":
                if i + 1 >= len(args):
                    self.errorWrite("mktemp: option '--suffix' requires an argument\n")
                    self.exit_code = 1
                    return
                suffix = args[i + 1]
                i += 2
                continue
            if arg.startswith("--suffix="):
                suffix = arg[len("--suffix=") :]
                i += 1
                continue
            if arg.startswith("--"):
                self.errorWrite(f"mktemp: unrecognized option '{arg}'\n")
                self.errorWrite("Try 'mktemp --help' for more information.\n")
                self.exit_code = 1
                return
            if arg.startswith("-") and len(arg) > 1:
                j = 1
                while j < len(arg):
                    ch = arg[j]
                    if ch == "d":
                        make_dir = True
                    elif ch == "u":
                        dry_run = True
                    elif ch == "q":
                        quiet = True
                    elif ch == "t":
                        deprecated_t = True
                        use_tmpdir = True
                    elif ch == "p":
                        use_tmpdir = True
                        rest = arg[j + 1 :]
                        if rest:
                            tmpdir_arg = rest
                        else:
                            if i + 1 >= len(args):
                                self.errorWrite("mktemp: option requires an argument -- 'p'\n")
                                self.exit_code = 1
                                return
                            i += 1
                            tmpdir_arg = args[i]
                        break
                    else:
                        self.errorWrite(f"mktemp: invalid option -- '{ch}'\n")
                        self.errorWrite("Try 'mktemp --help' for more information.\n")
                        self.exit_code = 1
                        return
                    j += 1
                i += 1
                continue
            templates.append(arg)
            i += 1

        if len(templates) > 1:
            self._err("mktemp: too many templates\n", quiet)
            return

        if suffix is not None and "/" in suffix:
            self._err(
                f"mktemp: invalid suffix '{suffix}', contains directory separator\n",
                quiet,
            )
            return

        if not templates:
            template = _DEFAULT_TEMPLATE
            use_tmpdir = True
        else:
            template = templates[0]

        if use_tmpdir and "/" in template:
            self._err(
                f"mktemp: invalid template, '{template}', contains directory separator\n",
                quiet,
            )
            return

        if suffix is not None and not template.endswith("X"):
            self._err(
                f"mktemp: with --suffix, template '{template}' must end in X\n",
                quiet,
            )
            return

        if use_tmpdir:
            env_tmpdir = self.environ.get("TMPDIR") or ""
            if deprecated_t:
                base_dir = env_tmpdir or tmpdir_arg or "/tmp"
            else:
                base_dir = tmpdir_arg or env_tmpdir or "/tmp"
            display_dir = base_dir
            basename = template
        else:
            if "/" in template:
                display_dir, basename = template.rsplit("/", 1)
                if not display_dir:
                    display_dir = "/"
            else:
                display_dir = ""
                basename = template

        parsed = _find_x_run(basename, suffix)
        if parsed is None:
            self._err(f"mktemp: too few X's in template '{template}'\n", quiet)
            return

        prefix, num_x, final_suffix = parsed

        def _join_display(name: str) -> str:
            if not display_dir:
                return name
            if display_dir == "/":
                return "/" + name
            return display_dir.rstrip("/") + "/" + name

        display_template = _join_display(basename + (suffix or ""))

        if not dry_run:
            fs_parent = self.fs.resolve_path(display_dir or ".", self.cwd)
            if not self.fs.isdir(fs_parent):
                kind = "directory" if make_dir else "file"
                self._err(
                    f"mktemp: failed to create {kind} via template "
                    f"'{display_template}': No such file or directory\n",
                    quiet,
                )
                return

        candidate_display = ""
        fs_path = ""
        for _ in range(100):
            rand = "".join(secrets.choice(_ALPHABET) for _ in range(num_x))
            name = prefix + rand + final_suffix
            candidate_display = _join_display(name)
            fs_path = self.fs.resolve_path(candidate_display, self.cwd)
            if not self.fs.exists(fs_path):
                break
        else:
            kind = "directory" if make_dir else "file"
            self._err(
                f"mktemp: failed to create {kind} via template "
                f"'{display_template}': File exists\n",
                quiet,
            )
            return

        if not dry_run:
            uid = self.user["uid"]
            gid = self.user["gid"]
            try:
                if make_dir:
                    self.fs.mkdir(fs_path, uid, gid, 4096, stat.S_IFDIR | 0o700)
                else:
                    self.fs.mkfile(fs_path, uid, gid, 0, stat.S_IFREG | 0o600)
            except (fs.OperationNotPermitted, PermissionError) as err:
                kind = "directory" if make_dir else "file"
                reason = getattr(err, "strerror", None) or "Operation not permitted"
                self._err(
                    f"mktemp: failed to create {kind} via template "
                    f"\u2018{display_template}\u2019: {reason}\n",
                    quiet,
                )
                return
            except (OSError, fs.FileNotFound, fs.PermissionDenied) as err:
                kind = "directory" if make_dir else "file"
                reason = getattr(err, "strerror", None) or "Permission denied"
                self._err(
                    f"mktemp: failed to create {kind} via template "
                    f"'{display_template}': {reason}\n",
                    quiet,
                )
                return

        self.write(f"{candidate_display}\n")


commands["mktemp"] = Command_mktemp
commands["/usr/bin/mktemp"] = Command_mktemp
commands["/bin/mktemp"] = Command_mktemp
