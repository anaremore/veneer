# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
bash '.' / 'source' builtin command.
"""

from __future__ import annotations

import posixpath
from typing import TYPE_CHECKING, Any

from cowrie.shell.bashparse import max_input_size
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound
from cowrie.shell.honeypot import MAX_SOURCE_DEPTH
from cowrie.shell.script import is_executable_binary

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_source(HoneyPotCommand):
    """Execute commands from a file in the current shell."""

    def start(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "."
        prefix = self.shell.error_prefix()
        args = list(self.args)
        if args and args[0] == "--":
            args.pop(0)
        if not args:
            self.errorWrite(
                f"{prefix}{argv0}: filename argument required\n"
                f"{argv0}: usage: {argv0} filename [arguments]\n"
            )
            self.exit_code = 2
            self.exit()
            return

        filename = args[0]
        script_args = args[1:]

        path: str | None = None
        if "/" in filename:
            candidate = self.fs.resolve_path(filename, self.cwd)
            if self.fs.exists(candidate):
                path = candidate
        else:
            for entry in self.environ.get("PATH", "").split(":"):
                if not entry:
                    continue
                candidate = self.fs.resolve_path(posixpath.join(entry, filename), self.cwd)
                if self.fs.isfile(candidate):
                    path = candidate
                    break
            if path is None:
                candidate = self.fs.resolve_path(filename, self.cwd)
                if self.fs.exists(candidate):
                    path = candidate

        if path is None:
            self.errorWrite(f"{prefix}{filename}: No such file or directory\n")
            self.exit_code = 1
            self.exit()
            return

        if self.fs.isdir(path):
            self.errorWrite(f"{prefix}{argv0}: {filename}: is a directory\n")
            self.exit_code = 1
            self.exit()
            return

        if getattr(self.shell, "_source_depth", 0) >= MAX_SOURCE_DEPTH:
            self.errorWrite(
                f"{prefix}{argv0}: {filename}: maximum source nesting level exceeded ({MAX_SOURCE_DEPTH})\n"
            )
            self.exit_code = 1
            self.exit()
            return

        try:
            contents = self.fs.file_contents(path)
        except (FileNotFound, FileNotFoundError):
            self.errorWrite(f"{prefix}{filename}: No such file or directory\n")
            self.exit_code = 1
            self.exit()
            return

        if len(contents) > max_input_size() or is_executable_binary(contents):
            self.errorWrite(f"{prefix}{argv0}: {filename}: cannot execute binary file\n")
            self.exit_code = 126
            self.exit()
            return

        text = contents.decode("utf-8", errors="replace")
        if text.strip():
            pp = getattr(self, "pp", None)
            fds = pp.output_fds() if pp is not None and getattr(pp, "targets", None) else None
            self.shell.source_script(text, script_args, fds=fds)

        self.exit_code = 0
        self.exit()


commands["."] = Command_source
commands["source"] = Command_source
