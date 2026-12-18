# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import os.path
from typing import TYPE_CHECKING, Any

from cowrie.shell import matching
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_grep(HoneyPotCommand):
    """
    grep command
    """

    consumes_stdin = True

    interactive: bool = False
    matched: bool = False
    # A file could not be read: grep then exits 2, unless -q and a match.
    errored: bool = False
    quiet: bool = False
    max_count: int | None = None
    match_count: int = 0
    ignore_case: bool = False
    # -c: print the number of matching lines instead of the lines.
    count_only: bool = False
    # Counts are prefixed with the file name when grep reads several files.
    show_names: bool = False
    # Matches seen so far on interactive stdin, for -c at end of input.
    stdin_count: int = 0
    # -o: print only the matched parts, one per line.
    only_matching: bool = False
    # -n: prefix each line with its line number.
    line_number: bool = False
    # -H / -h: force or suppress the file name prefix.
    with_filename: bool | None = None
    # -l: print only the names of files with a match.
    files_with_matches: bool = False
    # -w / -x: the match must be a whole word / the whole line.
    word_regexp: bool = False
    line_regexp: bool = False
    # -F: patterns are fixed strings.
    fixed_strings: bool = False
    # Patterns from -e, in order; when empty the first operand is the pattern.
    patterns: list[str] | None = None

    def grep_get_contents(self, path: str, name: str, match: str) -> None:
        """Search the file at path; name is how the user wrote it, for
        messages and -c prefixes."""
        try:
            contents = self.fs.file_contents(path)
        except Exception:
            self.errorWrite(f"grep: {name}: No such file or directory\n")
            self.errored = True
            return
        count = self.grep_application(contents, match, name)
        self.report_count(count, name)
        if self.files_with_matches and count and not self.quiet:
            self.write(f"{name}\n")

    def report_count(self, count: int, filename: str | None = None) -> None:
        if not self.count_only or self.quiet:
            return
        if self.show_names and filename is not None:
            self.write(f"{filename}:{count}\n")
        else:
            self.write(f"{count}\n")

    def compile_match(self, match: str) -> matching.Pattern[bytes]:
        # Several -e patterns match if any does; each is one alternative.
        alternatives = match.split("\n")
        if self.fixed_strings:
            alternatives = [matching.regex.escape(a) for a in alternatives]
        pattern = "|".join(f"(?:{a})" for a in alternatives) if len(alternatives) > 1 else alternatives[0]
        if self.line_regexp:
            pattern = f"^(?:{pattern})$"
        elif self.word_regexp:
            pattern = f"(?<![\\w])(?:{pattern})(?![\\w])"
        bmatch = pattern.encode("utf8")
        flags = 0
        if self.ignore_case:
            flags = matching.IGNORECASE
        return self.budget.compile(bmatch, flags)

    def grep_application(
        self, contents: bytes, match: str, filename: str | None = None
    ) -> int:
        """Print the lines of contents that match; return how many matched.
        ``filename`` names the file for the prefix grep adds when it reads
        several files (or with -H)."""
        count = 0
        matcher = self.compile_match(match)
        invert = getattr(self, "invert_match", False)
        show_name = filename is not None and (
            self.with_filename
            if self.with_filename is not None
            else self.show_names
        )
        printing = not (self.quiet or self.count_only or self.files_with_matches)
        lines = contents.split(b"\n")
        if contents.endswith(b"\n") or not contents:
            # The final newline ends the last line; it does not start a new
            # one. Empty input has no lines at all.
            lines.pop()
        for lineno, line in enumerate(lines, 1):
            if self.max_count is not None and self.match_count >= self.max_count:
                break
            if self.only_matching and not invert:
                parts = [m.group() for m in matcher.finditer(line) if m.group()]
                hit = bool(parts)
            else:
                parts = []
                hit = bool(matcher.search(line))
            if hit != invert:
                self.matched = True
                self.match_count += 1
                count += 1
                if self.files_with_matches:
                    break
                if not printing:
                    continue
                prefix = b""
                if show_name:
                    prefix += filename.encode("utf8", errors="replace") + b":"  # type: ignore[union-attr]
                if self.line_number:
                    prefix += f"{lineno}:".encode()
                if self.only_matching:
                    # GNU grep -o prints each match on its own line, and
                    # nothing for -v.
                    for part in parts:
                        self.writeBytes(prefix + part + b"\n")
                else:
                    self.writeBytes(prefix + line + b"\n")
        return count

    def help(self) -> None:
        # GNU grep (Ubuntu), not the BSD usage block.
        self.errorWrite(
            "Usage: grep [OPTION]... PATTERNS [FILE]...\n"
            "Try 'grep --help' for more information.\n"
        )

    def start(self) -> None:
        self.budget = matching.MatchBudget()
        if not self.args:
            self.help()
            self.exit(2)
            return

        try:
            # GNU grep accepts options after the pattern and files too.
            optlist, args = getopt.gnu_getopt(
                self.args,
                "abcDEFGHhIiJLlnOoPqRSsUVvwxZA:B:C:e:f:m:",
                [
                    "binary-files=",
                    "color=",
                    "color",
                    "context=",
                    "directories=",
                    "label",
                    "line-buffered",
                    "quiet",
                    "silent",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"grep: invalid option -- {err.opt}\n")
            self.help()
            self.exit(2)
            return

        for opt, arg in optlist:
            if opt == "-h":
                # GNU grep: -h is --no-filename.
                self.with_filename = False
            elif opt in ("-q", "--quiet", "--silent"):
                self.quiet = True
            elif opt == "-c":
                self.count_only = True
            elif opt == "-m":
                try:
                    n = int(arg)
                except ValueError:
                    n = -1
                if n < 0:
                    self.errorWrite("grep: invalid max count\n")
                    self.exit(2)
                    return
                self.max_count = n
            elif opt == "-i":
                self.ignore_case = True
            elif opt == "-v":
                self.invert_match = True
            elif opt == "-o":
                self.only_matching = True
            elif opt == "-n":
                self.line_number = True
            elif opt == "-H":
                self.with_filename = True
            elif opt == "-l":
                self.files_with_matches = True
            elif opt == "-w":
                self.word_regexp = True
            elif opt == "-x":
                self.line_regexp = True
            elif opt == "-F":
                self.fixed_strings = True
            elif opt == "-e":
                self.patterns = [*(self.patterns or []), arg]

        if self.patterns:
            # With -e every operand is a file.
            args = ["\n".join(self.patterns), *args]
        elif not args:
            # Options only, no pattern (e.g. `grep -i`): GNU grep's usage.
            self.help()
            self.exit(2)
            return

        self.match = args[0]

        # grep validates the pattern before it reads any input, so a malformed
        # one is reported once rather than per file or per line of stdin.
        try:
            self.compile_match(self.match)
        except matching.error:
            self.errorWrite("grep: Invalid regular expression\n")
            self.exit(2)
            return

        files = args[1:]

        if self.input_data is not None:
            self.report_count(self.grep_application(self.input_data, self.match))
        elif files:
            self.show_names = len(files) > 1
            for name in files:
                for path in self.check_arguments("grep", [name]):
                    self.grep_get_contents(path, name, self.match)
        else:
            # No file and no pipe: read stdin until EOF.
            self.interactive = True
            return

        self.exit(self._status())

    def _status(self) -> int:
        """grep's exit status: 0 on a match, 1 on none, 2 if a file could not
        be read -- except that with -q any match is success."""
        if self.matched and self.quiet:
            return 0
        if self.errored:
            return 2
        return 0 if self.matched else 1

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="grep",
            input=line,
        )
        if self.interactive:
            self.stdin_count += self.grep_application(line.encode("utf8"), self.match)

    def eofReceived(self) -> None:
        if self.interactive:
            terminal = self.protocol.terminal
            if (
                getattr(terminal, "stdinlogOpen", False)
                and getattr(terminal, "stdinlogFile", "")
                and os.path.exists(terminal.stdinlogFile)
            ):
                # Live exec-channel stdin (e.g. `grep foo < file` over an ssh
                # exec): the bytes were streamed to the stdin log rather than
                # arriving via lineReceived, so match against them now.
                with open(terminal.stdinlogFile, "rb") as f:
                    self.stdin_count += self.grep_application(f.read(), self.match)
            self.report_count(self.stdin_count)
        self.exit(self._status())


commands["/bin/grep"] = Command_grep
commands["/usr/bin/grep"] = Command_grep
commands["grep"] = Command_grep
commands["/bin/egrep"] = Command_grep
commands["/usr/bin/egrep"] = Command_grep
commands["egrep"] = Command_grep
commands["/bin/fgrep"] = Command_grep
commands["/usr/bin/fgrep"] = Command_grep
commands["fgrep"] = Command_grep
