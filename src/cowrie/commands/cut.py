# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates GNU coreutils 8.32 cut for the honeypot shell.
# ABOUTME: Supports -b/-c/-f, -d, -s, --complement, --output-delimiter, -z, -n.

from __future__ import annotations

import getopt

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

commands = {}

_HELP_TEXT = """\
Usage: cut OPTION... [FILE]...
Print selected parts of lines from each FILE to standard output.

With no FILE, or when FILE is -, read standard input.

Mandatory arguments to long options are mandatory for short options too.
  -b, --bytes=LIST        select only these bytes
  -c, --characters=LIST   select only these characters
  -d, --delimiter=DELIM   use DELIM instead of TAB for field delimiter
  -f, --fields=LIST       select only these fields;  also print any line
                            that contains no delimiter character, unless
                            the -s option is specified
  -n                      (ignored)
      --complement        complement the set of selected bytes, characters
                            or fields
  -s, --only-delimited    do not print lines not containing delimiters
      --output-delimiter=STRING  use STRING as the output delimiter
                            the default is to use the input delimiter
  -z, --zero-terminated    line delimiter is NUL, not newline
      --help     display this help and exit
      --version  output version information and exit

Use one, and only one of -b, -c or -f.  Each LIST is made up of one
range, or many ranges separated by commas.  Selected input is written
in the same order that it is read, and is written exactly once.
Each range is one of:

  N     N'th byte, character or field, counted from 1
  N-    from N'th byte, character or field, to end of line
  N-M   from N'th to M'th (included) byte, character or field
  -M    from first to M'th (included) byte, character or field

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/cut>
or available locally via: info '(coreutils) cut invocation'
"""

_VERSION_TEXT = """\
cut (GNU coreutils) 8.32
Copyright (C) 2020 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by David M. Ihnat, David MacKenzie, and Jim Meyering.
"""


class _CutListError(Exception):
    """Raised when a byte/character/field LIST specification is invalid."""


def _parse_list(
    spec: str, is_fields: bool, complement: bool
) -> list[tuple[int, int | None]]:
    """Parse a GNU cut LIST into sorted, merged 1-based inclusive (lo, hi) ranges.

    hi=None means to the end of the line.
    When complement is False, overlapping ranges are merged while adjacent
    ranges stay separate so --output-delimiter is emitted between them.
    When complement is True, adjacent ranges are merged before complementing.
    """
    pos_noun = "fields" if is_fields else "byte/character positions"
    val_label = "field value" if is_fields else "byte/character position"
    range_label = "field range" if is_fields else "byte or character range"

    if not spec:
        raise _CutListError(f"{pos_noun} are numbered from 1")

    raw: list[tuple[int, int | None]] = []
    for part in spec.split(","):
        if not part:
            raise _CutListError(f"{pos_noun} are numbered from 1")
        if part == "-":
            raise _CutListError("invalid range with no endpoint: -")
        if "-" in part:
            if part.count("-") > 1:
                raise _CutListError(f"invalid {range_label}")
            lo_s, hi_s = part.split("-", 1)
            if lo_s and not lo_s.isdigit():
                raise _CutListError(f"invalid {val_label} \u2018{part}\u2019")
            if hi_s and not hi_s.isdigit():
                raise _CutListError(f"invalid {val_label} \u2018{part}\u2019")
            lo = int(lo_s) if lo_s else 1
            hi: int | None = int(hi_s) if hi_s else None
            if (lo_s and lo == 0) or (hi_s and hi == 0):
                raise _CutListError(f"{pos_noun} are numbered from 1")
            if hi is not None and hi < lo:
                raise _CutListError("invalid decreasing range")
            raw.append((lo, hi))
        else:
            if not part.isdigit():
                raise _CutListError(f"invalid {val_label} \u2018{part}\u2019")
            n = int(part)
            if n == 0:
                raise _CutListError(f"{pos_noun} are numbered from 1")
            raw.append((n, n))

    # Sort by start, with open-ended (hi=None) last for the same start.
    raw.sort(key=lambda r: (r[0], r[1] is None, r[1] or 0))

    if complement:
        # Merge overlapping AND adjacent ranges, then take complement over [1, inf).
        merged: list[tuple[int, int | None]] = []
        for lo, hi in raw:
            if not merged:
                merged.append((lo, hi))
                continue
            prev_lo, prev_hi = merged[-1]
            if prev_hi is None:
                continue
            if lo <= prev_hi + 1:
                new_hi = None if hi is None else max(prev_hi, hi)
                merged[-1] = (prev_lo, new_hi)
            else:
                merged.append((lo, hi))
        comp: list[tuple[int, int | None]] = []
        cur = 1
        for lo, hi in merged:
            if lo > cur:
                comp.append((cur, lo - 1))
            if hi is None:
                cur = -1
                break
            cur = hi + 1
        if cur != -1:
            comp.append((cur, None))
        return comp

    # Non-complement: merge strictly overlapping ranges, keep adjacent distinct.
    merged = []
    for lo, hi in raw:
        if not merged:
            merged.append((lo, hi))
            continue
        prev_lo, prev_hi = merged[-1]
        if prev_hi is None:
            continue
        if lo <= prev_hi:
            new_hi = None if hi is None else max(prev_hi, hi)
            merged[-1] = (prev_lo, new_hi)
        else:
            merged.append((lo, hi))
    return merged


class Command_cut(HoneyPotCommand):
    """
    GNU coreutils 8.32 cut command.
    """

    consumes_stdin = True

    def _try_help(self, msg: str) -> None:
        self.errorWrite(f"cut: {msg}\n")
        self.errorWrite("Try 'cut --help' for more information.\n")
        self.exit(1)

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "b:c:d:f:nsz",
                [
                    "bytes=",
                    "characters=",
                    "delimiter=",
                    "fields=",
                    "only-delimited",
                    "complement",
                    "output-delimiter=",
                    "zero-terminated",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            if err.opt and len(err.opt) == 1 and "requires argument" in err.msg:
                self._try_help(f"option requires an argument -- '{err.opt}'")
            elif err.opt and len(err.opt) > 1 and "requires argument" in err.msg:
                self._try_help(f"option '--{err.opt}' requires an argument")
            elif err.opt and len(err.opt) > 1:
                self._try_help(f"unrecognized option '--{err.opt}'")
            else:
                self._try_help(f"invalid option -- '{err.opt}'")
            return

        mode: str | None = None
        spec: str | None = None
        delim_given = False
        delimiter = "\t"
        suppress = False
        complement = False
        output_delimiter: str | None = None
        zero_terminated = False

        for opt, val in optlist:
            if opt == "--help":
                self.write(_HELP_TEXT)
                self.exit(0)
                return
            elif opt == "--version":
                self.write(_VERSION_TEXT)
                self.exit(0)
                return
            elif opt in ("-b", "--bytes"):
                if mode is not None:
                    self._try_help("only one type of list may be specified")
                    return
                mode = "b"
                spec = val
            elif opt in ("-c", "--characters"):
                if mode is not None:
                    self._try_help("only one type of list may be specified")
                    return
                mode = "c"
                spec = val
            elif opt in ("-f", "--fields"):
                if mode is not None:
                    self._try_help("only one type of list may be specified")
                    return
                mode = "f"
                spec = val
            elif opt in ("-d", "--delimiter"):
                if len(val.encode("utf-8")) > 1:
                    self._try_help("the delimiter must be a single character")
                    return
                delim_given = True
                delimiter = val
            elif opt in ("-s", "--only-delimited"):
                suppress = True
            elif opt == "--complement":
                complement = True
            elif opt == "--output-delimiter":
                output_delimiter = val
            elif opt in ("-z", "--zero-terminated"):
                zero_terminated = True
            elif opt == "-n":
                pass  # ignored in GNU coreutils 8.32

        if mode is None or spec is None:
            self._try_help("you must specify a list of bytes, characters, or fields")
            return

        if delim_given and mode != "f":
            self._try_help(
                "an input delimiter may be specified only when operating on fields"
            )
            return

        if suppress and mode != "f":
            self._try_help(
                "suppressing non-delimited lines makes sense\n\tonly when operating on fields"
            )
            return

        try:
            self.ranges = _parse_list(spec, is_fields=(mode == "f"), complement=complement)
        except _CutListError as err:
            self._try_help(str(err))
            return

        self.mode = mode
        self.in_delim: bytes = delimiter.encode("utf-8") if delimiter else b"\x00"
        if output_delimiter is not None:
            self.out_delim: bytes = output_delimiter.encode("utf-8")
        elif mode == "f":
            self.out_delim = self.in_delim
        else:
            self.out_delim = b""
        self.suppress = suppress
        self.line_delim: bytes = b"\x00" if zero_terminated else b"\n"

        if args:
            for arg in args:
                if arg == "-":
                    if self.input_data is not None:
                        self._process(self.input_data)
                    continue
                pname = self.fs.resolve_path(arg, self.cwd)
                if self.fs.isdir(pname):
                    self.errorWrite(f"cut: {arg}: Is a directory\n")
                    self.exit_code = 1
                    continue
                try:
                    contents = self.fs.file_contents(pname)
                except (fs.FileNotFound, Exception):
                    self.errorWrite(f"cut: {arg}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                self._process(contents)
            self.exit()
        elif self.input_data is not None:
            self._process(self.input_data)
            self.exit()
        # else: wait for interactive stdin via lineReceived / CTRL-D

    def _process(self, data: bytes) -> None:
        if not data:
            return
        lines = data.split(self.line_delim)
        if lines and lines[-1] == b"":
            lines.pop()

        if self.mode in ("b", "c"):
            # In GNU coreutils 8.32, -c behaves identically to -b (byte-oriented).
            for line in lines:
                n = len(line)
                parts: list[bytes] = []
                for lo, hi in self.ranges:
                    start = lo - 1
                    if start >= n:
                        continue
                    part = line[start:] if hi is None else line[start:hi]
                    parts.append(part)
                self.writeBytes(self.out_delim.join(parts) + self.line_delim)
        else:
            for line in lines:
                if self.in_delim not in line:
                    if not self.suppress:
                        self.writeBytes(line + self.line_delim)
                    continue
                fields = line.split(self.in_delim)
                n = len(fields)
                selected: list[bytes] = []
                for lo, hi in self.ranges:
                    start = lo - 1
                    if start >= n:
                        continue
                    if hi is None:
                        selected.extend(fields[start:])
                    else:
                        selected.extend(fields[start:hi])
                self.writeBytes(self.out_delim.join(selected) + self.line_delim)

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="cut",
            input=line,
        )
        self._process(line.encode("utf-8"))

    def eofReceived(self) -> None:
        self.exit()


commands["/usr/bin/cut"] = Command_cut
commands["/bin/cut"] = Command_cut
commands["cut"] = Command_cut
