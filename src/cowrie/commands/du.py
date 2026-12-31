# SPDX-FileCopyrightText: 2018 Danilo Vargas <danilo.vargas@csiete.org>
# SPDX-FileCopyrightText: 2018-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import posixpath
import re

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

commands = {}


class Command_du(HoneyPotCommand):
    def message_help(self) -> str:
        return """Usage: du [OPTION]... [FILE]...
  or:  du [OPTION]... --files0-from=F
Summarize disk usage of the set of FILEs, recursively for directories.

Mandatory arguments to long options are mandatory for short options too.
  -0, --null            end each output line with NUL, not newline
  -a, --all             write counts for all files, not just directories
      --apparent-size   print apparent sizes, rather than disk usage; although
                          the apparent size is usually smaller, it may be
                          larger due to holes in ('sparse') files, internal
                          fragmentation, indirect blocks, and the like
  -B, --block-size=SIZE  scale sizes by SIZE before printing them; e.g.,
                           '-BM' prints sizes in units of 1,048,576 bytes;
                           see SIZE format below
  -b, --bytes           equivalent to '--apparent-size --block-size=1'
  -c, --total           produce a grand total
  -D, --dereference-args  dereference only symlinks that are listed on the
                          command line
  -d, --max-depth=N     print the total for a directory (or file, with --all)
                          only if it is N or fewer levels below the command
                          line argument;  --max-depth=0 is the same as
                          --summarize
      --files0-from=F   summarize disk usage of the
                          NUL-terminated file names specified in file F;
                          if F is -, then read names from standard input
  -H                    equivalent to --dereference-args (-D)
  -h, --human-readable  print sizes in human readable format (e.g., 1K 234M 2G)
      --inodes          list inode usage information instead of block usage
  -k                    like --block-size=1K
  -L, --dereference     dereference all symbolic links
  -l, --count-links     count sizes many times if hard linked
  -m                    like --block-size=1M
  -P, --no-dereference  don't follow any symbolic links (this is the default)
  -S, --separate-dirs   for directories do not include size of subdirectories
      --si              like -h, but use powers of 1000 not 1024
  -s, --summarize       display only a total for each argument
  -t, --threshold=SIZE  exclude entries smaller than SIZE if positive,
                          or entries greater than SIZE if negative
      --time            show time of the last modification of any file in the
                          directory, or any of its subdirectories
      --time=WORD       show time as WORD instead of modification time:
                          atime, access, use, ctime or status
      --time-style=STYLE  show times using STYLE, which can be:
                            full-iso, long-iso, iso, or +FORMAT;
                            FORMAT is interpreted like in 'date'
  -X, --exclude-from=FILE  exclude files that match any pattern in FILE
      --exclude=PATTERN    exclude files that match PATTERN
  -x, --one-file-system    skip directories on different file systems
      --help     display this help and exit
      --version  output version information and exit

Display values are in units of the first available SIZE from --block-size,
and the DU_BLOCK_SIZE, BLOCK_SIZE and BLOCKSIZE environment variables.
Otherwise, units default to 1024 bytes (or 512 if POSIXLY_CORRECT is set).

The SIZE argument is an integer and optional unit (example: 10K is 10*1024).
Units are K,M,G,T,P,E,Z,Y (powers of 1024) or KB,MB,... (powers of 1000).
Binary prefixes can be used, too: KiB=K, MiB=M, and so on.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/du>
or available locally via: info '(coreutils) du invocation'\n"""

    def message_version(self) -> str:
        return (
            "du (GNU coreutils) 8.32\n"
            "Copyright (C) 2020 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
            "This is free software: you are free to change and redistribute it.\n"
            "There is NO WARRANTY, to the extent permitted by law.\n\n"
            "Written by Torbjorn Granlund, David MacKenzie, Paul Eggert,\n"
            "and Jim Meyering.\n"
        )

    def _format_size(self, size_bytes: int) -> str:
        if self._human:
            return fs.format_human_size(size_bytes, si=self._si)
        if self._block_size == 1:
            return str(size_bytes) + self._unit_suffix
        if size_bytes <= 0:
            return "0" + self._unit_suffix
        blocks = (size_bytes + self._block_size - 1) // self._block_size
        return str(blocks) + self._unit_suffix

    @staticmethod
    def _getopt_message(err: getopt.GetoptError, longopts: list[str]) -> str:
        """Python getopt's error, reworded as glibc getopt_long prints it."""
        opt, msg = err.opt or "", err.msg
        if not msg.startswith("option --"):
            if "requires argument" in msg:
                return f"option requires an argument -- '{opt}'"
            return f"invalid option -- '{opt}'"
        if "requires argument" in msg:
            return f"option '--{opt}' requires an argument"
        if "must not have an argument" in msg:
            return f"option '--{opt}' doesn't allow an argument"
        if "not a unique prefix" in msg:
            names = "".join(
                f" '--{o.rstrip('=')}'" for o in longopts if o.startswith(opt)
            )
            return f"option '--{opt}' is ambiguous; possibilities:{names}"
        return f"unrecognized option '--{opt}'"

    @staticmethod
    def _parse_size(val: str) -> tuple[int, str] | None:
        """GNU size spec ('2', 'M', '1M', 'KB', 'KiB') -> (bytes, suffix to print).

        A bare unit (no number) makes du print that unit after each size,
        e.g. -BM gives '1M' and -BKB gives '17kB'; with a number it doesn't.
        """
        m = re.fullmatch(r"(\d*)([kKMGTPEZY])?(iB|B)?", val)
        if not m or not val or (m.group(3) and not m.group(2)):
            return None
        digits, unit, tail = m.groups()
        number = int(digits) if digits else 1
        if unit is None:
            return (number, "") if number > 0 else None
        exp = "KMGTPEZY".index(unit.upper()) + 1
        base = 1000 if tail == "B" else 1024
        suffix = ""
        if not digits:
            suffix = ("k" if unit.upper() == "K" else unit.upper()) + "B" if base == 1000 else unit.upper()
        size = number * base**exp
        return (size, suffix) if size > 0 else None

    def _node_bytes(self, node: fs.Node, resolved_path: str) -> int:
        if self._apparent:
            if fs.is_virtual_fs_path(resolved_path):
                return 0
            return max(0, int(node[fs.A_SIZE]))
        return fs.allocated_blocks_1k(node, resolved_path) * 1024

    def _emit(self, size_bytes: int, display_path: str) -> None:
        t = self._threshold
        if (t < 0 and size_bytes > -t) or (t > 0 and size_bytes < t):
            return
        self.write(f"{self._format_size(size_bytes)}\t{display_path}{self._end}")

    def _walk(
        self,
        resolved_path: str,
        display_path: str,
        depth: int,
        follow: bool,
    ) -> int:
        node = self.protocol.fs.getfile(resolved_path, follow_symlinks=follow)
        if node is None:
            return 0
        own = self._node_bytes(node, resolved_path)
        if node[fs.A_TYPE] != fs.T_DIR:
            if depth == 0 or (
                self._show_all
                and (self._max_depth is None or depth <= self._max_depth)
            ):
                self._emit(own, display_path)
            return own

        # With -L a symlink can lead back to a directory above it; like du(1),
        # count each directory once rather than recurse forever.
        if id(node) in self._visited:
            return 0
        self._visited.add(id(node))

        total = own
        children = node[fs.A_CONTENTS]
        # Base-image directories are frozen tuples until written to.
        if isinstance(children, (list, tuple)):
            for child in children:
                cname = child[fs.A_NAME]
                if cname in (".", ".."):
                    continue
                child_resolved = posixpath.join(resolved_path, cname)
                if display_path == "/":
                    child_display = "/" + cname
                elif display_path.endswith("/"):
                    child_display = display_path + cname
                else:
                    child_display = f"{display_path}/{cname}"
                child_total = self._walk(
                    child_resolved,
                    child_display,
                    depth + 1,
                    follow=self._deref_all,
                )
                if not self._separate_dirs or child[fs.A_TYPE] != fs.T_DIR:
                    total += child_total

        if depth == 0 or self._max_depth is None or depth <= self._max_depth:
            self._emit(total, display_path)
        return total

    def call(self) -> None:
        self._visited: set[int] = set()
        self._human = False
        self._si = False
        self._show_all = False
        self._summarize = False
        self._total = False
        self._apparent = False
        self._separate_dirs = False
        self._deref_all = False
        self._deref_args = False
        self._block_size = 1024
        self._unit_suffix = ""
        self._threshold = 0
        self._max_depth: int | None = None
        self._end = "\n"

        # Same order as du.c's long_options, which GNU getopt follows when it
        # lists the possibilities for an ambiguous prefix.
        longopts = [
            "all", "apparent-size", "block-size=", "bytes", "count-links",
            "dereference", "dereference-args", "exclude=", "exclude-from=",
            "files0-from=", "human-readable", "inodes", "si", "max-depth=",
            "null", "no-dereference", "one-file-system", "separate-dirs",
            "summarize", "total", "threshold=", "time-style=", "help", "version",
        ]  # fmt: skip
        try:
            opts, args = getopt.gnu_getopt(
                self.args, "0abB:cDd:HhklLmPSst:xX:", longopts
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"du: {self._getopt_message(err, longopts)}\n")
            self.errorWrite("Try 'du --help' for more information.\n")
            self.exit_code = 1
            return

        for opt, val in opts:
            if opt == "--help":
                self.write(self.message_help())
                return
            if opt == "--version":
                self.write(self.message_version())
                return
            if opt in ("-0", "--null"):
                self._end = "\0"
            elif opt in ("-a", "--all"):
                self._show_all = True
            elif opt == "--apparent-size":
                self._apparent = True
            elif opt in ("-b", "--bytes"):
                self._apparent = True
                self._block_size = 1
                self._human = False
            elif opt in ("-c", "--total"):
                self._total = True
            elif opt in ("-D", "-H", "--dereference-args"):
                self._deref_args = True
            elif opt in ("-L", "--dereference"):
                self._deref_all = True
                self._deref_args = True
            elif opt in ("-P", "--no-dereference"):
                self._deref_all = False
                self._deref_args = False
            elif opt in ("-d", "--max-depth"):
                try:
                    d = int(val)
                except ValueError:
                    d = -1
                if d < 0:
                    self.errorWrite(f"du: invalid maximum depth ‘{val}’\n")
                    self.errorWrite("Try 'du --help' for more information.\n")
                    self.exit_code = 1
                    return
                self._max_depth = d
            elif opt in ("-B", "--block-size"):
                parsed = self._parse_size(val)
                if parsed is None:
                    self.errorWrite(f"du: invalid {opt} argument '{val}'\n")
                    self.exit_code = 1
                    return
                self._block_size, self._unit_suffix = parsed
                self._human = False
            elif opt in ("-t", "--threshold"):
                neg = val.startswith("-")
                parsed = self._parse_size(val[1:] if neg else val)
                if parsed is None:
                    self.errorWrite(f"du: invalid {opt} argument '{val}'\n")
                    self.exit_code = 1
                    return
                self._threshold = -parsed[0] if neg else parsed[0]
            elif opt in ("-h", "--human-readable"):
                self._human = True
                self._si = False
            elif opt == "--si":
                self._human = True
                self._si = True
            elif opt == "-k":
                self._block_size = 1024
                self._unit_suffix = ""
                self._human = False
            elif opt == "-m":
                self._block_size = 1024 * 1024
                self._unit_suffix = ""
                self._human = False
            elif opt in ("-s", "--summarize"):
                self._summarize = True
            elif opt in ("-S", "--separate-dirs"):
                self._separate_dirs = True

        if self._summarize:
            if self._show_all:
                self.errorWrite("du: cannot both summarize and show all entries\n")
                self.errorWrite("Try 'du --help' for more information.\n")
                self.exit_code = 1
                return
            self._max_depth = 0

        operands = args if args else ["."]
        grand_total = 0
        for operand in operands:
            resolved = self.protocol.fs.resolve_path(operand, self.cwd)
            follow_top = self._deref_all or self._deref_args or operand.endswith("/")
            node = self.protocol.fs.getfile(resolved, follow_symlinks=follow_top)
            if node is None:
                self.errorWrite(
                    f"du: cannot access '{operand}': No such file or directory\n"
                )
                self.exit_code = 1
                continue
            grand_total += self._walk(resolved, operand, 0, follow=follow_top)

        if self._total:
            self._emit(grand_total, "total")


commands["du"] = Command_du
commands["/usr/bin/du"] = Command_du
commands["/bin/du"] = Command_du
