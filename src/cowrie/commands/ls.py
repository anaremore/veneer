# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import posixpath
import stat
import time
import zlib

from cowrie.shell import devices, fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Group, Passwd

commands = {}

# The type letter ls -l shows for each special file type.
_TYPE_CHARS = {fs.T_CHR: "c", fs.T_BLK: "b", fs.T_SOCK: "s", fs.T_FIFO: "p"}

# GNU coreutils approx_half_year = 31556952 / 2 seconds (365.2425 / 2 days).
_SIX_MONTHS = 15778476

_MONTHS = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

_VALID_TIME_STYLES = frozenset({"full-iso", "long-iso", "iso", "locale"})


def _strftime_utc(fmt: str, ts: float, tm: time.struct_time) -> str:
    """Format a UTC timestamp with GNU-compatible extensions on any OS."""
    nanos = int(round((ts % 1) * 1_000_000_000)) % 1_000_000_000
    out: list[str] = []
    i = 0
    n = len(fmt)
    while i < n:
        if fmt[i] == "%" and i + 1 < n:
            code = fmt[i + 1]
            if code == "%":
                out.append("%%")
            elif code == "e":
                out.append(f"{tm.tm_mday:2d}")
            elif code == "b" or code == "h":
                out.append(_MONTHS[tm.tm_mon])
            elif code == "s":
                out.append(str(int(ts)))
            elif code == "N":
                out.append(f"{nanos:09d}")
            elif code == "z":
                out.append("+0000")
            elif code == "Z":
                out.append("UTC")
            else:
                out.append(fmt[i : i + 2])
            i += 2
        else:
            out.append(fmt[i])
            i += 1
    return time.strftime("".join(out), tm)


def format_ls_time(ts: float, now: float, style: str = "locale") -> str:
    """Format a file timestamp in UTC matching GNU coreutils 8.32 ls."""
    tm = time.gmtime(ts)
    recent = (now - _SIX_MONTHS) <= ts <= now

    if style.startswith("+"):
        fmt = style[1:]
        if "\n" in fmt:
            old_fmt, recent_fmt = fmt.split("\n", 1)
            fmt = recent_fmt if recent else old_fmt
        return _strftime_utc(fmt, ts, tm)

    norm = style[6:] if style.startswith("posix-") else style
    if norm == "full-iso":
        nanos = int(round((ts % 1) * 1_000_000_000)) % 1_000_000_000
        return f"{time.strftime('%Y-%m-%d %H:%M:%S', tm)}.{nanos:09d} +0000"
    if norm == "long-iso":
        return time.strftime("%Y-%m-%d %H:%M", tm)
    if norm == "iso":
        if recent:
            return time.strftime("%m-%d %H:%M", tm)
        return time.strftime("%Y-%m-%d ", tm)
    # Default: locale (C.UTF-8)
    if recent:
        return f"{_MONTHS[tm.tm_mon]} {tm.tm_mday:2d} {tm.tm_hour:02d}:{tm.tm_min:02d}"
    return f"{_MONTHS[tm.tm_mon]} {tm.tm_mday:2d}  {tm.tm_year:4d}"


class Command_ls(HoneyPotCommand):
    # GNU ls treats a failed write as serious trouble.
    closed_stdout_status = 2

    def uid2name(self, uid: int) -> str:
        try:
            name: str = Passwd().getpwuid(uid)["pw_name"]
        except Exception:
            return str(uid)
        else:
            return name

    def gid2name(self, gid: int) -> str:
        try:
            group: str = Group().getgrgid(gid)["gr_name"]
        except Exception:
            return str(gid)
        else:
            return group

    def call(self) -> None:
        path = self.cwd
        paths = []
        self.showHidden = False
        self.showDirectories = False
        self.showHumanReadable = False
        self.showInode = False
        self.showBlocks = False
        self.onePerLine = False
        self.longFormat = False
        self.dereference = False
        self.time_style = "locale"
        self.sort_by = "name"  # "name", "time", "size", "none"
        self.sort_reverse = False
        self._explicit_sort = False
        self._time_flag = False
        func = self.do_ls_normal

        # Parse options or display no files
        try:
            opts, args = getopt.gnu_getopt(
                self.args,
                "1@ABCFGHLOPRSTUWabcdefghiklmnopqrstuvwx",
                ["help", "version", "param", "full-time", "time-style=", "reverse", "size"],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"ls: {err}\n")
            self.errorWrite("Try 'ls --help' for more information.\n")
            self.exit_code = 2
            return
        for x, a in opts:
            if x == "-l":
                func = self.do_ls_l
                self.longFormat = True
            elif x == "--full-time":
                func = self.do_ls_l
                self.longFormat = True
                self.time_style = "full-iso"
            elif x == "--time-style":
                if not a.startswith("+"):
                    norm = a[6:] if a.startswith("posix-") else a
                    if norm not in _VALID_TIME_STYLES:
                        self.errorWrite(
                            f"ls: invalid argument \u2018{a}\u2019 for \u2018time style\u2019\n"
                            "Valid arguments are:\n"
                            "  - [posix-]full-iso\n"
                            "  - [posix-]long-iso\n"
                            "  - [posix-]iso\n"
                            "  - [posix-]locale\n"
                            "  - +FORMAT (e.g., +%H:%M) for a 'date'-style format\n"
                            "Try 'ls --help' for more information.\n"
                        )
                        self.exit_code = 2
                        return
                self.time_style = a
            elif x in ("-L", "-H"):
                self.dereference = True
            elif x == "-h":
                self.showHumanReadable = True
            elif x == "-a":
                self.showHidden = True
            elif x == "-d":
                self.showDirectories = True
            elif x == "-i":
                self.showInode = True
            elif x in ("-s", "--size"):
                self.showBlocks = True
            elif x == "-1":
                self.onePerLine = True
            elif x in ("-r", "--reverse"):
                self.sort_reverse = True
            elif x == "-t":
                self.sort_by = "time"
                self._explicit_sort = True
            elif x == "-S":
                self.sort_by = "size"
                self._explicit_sort = True
            elif x == "-U":
                self.sort_by = "none"
                self._explicit_sort = True
            elif x in ("-u", "-c"):
                self._time_flag = True

        # GNU ls: -u/-c without -l and without another sort option sorts by time.
        if self._time_flag and not self.longFormat and not self._explicit_sort:
            self.sort_by = "time"

        for arg in args:
            resolved = self.protocol.fs.resolve_path(arg, self.cwd)
            # bash expands ~ before ls runs, so ls names it by the expanded path
            paths.append((resolved, resolved if arg.startswith("~") else arg))

        if not paths:
            func(path, path)
        else:
            # With several operands each directory gets a "name:" header and a
            # blank line before the next, as GNU ls prints them.
            several = len(paths) > 1
            first = True
            for path, name in paths:
                if several and self._lists_directory(path, name):
                    self.write(f"{'' if first else chr(10)}{name}:\n")
                first = False
                func(path, name)

    def _operand_link(self, path: str, name: str) -> list | None:
        """The symlink node an operand names when ls shows the link itself
        rather than what it points to: with -l or -d (and no -L/-H), unless
        the operand ends in "/"."""
        if self.dereference or name.endswith("/"):
            return None
        if not (self.longFormat or self.showDirectories):
            return None
        node = self.protocol.fs.getfile(path, follow_symlinks=False)
        if node is not None and node[fs.A_TYPE] == fs.T_LINK:
            return node
        return None

    def _lists_directory(self, path: str, name: str) -> bool:
        return (
            self.protocol.fs.isdir(path)
            and not self.showDirectories
            and self._operand_link(path, name) is None
        )

    def get_dir_files(self, path, name):
        self._listing_dir = False
        try:
            link = self._operand_link(path, name)
            if link is not None:
                file = list(link)
                file[fs.A_NAME] = name
                return [file]
            if self.protocol.fs.isdir(path) and not self.showDirectories:
                self._listing_dir = True
                files = list(self.protocol.fs.get_path(path))
                if self.showHidden:
                    dot = list(self.protocol.fs.getfile(path))
                    dot[fs.A_NAME] = "."
                    files.append(dot)
                    raw_dotdot = self.protocol.fs.getfile(posixpath.split(path)[0])
                    dotdot = list(raw_dotdot) if raw_dotdot else list(self.protocol.fs.getfile(path))
                    dotdot[fs.A_NAME] = ".."
                    files.append(dotdot)
                    for entry in (dot, dotdot):
                        if not entry[fs.A_SIZE]:
                            entry[fs.A_SIZE] = 4096
                else:
                    files = [x for x in files if not x[fs.A_NAME].startswith(".")]
                if self.sort_by == "name":
                    files.sort(key=lambda x: x[fs.A_NAME], reverse=self.sort_reverse)
                elif self.sort_by == "time":
                    files.sort(key=lambda x: x[fs.A_NAME])
                    files.sort(key=lambda x: x[fs.A_CTIME], reverse=True)
                    if self.sort_reverse:
                        files.reverse()
                elif self.sort_by == "size":
                    files.sort(key=lambda x: x[fs.A_NAME])
                    files.sort(key=lambda x: x[fs.A_SIZE], reverse=True)
                    if self.sort_reverse:
                        files.reverse()
            else:
                file = list(self.protocol.fs.getfile(path))
                file[fs.A_NAME] = name
                files = [file]
        except Exception:
            self.errorWrite(f"ls: cannot access '{name}': No such file or directory\n")
            self.exit_code = 2
            return
        return files

    @staticmethod
    def _nlink(file) -> int:
        """Hard link count: a directory has one per subdirectory plus its own
        entry and ".", everything else one."""
        if file[fs.A_TYPE] != fs.T_DIR:
            return 1
        contents = file[fs.A_CONTENTS]
        if not isinstance(contents, (list, tuple)):
            return 2
        return 2 + sum(
            1 for c in contents if isinstance(c, (list, tuple)) and c[fs.A_TYPE] == fs.T_DIR
        )

    def _inode_for(self, base_path: str, fname: str) -> int:
        full = posixpath.normpath(posixpath.join(base_path, fname))
        return (zlib.crc32(full.encode("utf-8", errors="ignore")) & 0x7FFFFF) | 2

    def _entry_blocks(self, path: str, file: fs.Node) -> int:
        entry_path = (
            posixpath.join(path, file[fs.A_NAME]) if self._listing_dir else path
        )
        return fs.allocated_blocks_1k(file, entry_path)

    def _format_blocks(self, blocks_1k: int) -> str:
        if self.showHumanReadable:
            return fs.format_human_size(blocks_1k * 1024)
        return str(blocks_1k)

    def do_ls_normal(self, path: str, name: str) -> None:
        files = self.get_dir_files(path, name)
        if files is None:
            return
        if self.showBlocks and self._listing_dir:
            total_blocks = sum(self._entry_blocks(path, x) for x in files)
            self.write(f"total {self._format_blocks(total_blocks)}\n")
        if not files:
            return

        block_strs: list[str] = []
        block_w = 0
        if self.showBlocks:
            block_strs = [
                self._format_blocks(self._entry_blocks(path, x)) for x in files
            ]
            block_w = max(len(b) for b in block_strs)

        line = []
        for i, x in enumerate(files):
            parts = []
            if self.showInode:
                parts.append(str(self._inode_for(path, x[fs.A_NAME])))
            if self.showBlocks:
                parts.append(block_strs[i].rjust(block_w))
            parts.append(x[fs.A_NAME])
            line.append(" ".join(parts))
        if not line:
            return
        maxlen = max(len(x) for x in line)

        try:
            wincols = self.protocol.user.windowSize[1]
        except AttributeError:
            wincols = 80

        # Names are padded to the column width only when another name follows
        # on the same line, so no line ends in spaces.
        # Like GNU ls, print one name per line unless stdout is a terminal.
        if self.onePerLine or self.showInode or not self.stdout_is_tty():
            perline = 1
        else:
            perline = max(1, wincols // (maxlen + 1))
        for start in range(0, len(line), perline):
            row = line[start : start + perline]
            self.write("".join(f.ljust(maxlen + 1) for f in row[:-1]) + row[-1] + "\n")

    def do_ls_l(self, path: str, name: str) -> None:
        """
        Display detailed information about files
        Mimics the output of GNU ls -l and supports the following options:
        -a, -h, -s

        :param path: The path to list
        :param name: The path as the command line named it
        """
        files = self.get_dir_files(path, name)
        if files is None:
            return
        entry_blocks = [self._entry_blocks(path, x) for x in files]
        if self._listing_dir:
            blocks = sum(entry_blocks)
            self.write(f"total {self._format_blocks(blocks)}\n")
        if not files:
            return
        block_strs: list[str] = []
        block_w = 0
        if self.showBlocks:
            block_strs = [self._format_blocks(b) for b in entry_blocks]
            block_w = max(len(b) for b in block_strs)
        # Create a list to hold formatted sizes for display
        formatted_sizes = []
        filesize_str_extent = 0
        if len(files):
            filesize_str_extent = max(len(str(x[fs.A_SIZE])) for x in files)
            if self.showHumanReadable:
                # GNU rounds up and keeps one decimal only below 10: 1.4K, 15K, 64G.
                formatted_sizes = [fs.format_human_size(x[fs.A_SIZE]) for x in files]
                # Recalculate the extent with the formatted sizes
                filesize_str_extent = max(len(size) for size in formatted_sizes)
            else:
                formatted_sizes = [str(x[fs.A_SIZE]) for x in files]

        # A device shows "major, minor" where the size goes, the two numbers
        # aligned in their own columns as GNU ls does.
        numbers = [
            devices.device_number(
                posixpath.join(path, x[fs.A_NAME]) if self._listing_dir else path
            )
            if x[fs.A_TYPE] in (fs.T_CHR, fs.T_BLK)
            else None
            for x in files
        ]
        present = [n for n in numbers if n is not None]
        if present:
            major_w = max(len(str(n[0])) for n in present)
            minor_w = max(len(str(n[1])) for n in present)
            for i, number in enumerate(numbers):
                if number is not None:
                    formatted_sizes[i] = (
                        f"{str(number[0]).rjust(major_w)}, {str(number[1]).rjust(minor_w)}"
                    )
            filesize_str_extent = max(len(x) for x in formatted_sizes)

        user_name_str_extent = 0
        if len(files):
            user_name_str_extent = max(len(self.uid2name(x[fs.A_UID])) for x in files)

        group_name_str_extent = 0
        if len(files):
            group_name_str_extent = max(len(self.gid2name(x[fs.A_GID])) for x in files)

        nlink_extent = max(len(str(self._nlink(x))) for x in files)
        now = time.time()

        for i, file in enumerate(files):
            perms = ["-"] * 10
            if file[fs.A_MODE] & stat.S_IRUSR:
                perms[1] = "r"
            if file[fs.A_MODE] & stat.S_IWUSR:
                perms[2] = "w"
            if file[fs.A_MODE] & stat.S_IXUSR:
                perms[3] = "x"
            if file[fs.A_MODE] & stat.S_ISUID:
                perms[3] = "S"
            if file[fs.A_MODE] & stat.S_IXUSR and file[fs.A_MODE] & stat.S_ISUID:
                perms[3] = "s"

            if file[fs.A_MODE] & stat.S_IRGRP:
                perms[4] = "r"
            if file[fs.A_MODE] & stat.S_IWGRP:
                perms[5] = "w"
            if file[fs.A_MODE] & stat.S_IXGRP:
                perms[6] = "x"
            if file[fs.A_MODE] & stat.S_ISGID:
                perms[6] = "S"
            if file[fs.A_MODE] & stat.S_IXGRP and file[fs.A_MODE] & stat.S_ISGID:
                perms[6] = "s"

            if file[fs.A_MODE] & stat.S_IROTH:
                perms[7] = "r"
            if file[fs.A_MODE] & stat.S_IWOTH:
                perms[8] = "w"
            if file[fs.A_MODE] & stat.S_IXOTH:
                perms[9] = "x"
            if file[fs.A_MODE] & stat.S_ISVTX:
                perms[9] = "T"
            if file[fs.A_MODE] & stat.S_IXOTH and file[fs.A_MODE] & stat.S_ISVTX:
                perms[9] = "t"

            linktarget = ""

            if file[fs.A_TYPE] == fs.T_DIR:
                perms[0] = "d"
            elif file[fs.A_TYPE] in _TYPE_CHARS:
                perms[0] = _TYPE_CHARS[file[fs.A_TYPE]]
            elif file[fs.A_TYPE] == fs.T_LINK:
                perms[0] = "l"
                linkpath = (
                    posixpath.join(path, file[fs.A_NAME]) if self._listing_dir else path
                )
                linktarget = f" -> {self.protocol.fs.link_text(linkpath, file)}"

            permstr = "".join(perms)
            timestr = format_ls_time(float(file[fs.A_CTIME]), now, self.time_style)

            line = "{} {} {} {} {} {} {}{}".format(
                permstr,
                str(self._nlink(file)).rjust(nlink_extent),
                self.uid2name(file[fs.A_UID]).ljust(user_name_str_extent),
                self.gid2name(file[fs.A_GID]).ljust(group_name_str_extent),
                formatted_sizes[i].rjust(filesize_str_extent),
                timestr,
                file[fs.A_NAME],
                linktarget,
            )
            if self.showBlocks:
                line = f"{block_strs[i].rjust(block_w)} {line}"
            if self.showInode:
                line = f"{self._inode_for(path, file[fs.A_NAME])} {line}"

            self.write(f"{line}\n")


commands["/bin/ls"] = Command_ls
commands["ls"] = Command_ls
commands["/bin/dir"] = Command_ls
commands["dir"] = Command_ls
