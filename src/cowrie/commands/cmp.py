# SPDX-License-Identifier: BSD-3-Clause

"""``cmp`` from GNU diffutils 3.8.

A binary diffed with ``cmp -l`` against a copy is a standard check that a
copy is faithful; without this command the stock file ran silently and
reported no differences between files whose md5 sums differ.
"""

from __future__ import annotations

import getopt

from cowrie.shell import fs, stock_usage
from cowrie.shell.command import HoneyPotCommand

commands = {}

# Lines `cmp -l` may print before it stops (two whole 64 MiB images that
# differ everywhere would otherwise be written out line by line).
MAX_LIST_LINES = 200_000


def _caret(byte: int) -> str:
    """A byte as cat -v shows it, the way `cmp -b` prints it."""
    prefix = ""
    if byte >= 128:
        prefix, byte = "M-", byte - 128
    if byte < 32:
        return f"{prefix}^{chr(byte + 64)}"
    if byte == 127:
        return f"{prefix}^?"
    return prefix + chr(byte)


def _size(text: str) -> int | None:
    """A cmp SKIP or LIMIT: a decimal count with an optional size suffix."""
    units = {"": 1, "kB": 1000, "K": 1024, "KiB": 1024, "MB": 1000**2, "M": 1024**2,
             "MiB": 1024**2, "GB": 1000**3, "G": 1024**3, "GiB": 1024**3}
    digits = ""
    while text and text[0].isdigit():
        digits, text = digits + text[0], text[1:]
    if not digits or text not in units:
        return None
    return int(digits) * units[text]


class Command_cmp(HoneyPotCommand):
    consumes_stdin = True

    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "cmp"
        resp = stock_usage.lookup("cmp", self.args, argv0=argv0, path="/usr/bin/cmp")
        if resp is not None and (not self.args or self.args[0].startswith("-")):
            out, err, rc = resp
            if out:
                self.write(out)
            if err:
                self.errorWrite(err)
            self.exit_code = rc
            return
        try:
            opts, operands = getopt.gnu_getopt(
                self.args,
                "bi:ln:sv",
                ["print-bytes", "ignore-initial=", "verbose", "bytes=", "quiet",
                 "silent", "version", "help"],
            )
        except getopt.GetoptError as err:
            opt = err.opt or ""
            if len(opt) > 1:
                self.errorWrite(f"{argv0}: unrecognized option '--{opt}'\n")
            else:
                self.errorWrite(f"{argv0}: invalid option -- '{opt}'\n")
            self.errorWrite(f"{argv0}: Try '{argv0} --help' for more information.\n")
            self.exit_code = 2
            return

        print_bytes = verbose = silent = False
        limit: int | None = None
        skips = [0, 0]
        for opt, value in opts:
            if opt in ("--help", "--version", "-v"):
                key = "--help" if opt == "--help" else "--version"
                r = stock_usage.lookup("cmp", [key], argv0=argv0, path="/usr/bin/cmp")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("-b", "--print-bytes"):
                print_bytes = True
            elif opt in ("-l", "--verbose"):
                verbose = True
            elif opt in ("-s", "--quiet", "--silent"):
                silent = True
            elif opt in ("-n", "--bytes"):
                limit = _size(value)
                if limit is None:
                    self.errorWrite(f"{argv0}: invalid --bytes value '{value}'\n")
                    self.exit_code = 2
                    return
            elif opt in ("-i", "--ignore-initial"):
                parts = value.split(":", 1)
                parsed = [_size(p) for p in parts]
                if any(p is None for p in parsed):
                    self.errorWrite(f"{argv0}: invalid --ignore-initial value '{value}'\n")
                    self.exit_code = 2
                    return
                skips = [parsed[0], parsed[-1]]  # type: ignore[list-item]

        if verbose and silent:
            self.errorWrite(f"{argv0}: options -l and -s are incompatible\n")
            self.exit_code = 2
            return
        if not operands:
            self.errorWrite(f"{argv0}: missing operand after '{argv0}'\n")
            self.errorWrite(f"{argv0}: Try '{argv0} --help' for more information.\n")
            self.exit_code = 2
            return
        if len(operands) > 4:
            self.errorWrite(f"{argv0}: extra operand '{operands[4]}'\n")
            self.errorWrite(f"{argv0}: Try '{argv0} --help' for more information.\n")
            self.exit_code = 2
            return
        names = [operands[0], operands[1] if len(operands) > 1 else "-"]
        for i, extra in enumerate(operands[2:4]):
            parsed_skip = _size(extra)
            if parsed_skip is None:
                self.errorWrite(f"{argv0}: invalid --ignore-initial value '{extra}'\n")
                self.exit_code = 2
                return
            skips[i] = parsed_skip

        datas: list[bytes] = []
        for name in names:
            data = self._read(argv0, name)
            if data is None:
                self.exit_code = 2
                return
            datas.append(data)
        a, b = datas[0][skips[0]:], datas[1][skips[1]:]
        if limit is not None:
            a, b = a[:limit], b[:limit]

        common = min(len(a), len(b))
        width = max(1, len(str(common)))
        differed = False
        line = 1
        printed = 0
        for offset in range(common):
            x, y = a[offset], b[offset]
            if x == y:
                if x == 10:
                    line += 1
                continue
            differed = True
            if silent:
                break
            if not verbose:
                text = f"{names[0]} {names[1]} differ: byte {offset + 1}, line {line}"
                if print_bytes:
                    text += f" is {x:3o} {_caret(x)} {y:3o} {_caret(y)}"
                self.write(text + "\n")
                break
            if print_bytes:
                self.write(f"{offset + 1:>{width}} {x:3o} {_caret(x):<4} {y:3o} {_caret(y)}\n")
            else:
                self.write(f"{offset + 1:>{width}} {x:3o} {y:3o}\n")
            printed += 1
            if printed >= MAX_LIST_LINES:
                break

        if len(a) != len(b) and (verbose or not differed):
            short = names[0] if len(a) < len(b) else names[1]
            if not silent:
                if common == 0:
                    self.errorWrite(f"{argv0}: EOF on {short} which is empty\n")
                elif verbose:
                    self.errorWrite(f"{argv0}: EOF on {short} after byte {common}\n")
                else:
                    lines = a[:common].count(b"\n") + 1
                    self.errorWrite(
                        f"{argv0}: EOF on {short} after byte {common}, line {lines}\n"
                    )
            differed = True
        self.exit_code = 1 if differed else 0

    def _read(self, argv0: str, name: str) -> bytes | None:
        if name == "-":
            data = self.input_data or b""
            return data if isinstance(data, bytes) else str(data).encode()
        path = self.fs.resolve_path(name, self.cwd)
        if self.fs.isdir(path):
            self.errorWrite(f"{argv0}: {name}: Is a directory\n")
            return None
        try:
            return self.fs.file_contents(path)
        except (fs.FileNotFound, FileNotFoundError):
            self.errorWrite(f"{argv0}: {name}: No such file or directory\n")
            return None
        except PermissionError:
            self.errorWrite(f"{argv0}: {name}: Permission denied\n")
            return None


commands["/usr/bin/cmp"] = Command_cmp
commands["/bin/cmp"] = Command_cmp
commands["cmp"] = Command_cmp
