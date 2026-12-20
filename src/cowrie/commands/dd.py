# SPDX-FileCopyrightText: 2017-2023 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
dd commands
"""

from __future__ import annotations

import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CONTENTS, A_SIZE, FileNotFound, OperationNotPermitted

commands = {}


class Command_dd(HoneyPotCommand):
    """
    dd command
    """

    consumes_stdin = True

    ddargs: dict[str, str]

    def start(self) -> None:
        self.ddargs = {}

        if self.args and self.args[0] != ">":
            for arg in self.args:
                if "=" not in arg:
                    self.errorWrite(f"dd: unrecognized operand '{arg}'\n")
                    self._finish(success=False)
                    return
                operand, value = arg.split("=", 1)
                if operand not in ("if", "bs", "of", "count"):
                    self.errorWrite(f"dd: unrecognized operand '{operand}'\n")
                    self._finish(success=False)
                    return
                self.ddargs[operand] = value

        block = 512
        if "bs" in self.ddargs:
            block = parse_size(self.ddargs["bs"])
            if block <= 0:
                self.errorWrite(f"dd: invalid number: '{self.ddargs['bs']}'\n")
                self._finish(success=False)
                return

        c = -1
        if "count" in self.ddargs:
            try:
                c = int(self.ddargs["count"])
            except ValueError:
                c = -1
            if c < 0:
                self.errorWrite(f"dd: invalid number: '{self.ddargs['count']}'\n")
                self._finish(success=False)
                return

        if "if" in self.ddargs:
            iname = self.ddargs["if"]
            pname = self.fs.resolve_path(iname, self.cwd)
            if self.fs.isdir(pname):
                self.errorWrite(f"dd: {iname}: Is a directory\n")
                self._finish(success=False)
                return
            try:
                data = self.fs.file_contents(pname)
            except FileNotFound:
                self.errorWrite(f"dd: {iname}: No such file or directory\n")
                self._finish(success=False)
                return
            if not self._write_limited(data, block, c):
                self._finish(success=False)
                return
            self._finish(success=True)
            return

        if self.input_data is not None:
            if not self._write_limited(self.input_data, block, c):
                self._finish(success=False)
                return
            self._finish(success=True)

    def _write_limited(self, data: bytes, block: int, count: int) -> bool:
        if count >= 0:
            data = data[: block * count]
        self._bytes_transferred = len(data)
        self._block_size = block or 512
        if "of" in self.ddargs:
            oname = self.ddargs["of"]
            opath = self.fs.resolve_path(oname, self.cwd)
            if opath != "/dev/null":
                try:
                    self.fs.mkfile(
                        opath, self.user["uid"], self.user["gid"], len(data), 33188
                    )
                    fobj = self.fs.getfile(opath)
                    if fobj is not None:
                        fobj[A_CONTENTS] = data
                        fobj[A_SIZE] = len(data)
                except OperationNotPermitted:
                    self.errorWrite(
                        f"dd: failed to open '{oname}': Operation not permitted\n"
                    )
                    return False
                except Exception:
                    pass
        elif data:
            self.writeBytes(data)
        return True

    def _finish(self, success: bool = True) -> None:
        if success:
            nbytes = getattr(self, "_bytes_transferred", 0)
            bs = getattr(self, "_block_size", 512) or 512
            full, partial = divmod(nbytes, bs)
            elapsed = 0.00042 + (nbytes / 420_000_000.0)
            rate = int(nbytes / elapsed) if elapsed > 0 else 0
            self.errorWrite(f"{full}+{1 if partial else 0} records in\n")
            self.errorWrite(f"{full}+{1 if partial else 0} records out\n")
            self.errorWrite(
                f"{nbytes} bytes copied, {elapsed:.6f} s, {rate} B/s\n"
            )
            self.exit(0)
        else:
            self.exit(1)

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.session.input",
            "INPUT (%(realm)s): %(input)s",
            realm="dd",
            input=line,
        )

    def eofReceived(self) -> None:
        self._finish()


def parse_size(param: str) -> int:
    """
    Parse dd arguments that indicate block sizes
    Return 0 in case of illegal input
    """
    pattern = r"^(\d+)(c|w|b|kB|K|MB|M|xM|GB|G|T|TB|P|PB|E|EB|Z|ZB|Y|YB)?$"
    z = re.search(pattern, param)
    if not z:
        return 0
    digits = int(z.group(1))
    letters = z.group(2)

    if not letters:
        multiplier = 1
    elif letters == "c":
        multiplier = 1
    elif letters == "w":
        multiplier = 2
    elif letters == "b":
        multiplier = 512
    elif letters == "kB":
        multiplier = 1000
    elif letters == "K":
        multiplier = 1024
    elif letters == "MB":
        multiplier = 1000 * 1000
    elif letters == "M" or letters == "xM":
        multiplier = 1024 * 1024
    elif letters == "GB":
        multiplier = 1000 * 1000 * 1000
    elif letters == "G":
        multiplier = 1024 * 1024 * 1024
    else:
        multiplier = 1

    return digits * multiplier


commands["/bin/dd"] = Command_dd
commands["dd"] = Command_dd
