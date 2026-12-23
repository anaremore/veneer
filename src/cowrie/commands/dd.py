# SPDX-FileCopyrightText: 2017-2023 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
dd commands
"""

from __future__ import annotations

import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import (
    A_CONTENTS,
    A_REALFILE,
    A_SIZE,
    FileNotFound,
    OperationNotPermitted,
)

commands = {}

# Largest file dd may produce in the emulated filesystem.
MAX_OUTPUT = 64 * 1024 * 1024


class Command_dd(HoneyPotCommand):
    """
    dd command
    """

    consumes_stdin = True

    ddargs: dict[str, str]

    # Operands GNU dd takes that change nothing here (flags, conversions
    # other than notrunc) are accepted and ignored rather than rejected:
    # "unrecognized operand 'skip'" is something no real dd prints.
    _OPERANDS = (
        "if", "of", "bs", "ibs", "obs", "count", "skip", "iseek", "seek", "oseek",
        "conv", "status", "iflag", "oflag", "cbs",
    )

    def start(self) -> None:
        self.ddargs = {}

        if self.args and self.args[0] != ">":
            for arg in self.args:
                if "=" not in arg:
                    self.errorWrite(f"dd: unrecognized operand '{arg}'\n")
                    self._finish(success=False)
                    return
                operand, value = arg.split("=", 1)
                if operand not in self._OPERANDS:
                    self.errorWrite(f"dd: unrecognized operand '{arg}'\n")
                    self._finish(success=False)
                    return
                self.ddargs[operand] = value

        sizes: dict[str, int] = {}
        for name in ("bs", "ibs", "obs", "cbs"):
            if name in self.ddargs:
                sizes[name] = parse_size(self.ddargs[name])
                if sizes[name] <= 0:
                    self.errorWrite(f"dd: invalid number: '{self.ddargs[name]}'\n")
                    self._finish(success=False)
                    return
        block = sizes.get("bs", 512)
        self._ibs = sizes.get("bs", sizes.get("ibs", 512))
        self._obs = sizes.get("bs", sizes.get("obs", 512))

        counts: dict[str, int] = {}
        for name in ("count", "skip", "iseek", "seek", "oseek"):
            if name not in self.ddargs:
                continue
            value = parse_size(self.ddargs[name])
            if value < 0 or not re.match(r"^\d", self.ddargs[name]) or (
                value == 0 and not re.match(r"^0+[A-Za-z]*$", self.ddargs[name])
            ):
                self.errorWrite(f"dd: invalid number: '{self.ddargs[name]}'\n")
                self._finish(success=False)
                return
            counts[name] = value
        c = counts.get("count", -1)
        self._skip = counts.get("skip", counts.get("iseek", 0))
        self._seek = counts.get("seek", counts.get("oseek", 0))
        self._conv = set(self.ddargs.get("conv", "").split(",")) - {""}
        self._status = self.ddargs.get("status", "")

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
                self.errorWrite(
                    f"dd: failed to open '{iname}': No such file or directory\n"
                )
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
        ibs = getattr(self, "_ibs", block)
        obs = getattr(self, "_obs", block)
        skip = getattr(self, "_skip", 0)
        seek = getattr(self, "_seek", 0)
        if skip:
            data = data[skip * ibs :]
        if count >= 0:
            data = data[: ibs * count]
        self._bytes_transferred = len(data)
        self._block_size = ibs or 512
        if "of" in self.ddargs:
            oname = self.ddargs["of"]
            opath = self.fs.resolve_path(oname, self.cwd)
            if opath != "/dev/null":
                offset = seek * obs
                if offset + len(data) > MAX_OUTPUT:
                    # A sparse seek far past the end would be materialised in
                    # memory here; report what a full disk reports instead.
                    self.errorWrite(
                        f"dd: error writing '{oname}': No space left on device\n"
                    )
                    return False
                existing = b""
                if offset or "notrunc" in getattr(self, "_conv", set()):
                    try:
                        if self.fs.isfile(opath):
                            existing = self.fs.file_contents(opath)
                    except Exception:
                        existing = b""
                out = existing[:offset].ljust(offset, b"\0") + data
                if "notrunc" in getattr(self, "_conv", set()):
                    out += existing[offset + len(data) :]
                try:
                    self.fs.mkfile(
                        opath, self.user["uid"], self.user["gid"], len(out), 33188
                    )
                    fobj = self.fs.getfile(opath)
                    if fobj is not None:
                        fobj[A_CONTENTS] = out
                        fobj[A_SIZE] = len(out)
                        fobj[A_REALFILE] = None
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
        if success and getattr(self, "_status", "") == "none":
            self.exit(0)
        elif success:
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
