# SPDX-FileCopyrightText: 2026 Antigravity H100 Honeypot
# SPDX-License-Identifier: BSD-3-Clause

"""
Common Ubuntu 22.04 / DGX OS 6 recon & utility commands that otherwise fall
through to unemulated ELF stubs or return command-not-found tells:
  setsid, readlink, realpath, dirname, basename, od,
  md5sum, sha256sum, sha1sum, lsmod, lsb_release, hostnamectl, dmidecode
"""

from __future__ import annotations

import hashlib
import math
import posixpath
import struct
from typing import Any

from cowrie.core.node_profile import veneer_profile
from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands: dict[str, Any] = {}


class Command_setsid(HoneyPotCommand):
    def start(self) -> None:
        idx = 0
        while idx < len(self.args) and self.args[idx].startswith("-"):
            if self.args[idx] == "--":
                idx += 1
                break
            idx += 1
        rest = self.args[idx:]
        if not rest:
            self.errorWrite("setsid: not enough arguments\n")
            self.exit_code = 1
            self.exit()
            return
        cmd = rest[0]
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.errorWrite(f"setsid: failed to execute {cmd}: No such file or directory\n")
            self.exit_code = 127
            self.exit()
            return
        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            rest[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = cmd
        # The program runs in a new session, with no controlling terminal.
        pp.detached = True
        self.exec_command(pp, cmdclass, *rest[1:])


class Command_readlink(HoneyPotCommand):
    """GNU readlink: print a symlink's target, or with -f/-e/-m the fully
    resolved path. Prints nothing and exits 1 for a non-link (without -f)
    or a path that cannot be resolved."""

    def call(self) -> None:
        mode = None
        newline = True
        targets: list[str] = []
        for a in self.args:
            if a.startswith("--") and len(a) > 2 and not targets:
                if a == "--canonicalize":
                    mode = "f"
                elif a == "--canonicalize-existing":
                    mode = "e"
                elif a == "--canonicalize-missing":
                    mode = "m"
                elif a == "--no-newline":
                    newline = False
                continue
            if a.startswith("-") and len(a) > 1 and not targets:
                for letter in a[1:]:
                    if letter in "fem":
                        mode = letter
                    elif letter == "n":
                        newline = False
                continue
            targets.append(a)
        if not targets:
            self.errorWrite(
                "readlink: missing operand\nTry 'readlink --help' for more information.\n"
            )
            self.exit_code = 1
            return
        end = "\n" if newline or len(targets) > 1 else ""
        for t in targets:
            if mode is not None:
                result = self.fs.canonical_path(t, self.cwd, mode)
            else:
                path = self.fs.resolve_path(t, self.cwd)
                node = self.fs.getfile(path, follow_symlinks=False)
                result = (
                    self.fs.link_text(path, node)
                    if node is not None and node[fs.A_TYPE] == fs.T_LINK
                    else None
                )
            if result is None:
                self.exit_code = 1
                continue
            self.write(f"{result}{end}")


class Command_realpath(HoneyPotCommand):
    """realpath: the canonical path, all but the last component required to
    exist by default (-e: all, -m: none)."""

    def call(self) -> None:
        mode = "f"
        quiet = False
        targets: list[str] = []
        for a in self.args:
            if a.startswith("-") and len(a) > 1:
                if a in ("-e", "--canonicalize-existing"):
                    mode = "e"
                elif a in ("-m", "--canonicalize-missing"):
                    mode = "m"
                elif a in ("-q", "--quiet"):
                    quiet = True
                continue
            targets.append(a)
        if not targets:
            self.errorWrite(
                "realpath: missing operand\nTry 'realpath --help' for more information.\n"
            )
            self.exit_code = 1
            return
        for t in targets:
            result = self.fs.canonical_path(t, self.cwd, mode)
            if result is None:
                if not quiet:
                    self.errorWrite(f"realpath: {t}: No such file or directory\n")
                self.exit_code = 1
                continue
            self.write(f"{result}\n")


class Command_dirname(HoneyPotCommand):
    def call(self) -> None:
        targets = [a for a in self.args if not a.startswith("-")]
        for t in targets:
            # GNU dirname ignores trailing slashes: dirname /usr/bin/ -> /usr
            stripped = t.rstrip("/")
            if not stripped:
                self.write("/\n" if t else ".\n")
                continue
            parent = posixpath.dirname(stripped)
            if parent:
                parent = parent.rstrip("/") or "/"
            self.write(f"{parent or '.'}\n")


class Command_basename(HoneyPotCommand):
    def call(self) -> None:
        targets = [a for a in self.args if not a.startswith("-")]
        if not targets:
            self.exit_code = 1
            return
        name = posixpath.basename(targets[0].rstrip("/")) or "/"
        if len(targets) > 1 and name.endswith(targets[1]):
            name = name[: -len(targets[1])]
        self.write(f"{name}\n")


_OD_NAMED = [
    "nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl",
    "vt", "ff", "cr", "so", "si", "dle", "dc1", "dc2", "dc3", "dc4", "nak",
    "syn", "etb", "can", "em", "sub", "esc", "fs", "gs", "rs", "us", "sp",
]
_OD_C_ESCAPES = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}
_OD_SIZES = {"C": 1, "S": 2, "I": 4, "L": 8}
# Field widths GNU od gives each (type, size), without the leading space.
_OD_WIDTHS = {
    ("x", 1): 2, ("x", 2): 4, ("x", 4): 8, ("x", 8): 16,
    ("o", 1): 3, ("o", 2): 6, ("o", 4): 11, ("o", 8): 22,
    ("u", 1): 3, ("u", 2): 5, ("u", 4): 10, ("u", 8): 20,
    ("d", 1): 4, ("d", 2): 6, ("d", 4): 11, ("d", 8): 20,
    ("c", 1): 3, ("a", 1): 3, ("f", 4): 14, ("f", 8): 23,
}


class Command_od(HoneyPotCommand):
    """GNU od: -A RADIX, -t TYPE[SIZE][z] (x o u d c a f), the traditional
    -b -c -d -o -s -x -i -l, -j SKIP, -N COUNT, -w WIDTH, -v, and "*" for
    repeated lines."""

    consumes_stdin = True

    def _bad(self, message: str) -> None:
        self.errorWrite(f"od: {message}\nTry 'od --help' for more information.\n")
        self.exit_code = 1

    @staticmethod
    def _number(text: str) -> int:
        multipliers = {"b": 512, "k": 1024, "K": 1024, "m": 1 << 20, "M": 1 << 20, "G": 1 << 30}
        mult = 1
        if text and text[-1] in multipliers:
            mult = multipliers[text[-1]]
            text = text[:-1]
        if text.lower().startswith("0x"):
            return int(text, 16) * mult
        if len(text) > 1 and text.startswith("0"):
            return int(text, 8) * mult
        return int(text) * mult

    def _parse_type(self, spec: str, types: list[tuple[str, int, bool]]) -> bool:
        while spec:
            kind = spec[0]
            spec = spec[1:]
            if kind not in "xoudcaf":
                self._bad(f"invalid character '{kind}' in type string '{spec}'")
                return False
            size = 4 if kind == "f" else (1 if kind in "ca" else 4)
            if kind not in "ca" and spec:
                if spec[0] in _OD_SIZES:
                    size = _OD_SIZES[spec[0]]
                    spec = spec[1:]
                else:
                    digits = ""
                    while spec and spec[0].isdigit():
                        digits += spec[0]
                        spec = spec[1:]
                    if digits:
                        size = int(digits)
            if (kind, size) not in _OD_WIDTHS:
                self._bad(f"invalid type string '{kind}{size}'")
                return False
            trailer = False
            if spec.startswith("z"):
                trailer = True
                spec = spec[1:]
            types.append((kind, size, trailer))
        return True

    def call(self) -> None:
        radix = "o"
        types: list[tuple[str, int, bool]] = []
        skip = 0
        count: int | None = None
        width = 16
        verbose = False
        files: list[str] = []
        args = list(self.args)
        idx = 0
        try:
            while idx < len(args):
                a = args[idx]
                idx += 1
                if a == "--":
                    files.extend(args[idx:])
                    break
                if a.startswith("--"):
                    name, _, value = a[2:].partition("=")
                    if name in ("address-radix", "format", "skip-bytes", "read-bytes", "width") and not value and name != "width":
                        value = args[idx] if idx < len(args) else ""
                        idx += 1
                    if name == "address-radix":
                        radix = value
                    elif name == "format":
                        if not self._parse_type(value, types):
                            return
                    elif name == "skip-bytes":
                        skip = self._number(value)
                    elif name == "read-bytes":
                        count = self._number(value)
                    elif name == "width":
                        width = int(value) if value else 32
                    elif name == "output-duplicates":
                        verbose = True
                    continue
                if not a.startswith("-") or a == "-":
                    files.append(a)
                    continue
                flags = a[1:]
                while flags:
                    flag = flags[0]
                    flags = flags[1:]
                    if flag in "AtjNw":
                        if flag == "w" and not flags:
                            width = 32
                            continue
                        value = flags or (args[idx] if idx < len(args) else None)
                        if value is None:
                            self._bad(f"option requires an argument -- '{flag}'")
                            return
                        if not flags:
                            idx += 1
                        flags = ""
                        if flag == "A":
                            radix = value
                        elif flag == "t":
                            if not self._parse_type(value, types):
                                return
                        elif flag == "j":
                            skip = self._number(value)
                        elif flag == "N":
                            count = self._number(value)
                        else:
                            width = int(value)
                    elif flag == "v":
                        verbose = True
                    elif flag in "bcdosxil":
                        types.append(
                            {
                                "b": ("o", 1, False),
                                "c": ("c", 1, False),
                                "d": ("u", 2, False),
                                "o": ("o", 2, False),
                                "s": ("d", 2, False),
                                "x": ("x", 2, False),
                                "i": ("d", 4, False),
                                "l": ("d", 8, False),
                            }[flag]
                        )
                    else:
                        self._bad(f"invalid option -- '{flag}'")
                        return
        except ValueError:
            self._bad("invalid number")
            return
        if radix not in ("o", "d", "x", "n"):
            self.errorWrite(
                f"od: invalid output address radix '{radix}'; it must be one character from [doxn]\n"
            )
            self.exit_code = 1
            return
        if not types:
            types = [("o", 2, False)]
        lcm = 1
        for _, size, _ in types:
            lcm = lcm * size // math.gcd(lcm, size)
        if width <= 0 or width % lcm:
            width = 16 if 16 % lcm == 0 else lcm

        data = b""
        if files and files != ["-"]:
            for f in files:
                if f == "-":
                    data += self.input_data or b""
                    continue
                p = self.fs.resolve_path(f, self.cwd)
                if not self.fs.exists(p):
                    self.errorWrite(f"od: {f}: No such file or directory\n")
                    self.exit_code = 1
                    continue
                if self.fs.isdir(p):
                    self.errorWrite(f"od: {f}: read error: Is a directory\n")
                    self.exit_code = 1
                    continue
                data += self.fs.file_contents(p)
        else:
            data = self.input_data or b""
        if skip > len(data):
            self.errorWrite("od: cannot skip past end of combined input\n")
            self.exit_code = 1
            return
        data = data[skip:]
        if count is not None:
            data = data[:count]

        addr_width = {"o": 7, "d": 7, "x": 6, "n": 0}[radix]

        def address(offset: int) -> str:
            if radix == "n":
                return ""
            return format(offset, {"o": "07o", "d": "07d", "x": "06x"}[radix])

        # Columns line up across types: each field is as wide as the widest
        # per-byte rendering, scaled by its size.
        per_byte = max((_OD_WIDTHS[(k, sz)] + 1) / sz for k, sz, _ in types)

        def render(chunk: bytes, kind: str, size: int) -> str:
            field = int(per_byte * size)
            out = []
            for pos in range(0, len(chunk), size):
                raw = chunk[pos : pos + size].ljust(size, b"\0")
                if kind == "c":
                    b = raw[0]
                    text = _OD_C_ESCAPES.get(b) or (chr(b) if 32 <= b < 127 else f"{b:03o}")
                elif kind == "a":
                    b = raw[0] & 0x7F
                    text = _OD_NAMED[b] if b <= 32 else ("del" if b == 127 else chr(b))
                elif kind == "f":
                    value = struct.unpack("<f" if size == 4 else "<d", raw)[0]
                    text = f"{value:.{7 if size == 4 else 15}g}"
                else:
                    value = int.from_bytes(raw, "little", signed=(kind == "d"))
                    text = format(value, {"x": f"0{_OD_WIDTHS[(kind, size)]}x", "o": f"0{_OD_WIDTHS[(kind, size)]}o", "u": "d", "d": "d"}[kind])
                out.append(text.rjust(field))
            return "".join(out)

        previous: bytes | None = None
        starred = False
        for off in range(0, len(data), width):
            chunk = data[off : off + width]
            if not verbose and chunk == previous and len(chunk) == width:
                if not starred:
                    self.write("*\n")
                    starred = True
                continue
            starred = False
            previous = chunk
            for n, (kind, size, trailer) in enumerate(types):
                lead = address(skip + off) if n == 0 else " " * addr_width
                line = lead + render(chunk, kind, size)
                if trailer:
                    missing = (width - len(chunk) + size - 1) // size
                    line += " " * (missing * int(per_byte * size))
                    line += "  >" + "".join(chr(b) if 32 <= b < 127 else "." for b in chunk) + "<"
                self.write(line + "\n")
        if radix != "n":
            self.write(address(skip + len(data)) + "\n")


class _Command_hashsum(HoneyPotCommand):
    consumes_stdin = True
    algo: str = "sha256"

    def call(self) -> None:
        files = [a for a in self.args if not a.startswith("-") or a == "-"]
        if not files:
            files = ["-"]
        for target in files:
            if target == "-":
                data = self.input_data or b""
                digest = hashlib.new(self.algo, data).hexdigest()
                self.write(f"{digest}  -\n")
                continue
            p = self.fs.resolve_path(target, self.cwd)
            if not self.fs.exists(p):
                self.errorWrite(f"{self.algo}sum: {target}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(p):
                self.errorWrite(f"{self.algo}sum: {target}: Is a directory\n")
                self.exit_code = 1
                continue
            data = self.fs.file_contents(p)
            digest = hashlib.new(self.algo, data).hexdigest()
            self.write(f"{digest}  {target}\n")


class Command_md5sum(_Command_hashsum):
    algo = "md5"


class Command_sha1sum(_Command_hashsum):
    algo = "sha1"


class Command_sha256sum(_Command_hashsum):
    algo = "sha256"


class Command_lsmod(HoneyPotCommand):
    def call(self) -> None:
        self.write("Module                  Size  Used by\n")
        if self.fs.exists("/proc/modules"):
            raw = self.fs.file_contents("/proc/modules").decode("utf-8", errors="replace")
            for line in raw.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    used_by = "" if parts[3] == "-" else parts[3].rstrip(",")
                    self.write(f"{parts[0]:<23} {parts[1]:>8}  {parts[2]} {used_by}\n")


def _os_identity() -> dict[str, str]:
    """Distribution identity for lsb_release / hostnamectl."""
    os_info = veneer_profile().get("os", {})
    if not os_info:
        return {
            "id": "Ubuntu",
            "pretty": "Ubuntu 22.04.5 LTS",
            "release": "22.04",
            "codename": "jammy",
            "kernel": "5.15.0-122-generic",
        }
    name = str(os_info.get("name") or "Ubuntu")
    dist_id = {"debian": "Debian", "ubuntu": "Ubuntu", "rocky": "Rocky"}.get(
        str(os_info.get("id", "")).lower(), name.split()[0]
    )
    return {
        "id": dist_id,
        "pretty": str(os_info.get("pretty_name") or name),
        "release": str(os_info.get("version_id") or ""),
        "codename": str(os_info.get("version_codename") or "n/a"),
        "kernel": str(os_info.get("kernel_version") or "5.15.0-122-generic"),
    }


def _dmi_identity() -> dict[str, str]:
    """SMBIOS system identity for dmidecode / hostnamectl."""
    prof = veneer_profile()
    hw = prof.get("hardware", {})
    if not hw:
        return {
            "vendor": "NVIDIA",
            "product": "DGXH100",
            "version": "920-24287-2530-000",
            "serial": "1653923000104",
            "family": "DGX",
            "bios_vendor": "American Megatrends International, LLC.",
            "bios_version": "01.02.07",
            "uuid": "4c4c4544-0044-4758-8048-b1c04f313030",
            "machine_id": "9f4c2e1b8a7d4032b6c1e8a5d2f90314",
        }
    vendor = str(hw.get("manufacturer") or "To Be Filled By O.E.M.")
    product = str(hw.get("platform_name") or "Server")
    if vendor.upper() == "NVIDIA":
        product = product.replace(" ", "")
    mid = str(prof.get("identity", {}).get("machine_id") or "9f4c2e1b8a7d4032b6c1e8a5d2f90314")
    m = (mid + "0" * 32)[:32]
    bios = {
        "dell inc.": ("Dell Inc.", "2.19.0"),
        "hpe": ("HPE", "U30 v2.90"),
        "lenovo": ("LENOVO", "S07KT5BA"),
    }.get(vendor.lower(), ("American Megatrends International, LLC.", "01.02.07"))
    return {
        "vendor": vendor,
        "product": product,
        "version": "Not Specified" if vendor.upper() != "NVIDIA" else "920-24287-2530-000",
        "serial": str(hw.get("chassis_serial") or "Not Specified"),
        "family": product.split()[0] if product else "Server",
        "bios_vendor": bios[0],
        "bios_version": bios[1],
        "uuid": f"{m[:8]}-{m[8:12]}-{m[12:16]}-{m[16:20]}-{m[20:32]}",
        "machine_id": m,
    }


class Command_lsb_release(HoneyPotCommand):
    def call(self) -> None:
        o = _os_identity()
        short = "-s" in self.args or "--short" in self.args
        if "-d" in self.args or "--description" in self.args:
            self.write(f"{o['pretty']}\n" if short else f"Description:\t{o['pretty']}\n")
            return
        if "-c" in self.args or "--codename" in self.args:
            self.write(f"{o['codename']}\n" if short else f"Codename:\t{o['codename']}\n")
            return
        if "-r" in self.args or "--release" in self.args:
            self.write(f"{o['release']}\n" if short else f"Release:\t{o['release']}\n")
            return
        if "-i" in self.args or "--id" in self.args:
            self.write(f"{o['id']}\n" if short else f"Distributor ID:\t{o['id']}\n")
            return
        self.write(
            f"Distributor ID:\t{o['id']}\n"
            f"Description:\t{o['pretty']}\n"
            f"Release:\t{o['release']}\n"
            f"Codename:\t{o['codename']}\n"
        )


class Command_hostnamectl(HoneyPotCommand):
    def call(self) -> None:
        host = self.protocol.hostname
        o = _os_identity()
        d = _dmi_identity()
        self.write(
            f" Static hostname: {host}\n"
            "       Icon name: computer-server\n"
            "         Chassis: server\n"
            f"      Machine ID: {d['machine_id']}\n"
            "         Boot ID: 3a7b9c1d4e5f60718293a4b5c6d7e8f9\n"
            f"Operating System: {o['pretty']}\n"
            f"          Kernel: Linux {o['kernel']}\n"
            "    Architecture: x86-64\n"
            f" Hardware Vendor: {d['vendor']}\n"
            f"  Hardware Model: {d['product']}\n"
        )


class Command_dmidecode(HoneyPotCommand):
    latency_range = (0.015, 0.035)

    def call(self) -> None:
        if self.user.get("uid", 0) != 0:
            self.errorWrite(
                "# dmidecode 3.3\n"
                "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\n"
                "/dev/mem: Permission denied\n"
            )
            self.exit_code = 1
            return
        d = _dmi_identity()
        if "-s" in self.args:
            idx = self.args.index("-s")
            key = self.args[idx + 1] if idx + 1 < len(self.args) else ""
            mapping = {
                "system-manufacturer": d["vendor"],
                "system-product-name": d["product"],
                "system-version": d["version"],
                "system-serial-number": d["serial"],
                "bios-vendor": d["bios_vendor"],
                "bios-version": d["bios_version"],
            }
            self.write(mapping.get(key, d["product"]) + "\n")
            return
        self.write(
            "# dmidecode 3.3\n"
            "Getting SMBIOS data from sysfs.\n"
            "SMBIOS 3.5.0 present.\n\n"
            "Handle 0x0001, DMI type 1, 27 bytes\n"
            "System Information\n"
            f"\tManufacturer: {d['vendor']}\n"
            f"\tProduct Name: {d['product']}\n"
            f"\tVersion: {d['version']}\n"
            f"\tSerial Number: {d['serial']}\n"
            f"\tUUID: {d['uuid']}\n"
            f"\tFamily: {d['family']}\n"
        )


class Command_systemd_detect_virt(HoneyPotCommand):
    def call(self) -> None:
        if "-q" not in self.args and "--quiet" not in self.args:
            self.write("none\n")
        # Real systemd-detect-virt exits 1 when running on bare metal ("none").
        self.exit_code = 1


class Command_sort(HoneyPotCommand):
    consumes_stdin = True

    def call(self) -> None:
        unique = False
        reverse = False
        numeric = False
        ignore_case = False
        files: list[str] = []
        for a in self.args:
            if a.startswith("-") and a != "-":
                if "u" in a:
                    unique = True
                if "r" in a:
                    reverse = True
                if "n" in a:
                    numeric = True
                if "f" in a:
                    ignore_case = True
            else:
                files.append(a)

        chunks: list[bytes] = []
        if files:
            for f in files:
                if f == "-":
                    if self.input_data:
                        chunks.append(self.input_data)
                    continue
                p = self.fs.resolve_path(f, self.cwd)
                if not self.fs.exists(p):
                    self.errorWrite(f"sort: cannot read: {f}: No such file or directory\n")
                    self.exit_code = 2
                    return
                chunks.append(self.fs.file_contents(p))
        elif self.input_data:
            chunks.append(self.input_data)

        text = b"".join(chunks).decode("utf-8", errors="replace")
        if not text:
            return
        lines = text.splitlines()
        if unique:
            lines = list(dict.fromkeys(lines))

        def _key(s: str) -> Any:
            if numeric:
                m = s.lstrip()
                num_chars = ""
                for ch in m:
                    if ch in "+-.0123456789":
                        num_chars += ch
                    else:
                        break
                try:
                    return (float(num_chars), s)
                except ValueError:
                    return (0.0, s)
            return s.lower() if ignore_case else s

        lines.sort(key=_key, reverse=reverse)
        self.write("\n".join(lines) + "\n")


class Command_shift(HoneyPotCommand):
    def call(self) -> None:
        n = 1
        if self.args:
            try:
                n = int(self.args[0])
            except ValueError:
                self.errorWrite(
                    f"{self.shell.error_prefix()}shift: {self.args[0]}: numeric argument required\n"
                )
                self.exit_code = 1
                return
        if n < 0:
            self.exit_code = 1
            return
        cur = self.shell._positional_params()
        count = int(cur.get("#", "0"))
        if n > count:
            self.exit_code = 1
            return
        remaining = [cur.get(str(i), "") for i in range(n + 1, count + 1)]
        self.shell.replace_positional_params(remaining)
        self.exit_code = 0


class Command_return(HoneyPotCommand):
    def call(self) -> None:
        code = self.shell.last_exit_code
        if self.args:
            try:
                code = int(self.args[0]) & 0xFF
            except ValueError:
                self.errorWrite(
                    f"{self.shell.error_prefix()}return: {self.args[0]}: numeric argument required\n"
                )
                code = 2
        self.exit_code = code
        self.shell._func_return = True


commands["shift"] = Command_shift
commands["return"] = Command_return

for _name, _cls in (
    ("setsid", Command_setsid),
    ("readlink", Command_readlink),
    ("realpath", Command_realpath),
    ("dirname", Command_dirname),
    ("basename", Command_basename),
    ("od", Command_od),
    ("md5sum", Command_md5sum),
    ("sha1sum", Command_sha1sum),
    ("sha256sum", Command_sha256sum),
    ("lsmod", Command_lsmod),
    ("lsb_release", Command_lsb_release),
    ("hostnamectl", Command_hostnamectl),
    ("dmidecode", Command_dmidecode),
    ("sort", Command_sort),
    ("systemd-detect-virt", Command_systemd_detect_virt),
):
    commands[_name] = _cls
    commands[f"/usr/bin/{_name}"] = _cls
    commands[f"/bin/{_name}"] = _cls
    if _name in ("lsmod", "dmidecode"):
        commands[f"/usr/sbin/{_name}"] = _cls
        commands[f"/sbin/{_name}"] = _cls
