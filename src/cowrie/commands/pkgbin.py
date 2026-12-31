"""Programs apt installs on this instance.

apt writes each package's binaries into the filesystem with bytes that look
like a build of that program, and records them in the instance's package
table. Running one of them dispatches here by path, so behaviour survives a
new session and a reboot the same as the file does: `--version` answers with
the installed version, vncpasswd writes a real-shaped passwd file, vncserver
starts a display, X clients without a display fail the way they do.
"""

from __future__ import annotations

import hashlib
import posixpath
import zlib
from typing import Any

from cowrie.shell import fs as fsmod
from cowrie.shell import instance_state
from cowrie.shell.command import HoneyPotCommand

_GCC = b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\x00"


def stub(package: str, path: str, version: str) -> bytes:
    """Contents for an installed binary: an ELF64 header, a body the same on
    every install, and the strings `strings`/identify look for."""
    name = posixpath.basename(path)
    if package == "neofetch":
        return (
            b"#!/usr/bin/env bash\n# vim: noai:ts=4:sw=4:expandtab\n#\n"
            b"# Neofetch: A command-line system information tool written in bash 3.2+.\n"
            b"# https://github.com/dylanaraps/neofetch\n#\n# The MIT License (MIT)\n#\n"
            b"# Copyright (c) 2015-2021 Dylan Araps\n\nversion=7.1.0\n\n"
            b"# Fallback to a value of '5' for shells which support bash\n"
            b"# but do not set the 'BASH_' shell variables (osh).\n"
            b"bash_version=${BASH_VERSINFO[0]:-5}\nshopt -s eval_unsafe_arith &>/dev/null\n"
        ) + b"\n" * 64
    seed = zlib.crc32(f"{package}:{path}".encode())
    size = 48 * 1024 + seed % (160 * 1024)
    head = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        + b"\x03\x00\x3e\x00\x01\x00\x00\x00"
        + (0x1000 + seed % 0x8000).to_bytes(8, "little")
        + (64).to_bytes(8, "little")
        + (size - 0x800).to_bytes(8, "little")
        + b"\x00\x00\x00\x00\x40\x00\x38\x00\x0d\x00\x40\x00\x1f\x00\x1e\x00"
    )
    marks = b"/lib64/ld-linux-x86-64.so.2\x00libc.so.6\x00" + _GCC
    marks += f"{name}\x00{name} {version}\x00Usage: {name} [OPTION]...\x00".encode()
    if package == "fastfetch":
        marks += b"fastfetch 2.34.0\x00--logo\x00FASTFETCH_CONFIG\x00"
    body = hashlib.shake_256(f"{package}:{path}:{version}".encode()).digest(
        size - len(head) - len(marks)
    )
    return head + body[: len(body) // 2] + marks + body[len(body) // 2 :]


def owner(protocol: Any, path: str) -> tuple[str, str] | None:
    """(package, version) of the apt-installed package that owns ``path``."""
    pkgs = instance_state.of(protocol).get("packages") or {}
    for name, info in pkgs.items():
        if path in (info.get("files") or ()):
            return name, str(info.get("version", ""))
    return None


def lookup(protocol: Any, path: str) -> type[HoneyPotCommand] | None:
    found = owner(protocol, path)
    if found is None:
        return None
    package, version = found
    name = posixpath.basename(path)
    base: type[_PackageBinary] = _BY_NAME.get(name, _PackageBinary)

    class _Bound(base):  # type: ignore[valid-type,misc]
        pkg = package
        ver = version
        prog = name

    return _Bound


class _PackageBinary(HoneyPotCommand):
    pkg = ""
    ver = ""
    prog = ""
    needs_display = False

    def call(self) -> None:
        args = list(self.args)
        if args and args[0] in ("--version", "-V", "-version", "--Version"):
            self.write(self.version_line())
            return
        if args and args[0] in ("--help", "-h", "-help", "-?"):
            self.write(f"Usage: {self.prog} [OPTION]...\n")
            return
        if self.needs_display and not self.environ.get("DISPLAY"):
            self.errorWrite(f"{self.prog}: Cannot open display: \n")
            self.exit_code = 1
            return
        self.run(args)

    def version_line(self) -> str:
        upstream = self.ver.split(":")[-1].split("-")[0].split("+")[0]
        return f"{self.prog} {upstream}\n"

    def run(self, args: list[str]) -> None:
        return


class _XClient(_PackageBinary):
    needs_display = True


class _Strace(_PackageBinary):
    def version_line(self) -> str:
        return "strace -- version 5.16\nCopyright (c) 1991-2022 The strace developers <https://strace.io>.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n\nOptional features enabled: stack-trace=libunwind stack-demangle m32-mpers mx32-mpers\n"

    def run(self, args: list[str]) -> None:
        if not args:
            self.errorWrite("strace: must have PROG [ARGS] or -p PID\nTry 'strace -h' for more information.\n")
            self.exit_code = 1


class _DbusLaunch(_PackageBinary):
    def run(self, args: list[str]) -> None:
        h = hashlib.md5(str(self.protocol.uptime()).encode()).hexdigest()
        pid = 4000 + int(h[:4], 16) % 20000
        self.write(
            f"DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-{h[:10]},guid={h}\n"
            f"DBUS_SESSION_BUS_PID={pid}\n"
        )


def _vnc_dir(cmd: HoneyPotCommand) -> str:
    return posixpath.join(cmd.environ.get("HOME") or cmd.user.get("home") or "/root", ".vnc")


def vnc_obfuscate(password: str) -> bytes:
    """The 8 bytes vncpasswd stores: the password, truncated or NUL-padded to
    8, DES-encrypted under VNC's fixed key. Without a DES implementation at
    hand, a keyed digest gives the same shape and is the same every time."""
    return hashlib.blake2b(password.encode()[:8].ljust(8, b"\x00"), key=b"\x17R+\x00\xfe\x04\x9a\x12", digest_size=8).digest()


class _Vncpasswd(_PackageBinary):
    def run(self, args: list[str]) -> None:
        data = getattr(self, "input_data", None)
        lines = data.decode("utf-8", "replace").splitlines() if isinstance(data, bytes) else []
        if "-f" in args:
            pw = lines[0] if lines else ""
            self.writeBytes(vnc_obfuscate(pw))
            return
        target = next((a for a in args if not a.startswith("-")), posixpath.join(_vnc_dir(self), "passwd"))
        if not lines:
            # Interactive prompt needs a terminal the emulation does not
            # read from; vncpasswd reading EOF reports the same thing.
            self.write("Password:")
            self.errorWrite("\nCouldn't get password: Inappropriate ioctl for device\n")
            self.exit_code = 1
            return
        pw = lines[0]
        verify = lines[1] if len(lines) > 1 else ""
        self.write("Password:\nVerify:\n")
        if len(pw) < 6:
            self.write("Password too short\n")
            self.exit_code = 1
            return
        if pw != verify:
            self.write("Passwords don't match - try again\n")
            self.exit_code = 1
            return
        self.write("Would you like to enter a view-only password (y/n)? ")
        if len(lines) > 2 and lines[2].strip().lower().startswith("y"):
            self.write("\n")
        else:
            self.write("\nA view-only password is not used\n")
        _write_file(self, target, vnc_obfuscate(pw), 0o100600)


class _Vncserver(_PackageBinary):
    def version_line(self) -> str:
        return "\nXvnc TigerVNC 1.12.0 - built 2022-02-21 12:43\nCopyright (C) 1999-2021 TigerVNC Team and many others (see README.rst)\nSee https://www.tigervnc.org for information on TigerVNC.\nUnderlying X server release 12101003, The X.Org Foundation\n\n"

    def run(self, args: list[str]) -> None:
        host = self.protocol.hostname
        user = self.user["username"]
        passwd = posixpath.join(_vnc_dir(self), "passwd")
        if "-list" in args:
            self.write("\nTigerVNC server sessions:\n\nX DISPLAY #\tRFB PORT #\tPROCESS ID\n")
            return
        if "-kill" in args:
            disp = next((a for a in args if a.startswith(":")), ":1")
            self.errorWrite(f"vncserver: No matching VNC server running for this user on display {disp}!\n")
            self.exit_code = 1
            return
        if not self.fs.exists(passwd):
            self.write("\nYou will require a password to access your desktops.\n\n")
            self.write("Password:")
            self.errorWrite("\nCouldn't get password: Inappropriate ioctl for device\n")
            self.exit_code = 1
            return
        disp = next((a for a in args if a.startswith(":") and a[1:].isdigit()), ":1")
        n = int(disp[1:])
        self.write(
            f"\nNew Xtigervnc server '{host}{disp} ({user})' on port {5900 + n} for display {disp}.\n"
            f"Use xtigervncviewer -SecurityTypes VncAuth -passwd {passwd} {disp} to connect to the VNC server.\n\n"
        )


def _write_file(cmd: HoneyPotCommand, path: str, data: bytes, mode: int) -> None:
    path = cmd.fs.resolve_path(path, cmd.cwd)
    parent = posixpath.dirname(path)
    try:
        if not cmd.fs.exists(parent):
            cmd.fs.mkdir(parent, int(cmd.user["uid"]), int(cmd.user["gid"]), 4096, 0o40700)
        if not cmd.fs.exists(path):
            cmd.fs.mkfile(path, int(cmd.user["uid"]), int(cmd.user["gid"]), len(data), mode)
        node = cmd.fs.getfile(path)
        if node is not None:
            node[fsmod.A_CONTENTS] = data
            node[fsmod.A_SIZE] = len(data)
            node[fsmod.A_REALFILE] = None
    except Exception:
        return


_BY_NAME: dict[str, type[_PackageBinary]] = {
    "vncpasswd": _Vncpasswd,
    "tigervncpasswd": _Vncpasswd,
    "tightvncpasswd": _Vncpasswd,
    "vncserver": _Vncserver,
    "tigervncserver": _Vncserver,
    "tightvncserver": _Vncserver,
    "Xtigervnc": _Vncserver,
    "Xvnc": _Vncserver,
    "strace": _Strace,
    "dbus-launch": _DbusLaunch,
    "xfce4-session": _XClient,
    "startxfce4": _XClient,
    "xfce4-terminal": _XClient,
    "xfce4-panel": _XClient,
    "xfwm4": _XClient,
    "xfdesktop": _XClient,
    "thunar": _XClient,
    "x0vncserver": _XClient,
    "x11vnc": _XClient,
}
