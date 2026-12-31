"""stty, ldd, strings and script."""

from __future__ import annotations

import re
import zlib
from typing import Any

from cowrie.commands.bash import Command_sh
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


def _register(name: str, cls: Any, dirs: tuple[str, ...] = ("/usr/bin", "/bin")) -> None:
    commands[name] = cls
    for d in dirs:
        commands[f"{d}/{name}"] = cls


class Command_stty(HoneyPotCommand):
    """stty size / -a / -g / cols N rows M / mode flags."""

    def _size(self) -> list[int]:
        ws = getattr(self.protocol.user, "windowSize", None) or [24, 80, 0, 0]
        return [int(ws[0]) or 24, int(ws[1]) or 80]

    def call(self) -> None:
        args = [a for a in self.args if a not in ("-F", "--file") and not a.startswith("/dev/")]
        if "--version" in args:
            self.write("stty (GNU coreutils) 8.32\n")
            return
        has_pty = bool(getattr(self.protocol.terminal, "has_pty", True))
        if not has_pty or getattr(self.pp, "stdin_from_pipe", False) or self.input_data is not None:
            self.errorWrite("stty: 'standard input': Inappropriate ioctl for device\n")
            self.exit_code = 1
            return
        rows, cols = self._size()
        if not args:
            self.write("speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n")
            return
        if args[0] == "size":
            self.write(f"{rows} {cols}\n")
            return
        if args[0] in ("-a", "--all"):
            self.write(
                f"speed 38400 baud; rows {rows}; columns {cols}; line = 0;\n"
                "intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>;\n"
                "eol2 = <undef>; swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R;\n"
                "werase = ^W; lnext = ^V; discard = ^O; min = 1; time = 0;\n"
                "-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n"
                "-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff\n"
                "-iuclc -ixany -imaxbel iutf8\n"
                "opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0\n"
                "isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt\n"
                "echoctl echoke -flusho -extproc\n"
            )
            return
        if args[0] in ("-g", "--save"):
            self.write("500:5:bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n")
            return
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("rows", "cols", "columns") and i + 1 < len(args):
                if not args[i + 1].isdigit():
                    self.errorWrite(f"stty: invalid integer argument: '{args[i + 1]}'\n")
                    self.exit_code = 1
                    return
                ws = list(getattr(self.protocol.user, "windowSize", None) or [rows, cols, 0, 0])
                ws[0 if a == "rows" else 1] = int(args[i + 1])
                try:
                    self.protocol.user.windowSize = ws
                except Exception:
                    pass
                i += 2
                continue
            if a.lstrip("-") in _STTY_FLAGS or a in ("sane", "raw", "cooked", "speed", "ospeed", "ispeed") or a.isdigit():
                if a == "speed":
                    self.write("38400\n")
                i += 1
                continue
            self.errorWrite(f"stty: invalid argument '{a}'\nTry 'stty --help' for more information.\n")
            self.exit_code = 1
            return


_STTY_FLAGS = frozenset(
    "echo echoe echok echonl icanon isig iexten ixon ixoff icrnl onlcr opost brkint imaxbel iutf8 "
    "cbreak crtscts clocal cread hupcl parenb ignbrk inlcr igncr istrip tostop noflsh xcase echoctl "
    "echoke echoprt litout pass8 nl ek evenp oddp parity".split()
)


_LIBS = {
    "bash": ("libtinfo.so.6",),
    "sh": (),
    "dash": (),
    "ls": ("libselinux.so.1", "libpcre2-8.so.0"),
    "python3.10": ("libm.so.6", "libexpat.so.1", "libz.so.1"),
    "python3": ("libm.so.6", "libexpat.so.1", "libz.so.1"),
    "curl": ("libcurl.so.4", "libz.so.1", "libnghttp2.so.14", "libidn2.so.0", "librtmp.so.1", "libssh.so.4", "libpsl.so.5", "libssl.so.3", "libcrypto.so.3", "libgssapi_krb5.so.2", "libldap-2.5.so.0", "liblber-2.5.so.0", "libzstd.so.1", "libbrotlidec.so.1"),
    "wget": ("libpcre2-8.so.0", "libuuid.so.1", "libidn2.so.0", "libssl.so.3", "libcrypto.so.3", "libpsl.so.5", "libz.so.1"),
    "ssh": ("libcrypto.so.3", "libz.so.1", "libgssapi_krb5.so.2"),
    "sshd": ("libcrypt.so.1", "libwrap.so.0", "libaudit.so.1", "libpam.so.0", "libsystemd.so.0", "libselinux.so.1", "libgssapi_krb5.so.2", "libkrb5.so.3", "libcom_err.so.2", "libcrypto.so.3", "libz.so.1"),
    "nvidia-smi": ("libpthread.so.0", "libm.so.6", "libdl.so.2", "librt.so.1"),
    "docker": (),
    "tar": ("libacl.so.1", "libselinux.so.1"),
    "systemctl": ("libsystemd-shared-249.so",),
}
_LIB_DIR = {"libsystemd-shared-249.so": "/lib/systemd/libsystemd-shared-249.so"}


def _addr(seed: str, n: int) -> str:
    h = zlib.crc32(f"{seed}:{n}".encode())
    return f"0x00007f{(h & 0xFFFFFF):06x}{(n * 0x31) & 0xF:x}000"


class Command_ldd(HoneyPotCommand):
    def call(self) -> None:
        files = [a for a in self.args if not a.startswith("-")]
        if "--version" in self.args:
            self.write("ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35\nCopyright (C) 2022 Free Software Foundation, Inc.\n"
                       "This is free software; see the source for copying conditions.  There is NO\n"
                       "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n"
                       "Written by Roland McGrath and Ulrich Drepper.\n")
            return
        if not files:
            self.errorWrite("ldd: missing file arguments\nTry `ldd --help' for more information.\n")
            self.exit_code = 1
            return
        for f in files:
            if len(files) > 1:
                self.write(f"{f}:\n")
            path = self.fs.resolve_path(f, self.cwd)
            node = self.fs.getfile(path)
            if node is None:
                self.errorWrite(f"ldd: {f}: No such file or directory\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(path):
                self.errorWrite(f"ldd: {f}: not regular file\n")
                self.exit_code = 1
                continue
            try:
                raw = self.fs.file_contents(path)[: 4 << 20]
            except Exception:
                raw = b""
            name = path.rsplit("/", 1)[-1]
            stock = name in _LIBS or path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")) and raw[:4] != b"\x7fELF" and not raw
            if raw[:4] != b"\x7fELF" and not stock:
                self.write("\tnot a dynamic executable\n")
                self.exit_code = 1
                continue
            if raw[:4] == b"\x7fELF" and b"ld-linux" not in raw and b"ld-musl" not in raw and not stock:
                self.write("\tnot a dynamic executable\n")
                self.exit_code = 1
                continue
            if raw[:4] == b"\x7fELF" and raw[4] == 1:
                self.write("\tnot a dynamic executable\n")
                self.exit_code = 1
                continue
            needed = list(_LIBS.get(name, ()))
            if raw[:4] == b"\x7fELF":
                for m in re.finditer(rb"(lib[A-Za-z0-9_+\-]+\.so(?:\.\d+)*)\x00", raw[:2 << 20]):
                    lib = m.group(1).decode()
                    if lib not in needed and lib != "libc.so.6" and len(needed) < 24:
                        needed.append(lib)
            seed = path
            self.write(f"\tlinux-vdso.so.1 ({_addr(seed, 0)})\n")
            n = 1
            for lib in needed:
                where = _LIB_DIR.get(lib, f"/lib/x86_64-linux-gnu/{lib}")
                self.write(f"\t{lib} => {where} ({_addr(seed, n)})\n")
                n += 1
            self.write(f"\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 ({_addr(seed, n)})\n")
            self.write(f"\t/lib64/ld-linux-x86-64.so.2 ({_addr(seed, n + 1)})\n")


class Command_strings(HoneyPotCommand):
    _MAX_LINES = 20000

    def call(self) -> None:
        args = list(self.args)
        minlen = 4
        radix = None
        files: list[str] = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-n", "--bytes") and i + 1 < len(args):
                minlen = int(args[i + 1]) if args[i + 1].isdigit() else minlen
                i += 2
                continue
            if a.startswith("--bytes="):
                minlen = int(a.split("=", 1)[1] or 4)
            elif a.startswith("-n") and a[2:].isdigit():
                minlen = int(a[2:])
            elif a[1:].isdigit() and a.startswith("-"):
                minlen = int(a[1:])
            elif a in ("-t", "--radix") and i + 1 < len(args):
                radix = args[i + 1]
                i += 2
                continue
            elif a in ("-a", "--all", "-d", "--data", "-w", "-e", "s"):
                pass
            elif a == "--version":
                self.write("GNU strings (GNU Binutils for Ubuntu) 2.38\n")
                return
            elif a.startswith("-") and a != "-":
                pass
            else:
                files.append(a)
            i += 1
        minlen = max(1, min(minlen, 4096))
        if not files:
            data = self.input_data or b""
            self._emit(data, minlen, radix)
            return
        for f in files:
            path = self.fs.resolve_path(f, self.cwd)
            if not self.fs.exists(path):
                self.errorWrite(f"strings: '{f}': No such file\n")
                self.exit_code = 1
                continue
            if self.fs.isdir(path):
                self.errorWrite(f"strings: Warning: '{f}' is a directory\n")
                self.exit_code = 1
                continue
            try:
                data = self.fs.file_contents(path)
            except Exception:
                data = b""
            self._emit(data[: 16 << 20], minlen, radix)

    def _emit(self, data: bytes, minlen: int, radix: str | None) -> None:
        out = []
        pat = re.compile(rb"[\x20-\x7e\t]{%d,}" % minlen)
        for m in pat.finditer(data):
            s = m.group().decode("ascii")
            if radix == "x":
                out.append(f"{m.start():7x} {s}")
            elif radix == "d":
                out.append(f"{m.start():7d} {s}")
            elif radix == "o":
                out.append(f"{m.start():7o} {s}")
            else:
                out.append(s)
            if len(out) >= self._MAX_LINES:
                break
        if out:
            self.write("\n".join(out) + "\n")


class Command_script(Command_sh):
    """script [-q] [-c CMD] [-e] [file]: runs CMD (or a shell) under a pty."""

    def start(self) -> None:
        args = list(self.args)
        quiet = False
        cmd: str | None = None
        logfile = "typescript"
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-c", "--command") and i + 1 < len(args):
                cmd = args[i + 1]
                i += 2
                continue
            if a.startswith("--command="):
                cmd = a.split("=", 1)[1]
            elif a in ("-q", "--quiet"):
                quiet = True
            elif a.startswith("-") and len(a) > 1 and not a.startswith("--"):
                flags = a[1:]
                if "q" in flags:
                    quiet = True
                if flags.endswith("c") and i + 1 < len(args):
                    cmd = args[i + 1]
                    i += 2
                    continue
            elif a in ("-V", "--version"):
                self.write("script from util-linux 2.37.2\n")
                self.exit()
                return
            elif not a.startswith("-"):
                logfile = a
            i += 1
        if not quiet:
            self.write(f"Script started, output log file is '{logfile}'.\n")
        if logfile != "/dev/null":
            path = self.fs.resolve_path(logfile, self.cwd)
            try:
                if not self.fs.exists(path):
                    self.fs.mkfile(path, int(self.user["uid"]), int(self.user["gid"]), 0, 0o100644)
            except Exception:
                pass
        if cmd is None:
            self.args = []
            self.interactive_shell()
            return
        self.execute_commands(cmd, name="bash")
        if not quiet:
            self.write("Script done.\n")
        self.exit()


_register("stty", Command_stty)
_register("ldd", Command_ldd)
_register("strings", Command_strings)
_register("script", Command_script)
