# SPDX-License-Identifier: BSD-3-Clause

"""Debian packages: reading a .deb (an ar archive of control.tar and
data.tar), unpacking it into the emulated filesystem, and the record of
what this instance has installed, which dpkg -l/-L/-s, apt and fastfetch
read back."""

from __future__ import annotations

import posixpath
import re
import tarfile
import zlib
from typing import Any

from cowrie.commands.tar import _MAX_MEMBER_BYTES, _open_bounded, _TooLarge
from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as fsmod
from cowrie.shell import instance_state

_MAX_DEB = 64 * 1024 * 1024
_MAX_FILES = 4000


class NotADeb(Exception):
    pass


def _ar_members(raw: bytes) -> dict[str, bytes]:
    if not raw.startswith(b"!<arch>\n"):
        raise NotADeb
    pos = 8
    out: dict[str, bytes] = {}
    while pos + 60 <= len(raw) and len(out) < 16:
        hdr = raw[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise NotADeb
        name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode().strip())
        except ValueError as e:
            raise NotADeb from e
        pos += 60
        out[name] = raw[pos : pos + size]
        pos += size + (size & 1)
    if "debian-binary" not in out:
        raise NotADeb
    return out


def _open_member(data: bytes) -> tarfile.TarFile | None:
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            import zstandard  # type: ignore[import-not-found]

            data = zstandard.ZstdDecompressor().decompress(data, max_output_size=_MAX_DEB)
        except Exception:
            try:
                from compression import zstd  # type: ignore[import-not-found]

                data = zstd.decompress(data)
            except Exception:
                return None
    return _open_bounded(data)


def parse_control(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")) and key:
            fields[key] += "\n" + line
        elif ":" in line:
            key, _, val = line.partition(":")
            key = key.strip()
            fields[key] = val.strip()
    return fields


def read_deb(raw: bytes) -> tuple[dict[str, str], tarfile.TarFile | None]:
    """(control fields, data.tar) of a .deb; raises NotADeb."""
    members = _ar_members(raw[:_MAX_DEB])
    control: dict[str, str] = {}
    data_tar = None
    for name, blob in members.items():
        if name.startswith("control.tar"):
            try:
                t = _open_member(blob)
            except _TooLarge:
                t = None
            if t is not None:
                for m in t:
                    if posixpath.basename(m.name) == "control" and m.isfile():
                        fh = t.extractfile(m)
                        if fh is not None:
                            control = parse_control(fh.read(65536).decode("utf-8", "replace"))
                        break
        elif name.startswith("data.tar"):
            try:
                data_tar = _open_member(blob)
            except _TooLarge:
                data_tar = None
    if not control.get("Package"):
        raise NotADeb
    return control, data_tar


def list_data(data_tar: tarfile.TarFile | None) -> list[tarfile.TarInfo]:
    if data_tar is None:
        return []
    return [m for _, m in zip(range(_MAX_FILES), data_tar)]


def unpack(cmd: Any, data_tar: tarfile.TarFile | None, dest_root: str = "/") -> list[str]:
    """Write the data.tar's members into the filesystem under ``dest_root``.
    Returns the installed paths, as dpkg's .list records them."""
    paths: list[str] = []
    if data_tar is None:
        return paths
    fs = cmd.fs
    for m in list_data(data_tar):
        rel = m.name.lstrip("./")
        if not rel:
            continue
        path = posixpath.normpath(posixpath.join(dest_root, rel))
        try:
            if m.isdir():
                if not fs.exists(path):
                    _mkdirs(fs, path, m)
            elif m.isfile():
                _mkdirs(fs, posixpath.dirname(path), m)
                fs.mkfile(path, m.uid, m.gid, m.size, 0o100000 | (m.mode & 0o7777), m.mtime)
                node = fs.getfile(path)
                if node is not None and m.size <= _MAX_MEMBER_BYTES:
                    fh = data_tar.extractfile(m)
                    blob = fh.read(_MAX_MEMBER_BYTES) if fh is not None else b""
                    node[fsmod.A_CONTENTS] = blob
                    node[fsmod.A_SIZE] = len(blob)
                    node[fsmod.A_REALFILE] = None
            elif m.issym():
                _mkdirs(fs, posixpath.dirname(path), m)
                if not fs.lexists(path):
                    fs.symlink(m.linkname, path)
            else:
                continue
        except (fsmod.OperationNotPermitted, PermissionError, fsmod.FileNotFound, NotADirectoryError):
            continue
        paths.append("/" + rel.rstrip("/") if rel != "." else "/.")
    return paths


def _mkdirs(fs: Any, path: str, m: tarfile.TarInfo) -> None:
    parts = [p for p in path.split("/") if p]
    cur = ""
    for p in parts:
        cur += "/" + p
        if not fs.exists(cur):
            fs.mkdir(cur, 0, 0, 4096, 0o40755, m.mtime)


def record(protocol: Any, name: str, version: str, desc: str, files: list[str]) -> None:
    pkgs = instance_state.of(protocol).setdefault("packages", {})
    pkgs[name] = {"version": version, "desc": desc[:120], "files": files[:64]}


def installed(protocol: Any) -> dict[str, dict[str, Any]]:
    return dict(instance_state.of(protocol).get("packages") or {})


_SSH_V_RE = re.compile(r"^OpenSSH_(\S+) (?:Ubuntu|Debian)-(\S+?),")


def dpkg_file_base() -> int:
    """Files dpkg tracks before any install; varies per sensor like a real host's history."""
    from cowrie.shell.daemons import sensor_seed

    return 186000 + zlib.crc32(f"{sensor_seed()}:dpkg-files".encode()) % 14000


def openssh_version(default: str) -> str:
    """The openssh-* package version that matches the banner this sensor sends
    (``ssh -V`` and ``dpkg -l`` must name the same build as the SSH banner)."""
    m = _SSH_V_RE.match(CowrieConfig.get("shell", "ssh_version", fallback=""))
    return f"1:{m.group(1)}-{m.group(2)}" if m else default


def kernel_packages() -> list[tuple[str, str, str, tuple[str, ...]]]:
    """(name, version, description, files) of the packages that carry the
    running kernel, derived from what uname reports (so dpkg, uname and
    /proc/version name one build)."""
    from cowrie.commands.uname import kernel_build_string, kernel_version

    rel, uts = kernel_version(), kernel_build_string()
    boot = (f"/boot/vmlinuz-{rel}",)
    mods = (f"/boot/System.map-{rel}", f"/boot/config-{rel}", f"/lib/modules/{rel}/modules.builtin", f"/lib/modules/{rel}/modules.order")
    m = re.fullmatch(r"(\d+\.\d+\.\d+-\d+)-generic", rel)
    u = re.match(r"#(\d+(?:~[\d.]+)?)-Ubuntu ", uts)
    if m and u:
        ver = f"{m.group(1)}.{u.group(1)}"
        series = rel.split("-", 1)[0]
        return [
            (f"linux-image-{rel}", ver, "Signed kernel image generic", boot),
            (f"linux-modules-{rel}", ver, f"Linux kernel extra modules for version {series} on 64 bit x86 SMP", mods),
        ]
    d = re.search(r" Debian (\S+) \(", uts)
    if re.fullmatch(r"\d+\.\d+\.\d+-\d+-amd64", rel) and d:
        major = ".".join(rel.split(".")[:2])
        return [(f"linux-image-{rel}", d.group(1), f"Linux {major} for 64-bit PCs (signed)", boot + mods)]
    return []


def stable_version(name: str) -> str:
    """A plausible jammy version for a package not in the catalogue, the same
    on every install (a random one per run would contradict itself)."""
    h = zlib.crc32(name.encode())
    return f"{h % 4}.{(h >> 4) % 30}.{(h >> 9) % 12}-{1 + (h >> 13) % 5}"



# Further packages of a stock jammy server install, beyond the ones dpkg's own
# table carries with their file lists: `dpkg -l | wc -l` on a real host is in
# the hundreds, and apt answers "already the newest version" for all of them.
BASE: tuple[tuple[str, str, str], ...] = (
    ("adduser", "3.118ubuntu5", "add and remove users and groups"),
    ("apt", "2.4.13", "commandline package manager"),
    ("apt-utils", "2.4.13", "package management related utility programs"),
    ("base-files", "12ubuntu4.7", "Debian base system miscellaneous files"),
    ("base-passwd", "3.5.52build1", "Debian base system master password and group files"),
    ("bash-completion", "1:2.11-5ubuntu1", "programmable completion for the bash shell"),
    ("bsdutils", "1:2.37.2-4ubuntu3.4", "basic utilities from 4.4BSD-Lite"),
    ("bzip2", "1.0.8-5build1", "high-quality block-sorting file compressor - utilities"),
    ("ca-certificates", "20240203~22.04.1", "Common CA certificates"),
    ("cron", "3.0pl1-137ubuntu3", "process scheduling daemon"),
    ("dash", "0.5.11+git20210903+057cd650a4ed-3build1", "POSIX-compliant shell"),
    ("dbus", "1.12.20-2ubuntu4.1", "simple interprocess messaging system (daemon and utilities)"),
    ("debconf", "1.5.79ubuntu1", "Debian configuration management system"),
    ("debianutils", "5.5-1ubuntu2", "Miscellaneous utilities specific to Debian"),
    ("diffutils", "1:3.8-0ubuntu2", "File comparison utilities"),
    ("dmidecode", "3.3-3ubuntu0.2", "SMBIOS/DMI table decoder"),
    ("dnsutils", "1:9.18.30-0ubuntu0.22.04.2", "Transitional package for bind9-dnsutils"),
    ("dpkg", "1.21.1ubuntu2.3", "Debian package management system"),
    ("e2fsprogs", "1.46.5-2ubuntu1.2", "ext2/ext3/ext4 file system utilities"),
    ("ethtool", "1:5.16-1ubuntu0.1", "display or change Ethernet device settings"),
    ("file", "1:5.41-3ubuntu0.1", "Recognize the type of data in a file using \"magic\" numbers"),
    ("findutils", "4.8.0-1ubuntu3", "utilities for finding files--find, xargs"),
    ("git", "1:2.34.1-1ubuntu1.11", "fast, scalable, distributed revision control system"),
    ("gnupg", "2.2.27-3ubuntu2.1", "GNU privacy guard - a free PGP replacement"),
    ("grep", "3.7-1build1", "GNU grep, egrep and fgrep"),
    ("gzip", "1.10-4ubuntu4.1", "GNU compression utilities"),
    ("hostname", "3.23ubuntu2", "utility to set/show the host name or domain name"),
    ("htop", "3.0.5-7build2", "interactive processes viewer"),
    ("iproute2", "5.15.0-1ubuntu2", "networking and traffic control tools"),
    ("iptables", "1.8.7-1ubuntu5.2", "administration tools for packet filtering and NAT"),
    ("iputils-ping", "3:20211215-1", "Tools to test the reachability of network hosts"),
    ("jq", "1.6-2.1ubuntu3", "lightweight and flexible command-line JSON processor"),
    ("less", "590-1ubuntu0.22.04.3", "pager program similar to more"),
    ("libc6", "2.35-0ubuntu3.8", "GNU C Library: Shared libraries"),
    ("libssl3", "3.0.2-0ubuntu1.18", "Secure Sockets Layer toolkit - shared libraries"),
    ("locales", "2.35-0ubuntu3.8", "GNU C Library: National Language (locale) data [support]"),
    ("login", "1:4.8.1-2ubuntu2.2", "system login tools"),
    ("logrotate", "3.19.0-1ubuntu1.1", "Log rotation utility"),
    ("lsb-release", "11.1.0ubuntu4", "Linux Standard Base version reporting utility"),
    ("lsof", "4.93.2+dfsg-1.1build2", "utility to list open files"),
    ("make", "4.3-4.1build1", "utility for directing compilation"),
    ("man-db", "2.10.2-1", "tools for reading manual pages"),
    ("mawk", "1.3.4.20200120-3", "Pattern scanning and text processing language"),
    ("mount", "2.37.2-4ubuntu3.4", "tools for mounting and manipulating filesystems"),
    ("nano", "6.2-1ubuntu0.1", "small, friendly text editor inspired by Pico"),
    ("ncurses-bin", "6.3-2ubuntu0.1", "terminal-related programs and man pages"),
    ("net-tools", "1.60+git20181103.0eebece-1ubuntu5", "NET-3 networking toolkit"),
    ("netbase", "6.3", "Basic TCP/IP networking system"),
    ("netcat-openbsd", "1.218-4ubuntu1", "TCP/IP swiss army knife"),
    ("openssh-client", "1:8.9p1-3ubuntu0.10", "secure shell (SSH) client, for secure access to remote machines"),
    ("openssl", "3.0.2-0ubuntu1.18", "Secure Sockets Layer toolkit - cryptographic utility"),
    ("passwd", "1:4.8.1-2ubuntu2.2", "change and administer password and group data"),
    ("pciutils", "1:3.7.0-6", "PCI utilities"),
    ("perl", "5.34.0-3ubuntu1.3", "Larry Wall's Practical Extraction and Report Language"),
    ("python3-pip", "22.0.2+dfsg-1ubuntu0.5", "Python package installer"),
    ("python3.10", "3.10.12-1~22.04.7", "Interactive high-level object-oriented language (version 3.10)"),
    ("rsync", "3.2.7-0ubuntu0.22.04.2", "fast, versatile, remote (and local) file-copying tool"),
    ("rsyslog", "8.2112.0-2ubuntu2.2", "reliable system and kernel logging daemon"),
    ("screen", "4.9.0-1", "terminal multiplexer with VT100/ANSI terminal emulation"),
    ("sed", "4.8-1ubuntu2", "GNU stream editor for filtering/transforming text"),
    ("software-properties-common", "0.99.22.9", "manage the repositories that you install software from (common)"),
    ("sudo", "1.9.9-1ubuntu2.4", "Provide limited super user privileges to specific users"),
    ("systemd", "249.11-0ubuntu3.12", "system and service manager"),
    ("systemd-sysv", "249.11-0ubuntu3.12", "system and service manager - SysV links"),
    ("tmux", "3.2a-4ubuntu0.2", "terminal multiplexer"),
    ("tzdata", "2024a-0ubuntu0.22.04.1", "time zone and daylight-saving time data"),
    ("ubuntu-server", "1.481.4", "The Ubuntu Server system"),
    ("ufw", "0.36.1-4ubuntu0.1", "program for managing a Netfilter firewall"),
    ("unzip", "6.0-26ubuntu3.2", "De-archiver for .zip files"),
    ("util-linux", "2.37.2-4ubuntu3.4", "miscellaneous system utilities"),
    ("vim", "2:8.2.3995-1ubuntu2.21", "Vi IMproved - enhanced vi editor"),
    ("xz-utils", "5.2.5-2ubuntu1", "XZ-format compression utilities"),
    ("zstd", "1.4.8+dfsg-3build1", "fast lossless compression algorithm -- CLI tool"),
)


# What apt can install that the host does not have yet: name -> (version,
# component, download kB, installed kB, dependencies, binaries, description).
# Anything else valid-looking installs from universe at a stable version;
# fastfetch is not in jammy at all and needs its PPA.
CATALOGUE: dict[str, tuple[str, str, int, int, tuple[str, ...], tuple[str, ...], str]] = {
    "fastfetch": ("2.34.0", "ppa", 721, 2318, (), ("/usr/bin/fastfetch", "/usr/bin/flashfetch"), "Fast system information tool"),
    "neofetch": ("7.1.0-3", "universe", 84, 357, (), ("/usr/bin/neofetch",), "Shows Linux System Information with Distribution Logo"),
    "tigervnc-standalone-server": ("1.12.0+dfsg-4", "universe", 1146, 3220, ("tigervnc-common", "tigervnc-tools"), ("/usr/bin/Xtigervnc", "/usr/bin/tigervncserver", "/usr/bin/vncserver", "/usr/bin/Xvnc", "/usr/bin/x0vncserver"), "Standalone virtual network computing server"),
    "tigervnc-common": ("1.12.0+dfsg-4", "universe", 85, 280, (), ("/usr/bin/tigervncconfig", "/usr/bin/vncconfig"), "Virtual network computing; Common software needed by clients and servers"),
    "tigervnc-tools": ("1.12.0+dfsg-4", "universe", 46, 162, (), ("/usr/bin/tigervncpasswd", "/usr/bin/vncpasswd"), "Virtual network computing; Tools for both clients and servers"),
    "tightvncserver": ("1:1.3.10-5", "universe", 529, 1503, (), ("/usr/bin/Xtightvnc", "/usr/bin/tightvncserver", "/usr/bin/tightvncpasswd", "/usr/bin/vncpasswd"), "virtual network computing server software"),
    "xfce4": ("4.16", "universe", 2, 13, ("xfce4-session", "xfwm4", "xfce4-panel", "xfdesktop4", "thunar"), (), "Meta-package for the Xfce Lightweight Desktop Environment"),
    "xfce4-session": ("4.16.0-1", "universe", 167, 1190, (), ("/usr/bin/xfce4-session", "/usr/bin/startxfce4", "/usr/bin/xfce4-session-logout"), "Xfce4 Session Manager"),
    "xfwm4": ("4.16.1-1", "universe", 587, 2700, (), ("/usr/bin/xfwm4",), "window manager of the Xfce project"),
    "xfce4-panel": ("4.16.3-1", "universe", 312, 1900, (), ("/usr/bin/xfce4-panel",), "panel for Xfce4 desktop environment"),
    "xfdesktop4": ("4.16.0-1", "universe", 136, 900, (), ("/usr/bin/xfdesktop",), "xfce desktop background, icons and root menu manager"),
    "thunar": ("4.16.10-1", "universe", 534, 2400, (), ("/usr/bin/thunar",), "File Manager for Xfce"),
    "xfce4-goodies": ("4.16", "universe", 2, 13, ("xfce4-terminal",), (), "enhancements for the Xfce4 Desktop Environment"),
    "xfce4-terminal": ("0.8.10-1", "universe", 211, 1186, (), ("/usr/bin/xfce4-terminal",), "Xfce terminal emulator"),
    "dbus-x11": ("1.12.20-2ubuntu4.1", "main", 22, 75, (), ("/usr/bin/dbus-launch",), "simple interprocess messaging system (X11 deps)"),
    "strace": ("5.16-0ubuntu3", "main", 456, 2088, (), ("/usr/bin/strace",), "System call tracer"),
    "ltrace": ("0.7.3-6.1ubuntu6", "main", 136, 370, (), ("/usr/bin/ltrace",), "Tracks runtime library calls in dynamically linked programs"),
    "gdb": ("12.1-0ubuntu1~22.04.2", "main", 3933, 10900, (), ("/usr/bin/gdb",), "GNU Debugger"),
    "nmap": ("7.91+dfsg1+really7.80+dfsg1-2ubuntu0.1", "universe", 1731, 4440, (), ("/usr/bin/nmap",), "The Network Mapper"),
    "masscan": ("2:1.3.2+ds1-1", "universe", 237, 600, (), ("/usr/bin/masscan",), "TCP port scanner"),
    "socat": ("1.7.4.1-3ubuntu4", "main", 349, 1424, (), ("/usr/bin/socat",), "multipurpose relay for bidirectional data transfer"),
    "sshpass": ("1.09-1", "universe", 11, 35, (), ("/usr/bin/sshpass",), "Non-interactive ssh password authentication"),
    "tor": ("0.4.6.10-1", "universe", 1540, 5600, (), ("/usr/bin/tor", "/usr/sbin/tor"), "anonymizing overlay network for TCP"),
    "proxychains4": ("4.16-1", "universe", 10, 33, (), ("/usr/bin/proxychains4", "/usr/bin/proxychains"), "redirect connections through socks/http proxies (proxychains-ng)"),
    "nload": ("0.7.4-2build3", "universe", 34, 109, (), ("/usr/bin/nload",), "realtime console network usage monitor"),
    "iftop": ("1.0~pre4-7", "universe", 38, 107, (), ("/usr/sbin/iftop",), "displays bandwidth usage information on an network interface"),
    "sysstat": ("12.5.2-2ubuntu0.2", "main", 487, 1778, (), ("/usr/bin/iostat", "/usr/bin/mpstat", "/usr/bin/pidstat", "/usr/bin/sar"), "system performance tools for Linux"),
    "p7zip-full": ("16.02+dfsg-8", "universe", 1187, 4659, (), ("/usr/bin/7z", "/usr/bin/7za"), "7z and 7za file archivers with high compression ratio"),
    "cpulimit": ("2.7-1", "universe", 14, 42, (), ("/usr/bin/cpulimit",), "tool for limiting the CPU usage of a process"),
    "hwloc": ("2.7.0-2ubuntu1", "universe", 165, 770, (), ("/usr/bin/lstopo", "/usr/bin/hwloc-ls"), "Hierarchical view of the machine - utilities"),
    "msr-tools": ("1.3-4", "universe", 10, 47, (), ("/usr/sbin/rdmsr", "/usr/sbin/wrmsr"), "Utilities for modifying MSRs from userspace"),
    "clinfo": ("3.0.21.02.21-1", "universe", 44, 157, (), ("/usr/bin/clinfo",), "Query OpenCL system information"),
    "build-essential": ("12.9ubuntu3", "main", 5, 21, ("g++", "dpkg-dev"), (), "Informational list of build-essential packages"),
    "g++": ("4:11.2.0-1ubuntu1", "main", 1136, 3900, (), ("/usr/bin/g++",), "GNU C++ compiler"),
    "dpkg-dev": ("1.21.1ubuntu2.3", "main", 922, 3200, (), ("/usr/bin/dpkg-buildpackage",), "Debian package development tools"),
    "cmake": ("3.22.1-1ubuntu1.22.04.2", "main", 5013, 24900, (), ("/usr/bin/cmake",), "cross-platform, open-source make system"),
    "autossh": ("1.4g-1", "universe", 29, 93, (), ("/usr/bin/autossh",), "Automatically restart SSH sessions and tunnels"),
    "fail2ban": ("0.11.2-6", "universe", 394, 2106, (), ("/usr/bin/fail2ban-client",), "ban hosts that cause multiple authentication errors"),
    "ncdu": ("1.15.1-1", "universe", 43, 140, (), ("/usr/bin/ncdu",), "ncurses disk usage viewer"),
    "tree": ("2.0.2-1", "universe", 47, 116, (), ("/usr/bin/tree",), "displays an indented directory tree, in color"),
    "btop": ("1.2.0-1", "universe", 383, 1300, (), ("/usr/bin/btop",), "Modern and colorful command line resource monitor that shows usage and stats"),
    "nvtop": ("1.2.2-1", "multiverse", 49, 151, (), ("/usr/bin/nvtop",), "Interactive NVIDIA GPU process monitor"),
    "stress": ("1.0.5-1", "universe", 17, 58, (), ("/usr/bin/stress",), "tool to impose load on and stress test a computer system"),
    "x11vnc": ("0.9.16-8", "universe", 1031, 2350, (), ("/usr/bin/x11vnc",), "VNC server to allow remote access to an existing X session"),
    "xrdp": ("0.9.17-2ubuntu2", "universe", 448, 3070, (), ("/usr/sbin/xrdp", "/usr/sbin/xrdp-sesman"), "Remote Desktop Protocol (RDP) server"),
}

# Not in jammy under any component; apt refuses these until a source is added.
NOT_IN_JAMMY = {"fastfetch", "eza", "bottom", "python3.12"}
PPA_PACKAGES = {"ppa:zhangsongcui3371/fastfetch": {"fastfetch"}}
