# SPDX-License-Identifier: BSD-3-Clause

"""fastfetch and neofetch: the system summary people screenshot to show a
box off. Both are absent until installed (apt, dpkg -i, or an unpacked
release binary); once there they print the persona's real numbers -- the
same CPU, GPUs, memory, disks, uptime and package count every other command
reports -- instead of running silently.
"""

from __future__ import annotations

import re
from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_hostname, node_internal_ip, veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

FASTFETCH_DEFAULT_VERSION = "2.34.0"

_UBUNTU_LOGO = [
    "                             ....",
    "              .',:clooo:  .:looooo:.",
    "           .;looooooooc  .oooooooooo'",
    "        .;looooool:,''.  :ooooooooooc",
    "       ;looool;.         'oooooooooo,",
    "      ;clool'             .cooooooc.  ,,",
    "         ...                ......  .:oo,",
    "  .;clol:,.                        .loooo'",
    " :ooooooooo,                        'ooool",
    "'ooooooooooo.                        loooo.",
    "'ooooooooool                         coooo.",
    " ,loooooooc.                        .loooo.",
    "   .,;;;'.                          ;ooooc",
    "       ...                         ,ooool.",
    "    .cooooc.              ..',,'.  .cooo.",
    "      ;ooooo:.           ;oooooooc.  :l.",
    "       .coooooc,..      coooooooooo.",
    "         .:ooooooolc:. .ooooooooooo'",
    "           .':loooooo;  ,oooooooooc",
    "               ..';::c'  .;loooo:'",
]


def _uptime(seconds: float) -> str:
    s = int(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    parts = []
    if d:
        parts.append(f"{d} day{'s' if d != 1 else ''}")
    if h:
        parts.append(f"{h} hour{'s' if h != 1 else ''}")
    parts.append(f"{m} min{'s' if m != 1 else ''}")
    return ", ".join(parts)


def _cpu_line() -> str:
    c = hwprofile.cpu()
    model = str(c.get("model_name") or c.get("model") or "Intel(R) Xeon(R) Platinum 8480+")
    model = re.sub(r"\((R|TM)\)|CPU|Processor|\d+-Core", "", model)
    model = re.sub(r"\s+@.*$", "", model)
    model = " ".join(model.split())
    mhz = float(c.get("max_mhz") or c.get("mhz") or 3800)
    return f"{model} ({hwprofile.cpu_total()}) @ {mhz / 1000:.2f} GHz"


def _gpu_lines() -> list[str]:
    out = []
    for g in hwprofile.gpus():
        model = str(g.get("model", "NVIDIA H100 80GB HBM3"))
        name = model.replace("80GB HBM3", "SXM5 80GB") if "H100" in model else model
        out.append(f"{name} [Discrete]")
    return out


def _mem(protocol: Any) -> tuple[int, int]:
    total = hwprofile.ram_kb() * 1024
    try:
        text = protocol.fs.file_contents("/proc/meminfo").decode()
        vals = {k: int(v.split()[0]) * 1024 for k, v in (ln.split(":", 1) for ln in text.splitlines() if ":" in ln)}
        total = vals.get("MemTotal", total)
        avail = vals.get("MemAvailable", total // 2)
        return total - avail, total
    except Exception:
        return int(total * 0.32), total


def _gib(n: float) -> str:
    gib = n / 1024**3
    if gib >= 1024:
        return f"{gib / 1024:.2f} TiB"
    return f"{gib:.2f} GiB"


def _packages(protocol: Any) -> int:
    from cowrie.shell import instance_state

    base = 1180 + (sum(node_hostname().encode()) % 140)
    return base + len(instance_state.of(protocol).get("packages") or {})


def _info(cmd: HoneyPotCommand) -> list[tuple[str, str]]:
    prof = veneer_profile()
    os_name = str(prof.get("os", {}).get("pretty_name") or "Ubuntu 22.04.5 LTS")
    from cowrie.commands.uname import kernel_version

    kernel = kernel_version() if prof else "5.15.0-122-generic"
    manu, product = hwprofile.platform()
    used, total = _mem(cmd.protocol)
    user = str(cmd.user["username"])
    rows: list[tuple[str, str]] = [
        ("OS", f"{os_name} x86_64"),
        ("Host", f"{product}" if manu.lower() in product.lower() else f"{product} ({manu})"),
        ("Kernel", f"Linux {kernel}"),
        ("Uptime", _uptime(cmd.protocol.uptime())),
        ("Packages", f"{_packages(cmd.protocol)} (dpkg)"),
        ("Shell", "bash 5.1.16"),
        ("Terminal", "/dev/pts/0" if getattr(cmd.protocol.terminal, "has_pty", True) else "sshd"),
        ("CPU", _cpu_line()),
    ]
    for g in _gpu_lines():
        rows.append(("GPU", g))
    rows.append(("Memory", f"{_gib(used)} / {_gib(total)} ({used * 100 // max(total, 1)}%)"))
    rows.append(("Swap", "0 B / 8.00 GiB (0%)"))
    rows.append(("Disk (/)", "1.32 TiB / 3.43 TiB (38%) - ext4"))
    if hwprofile.gpus():
        rows.append(("Disk (/raid)", "8.13 TiB / 27.94 TiB (29%) - xfs"))
    rows.append(("Local IP (eth0)", f"{node_internal_ip()}/24"))
    rows.append(("Locale", "C.UTF-8"))
    return [("_title", f"{user}@{node_hostname()}"), *rows]


class Command_fastfetch(HoneyPotCommand):
    version_text = FASTFETCH_DEFAULT_VERSION

    def call(self) -> None:
        args = list(self.args)
        ver = self._version()
        if any(a in ("-v", "--version") for a in args):
            self.write(f"fastfetch {ver} (x86_64)\n")
            return
        if any(a in ("-h", "--help") for a in args):
            self.write(
                f"Fastfetch is a neofetch-like tool for fetching system information and displaying it prettily\n\n"
                f"Usage: fastfetch <?options>\n\n"
                "Informative options:\n"
                "  -h, --help <?command>               Display this help message or help for a specific command\n"
                "  -v, --version                       Show the full version of fastfetch\n"
                "  --list-logos                        List available logos\n"
                "  --list-modules                      List available modules\n"
            )
            return
        known = {"--logo", "-l", "--pipe", "--structure", "-s", "--config", "-c", "--color", "--stat"}
        i = 0
        logo = True
        pipe = not getattr(self.protocol.terminal, "has_pty", True)
        while i < len(args):
            a = args[i]
            name = a.split("=", 1)[0]
            if name not in known and a.startswith("-"):
                self.errorWrite(f"Error: unknown option: {a}\n")
                self.exit_code = 1
                return
            if name in ("--logo", "-l"):
                val = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
                logo = val not in ("none", "")
                i += 0 if "=" in a else 1
            elif name == "--pipe":
                pipe = True
                if i + 1 < len(args) and args[i + 1] in ("true", "false"):
                    pipe = args[i + 1] == "true"
                    i += 1
            elif name in ("--structure", "-s", "--config", "-c", "--color", "--stat"):
                i += 0 if "=" in a else 1
            i += 1
        rows = _info(self)
        title = rows[0][1]
        lines = [title, "-" * len(title)] + [f"{k}: {v}" for k, v in rows[1:]]
        if not pipe:
            lines = [f"\x1b[1;33m{title.split('@')[0]}\x1b[0m@\x1b[1;33m{title.split('@')[1]}\x1b[0m", "-" * len(title)] + [
                f"\x1b[1;33m{k}\x1b[0m: {v}" for k, v in rows[1:]
            ]
            lines += ["", "".join(f"\x1b[4{c}m   " for c in range(8)) + "\x1b[0m"]
        if logo and not pipe:
            width = max(len(x) for x in _UBUNTU_LOGO) + 3
            out = []
            for n in range(max(len(_UBUNTU_LOGO), len(lines))):
                art = _UBUNTU_LOGO[n] if n < len(_UBUNTU_LOGO) else ""
                text = lines[n] if n < len(lines) else ""
                out.append(f"\x1b[1;31m{art:<{width}}\x1b[0m{text}".rstrip())
            lines = out
        self.write("\n".join(lines) + "\n")

    def _version(self) -> str:
        from cowrie.shell import instance_state

        pkg = (instance_state.of(self.protocol).get("packages") or {}).get("fastfetch")
        if pkg and pkg.get("version"):
            return str(pkg["version"]).split("-")[0].split(":")[-1]
        return self.version_text


class Command_neofetch(HoneyPotCommand):
    def call(self) -> None:
        args = list(self.args)
        if "--version" in args or "-v" in args:
            self.write("Neofetch 7.1.0\n")
            return
        if "--help" in args:
            self.write("Usage: neofetch func_name --option \"value\" --option \"value\"\n\nNeofetch is a CLI system information tool written in BASH. Neofetch\ndisplays information about your system next to an image, your OS logo,\nor any ASCII file of your choice.\n")
            return
        rows = _info(self)
        title = rows[0][1]
        plain = [title, "-" * len(title)]
        for k, v in rows[1:]:
            if k.startswith(("Disk", "Swap", "Local IP")):
                continue
            plain.append(f"{k}: {v.replace(' [Discrete]', '').replace('Linux ', '')}")
        if "--stdout" in args or not getattr(self.protocol.terminal, "has_pty", True):
            self.write("\n".join(plain) + "\n")
            return
        width = max(len(x) for x in _UBUNTU_LOGO) + 3
        out = []
        for n in range(max(len(_UBUNTU_LOGO), len(plain) + 2)):
            art = _UBUNTU_LOGO[n] if n < len(_UBUNTU_LOGO) else ""
            text = plain[n] if n < len(plain) else ""
            if ": " in text:
                k, v = text.split(": ", 1)
                text = f"\x1b[1;31m{k}\x1b[0m: {v}"
            out.append(f"\x1b[1;31m{art:<{width}}\x1b[0m{text}".rstrip())
        self.write("\n".join(out) + "\n")


def identify(raw: bytes) -> type[HoneyPotCommand] | None:
    """The emulation for an uploaded or unpacked binary these commands
    cover, recognised by the strings every build carries."""
    head = raw[: 8 << 20]
    if b"fastfetch" in head and (b"--logo" in head or b"FASTFETCH" in head):
        m = re.search(rb"fastfetch[ /-]v?(\d+\.\d+\.\d+)", head)

        class _Fastfetch(Command_fastfetch):
            version_text = m.group(1).decode() if m else FASTFETCH_DEFAULT_VERSION

        return _Fastfetch
    if head.startswith(b"#!/usr/bin/env bash") and b"neofetch" in head[:4096]:
        return Command_neofetch
    return None

