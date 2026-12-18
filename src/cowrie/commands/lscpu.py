# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Dynamic lscpu implementation backed by the session's /proc/cpuinfo.

Outputs the indented util-linux 2.38+ layout so lscpu always agrees with
/proc/cpuinfo regardless of which filesystem pickle is active, while still
honoring an explicit operator override in [honeypot] txtcmds_path.
"""

from __future__ import annotations

import re

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

commands = {}


def _format_cpu_list(cpus: list[int]) -> str:
    """Format sorted CPU indices as a Linux CPU list (e.g. 0,1 or 0-55,112-167)."""
    if not cpus:
        return "0"
    ordered = sorted(set(cpus))
    if len(ordered) == 1:
        return str(ordered[0])
    if len(ordered) == 2 and ordered[1] == ordered[0] + 1:
        return f"{ordered[0]},{ordered[1]}"
    ranges: list[str] = []
    start = prev = ordered[0]
    for cpu in ordered[1:]:
        if cpu == prev + 1:
            prev = cpu
        else:
            ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
            start = prev = cpu
    ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ",".join(ranges)


def _format_cache_size(total_kib: int, instances: int) -> str:
    """util-linux size_to_human_string: one decimal, rounded half up, and
    dropped when it rounds to zero (5376 KiB -> 5.3 MiB, 229376 KiB -> 224 MiB)."""
    units = ("KiB", "MiB", "GiB", "TiB")
    idx = 0
    while idx < len(units) - 1 and total_kib >= 1 << (10 * (idx + 1)):
        idx += 1
    scale = 1 << (10 * idx)
    whole, rem = divmod(total_kib, scale)
    tenths = (rem * 1000 // scale + 50) // 100
    if tenths == 10:
        whole, tenths = whole + 1, 0
    size_s = f"{whole}.{tenths}" if tenths else str(whole)
    unit = "instance" if instances == 1 else "instances"
    return f"{size_s} {units[idx]} ({instances} {unit})"


def _parse_cpuinfo(raw: bytes) -> list[dict[str, str]]:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    stanzas: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                stanzas.append(current)
                current = {}
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip()
            val = v.strip()
            if key == "processor" and current:
                stanzas.append(current)
                current = {}
            current[key] = val
    if current:
        stanzas.append(current)
    return [s for s in stanzas if "processor" in s]


def format_lscpu_from_cpuinfo(raw: bytes) -> str:
    """Render util-linux 2.38+ lscpu output derived from /proc/cpuinfo bytes."""
    stanzas = _parse_cpuinfo(raw)
    if not stanzas:
        return (
            "Architecture:             x86_64\n"
            "  CPU op-mode(s):         32-bit, 64-bit\n"
            "  Byte Order:             Little Endian\n"
            "CPU(s):                   1\n"
            "  On-line CPU(s) list:    0\n"
        )

    first = stanzas[0]
    n_cpus = len(stanzas)

    # Group CPUs by physical socket id.
    socket_cpus: dict[int, list[int]] = {}
    for idx, st in enumerate(stanzas):
        try:
            proc_id = int(st.get("processor", idx))
        except ValueError:
            proc_id = idx
        try:
            phys_id = int(st.get("physical id", 0))
        except ValueError:
            phys_id = 0
        socket_cpus.setdefault(phys_id, []).append(proc_id)

    sockets = max(1, len(socket_cpus))
    try:
        siblings = int(first.get("siblings", n_cpus // sockets))
    except ValueError:
        siblings = max(1, n_cpus // sockets)
    try:
        cores_per_socket = int(first.get("cpu cores", siblings))
    except ValueError:
        cores_per_socket = max(1, siblings)
    if cores_per_socket <= 0:
        cores_per_socket = 1
    threads_per_core = max(1, siblings // cores_per_socket)

    vendor = first.get("vendor_id", "GenuineIntel")
    model_name = first.get("model name", "Intel(R) Xeon(R) CPU")
    cpu_family = first.get("cpu family", "6")
    model = first.get("model", "0")
    stepping = first.get("stepping", "0")
    bogomips = first.get("bogomips", "4000.00")
    flags = first.get("flags", "")
    addr_sizes = first.get("address sizes", "")

    flag_set = set(flags.split())

    def row(label: str, value: str) -> str:
        return f"{label + ':':<26}{value}\n"

    out: list[str] = [
        row("Architecture", "x86_64"),
        row("  CPU op-mode(s)", "32-bit, 64-bit"),
    ]
    if addr_sizes:
        out.append(row("  Address sizes", addr_sizes))
    out.extend(
        [
            row("  Byte Order", "Little Endian"),
            row("CPU(s)", str(n_cpus)),
            row("  On-line CPU(s) list", _format_cpu_list(list(range(n_cpus)))),
            row("Vendor ID", vendor),
            row("  Model name", model_name),
            row("    CPU family", cpu_family),
            row("    Model", model),
            row("    Thread(s) per core", str(threads_per_core)),
            row("    Core(s) per socket", str(cores_per_socket)),
            row("    Socket(s)", str(sockets)),
            row("    Stepping", stepping),
            row("    BogoMIPS", bogomips),
        ]
    )
    if flags:
        out.append(row("    Flags", flags))

    # Virtualization section
    virt_lines: list[str] = []
    if "vmx" in flag_set:
        virt_lines.append(row("  Virtualization", "VT-x"))
    elif "svm" in flag_set:
        virt_lines.append(row("  Virtualization", "AMD-V"))
    if "hypervisor" in flag_set:
        virt_lines.append(row("  Hypervisor vendor", "KVM"))
        virt_lines.append(row("  Virtualization type", "full"))
    if virt_lines:
        out.append("Virtualization features:\n")
        out.extend(virt_lines)

    # Caches section (scaled to physical core count and /proc/cpuinfo L3 cache size)
    phys_cores = cores_per_socket * sockets
    if model == "143":
        # Intel Sapphire Rapids (e.g. Xeon Platinum 8480+)
        l1d_per_core, l1i_per_core, l2_per_core = 48, 32, 2048
    else:
        l1d_per_core, l1i_per_core, l2_per_core = 32, 32, 256
    l3_kib_per_socket = 0
    m_cache = re.match(r"(\d+)\s*KB", first.get("cache size", ""), re.I)
    if m_cache:
        l3_kib_per_socket = int(m_cache.group(1))

    out.append("Caches (sum of all):\n")
    out.append(row("  L1d", _format_cache_size(l1d_per_core * phys_cores, phys_cores)))
    out.append(row("  L1i", _format_cache_size(l1i_per_core * phys_cores, phys_cores)))
    out.append(row("  L2", _format_cache_size(l2_per_core * phys_cores, phys_cores)))
    if l3_kib_per_socket:
        out.append(
            row("  L3", _format_cache_size(l3_kib_per_socket * sockets, sockets))
        )

    # NUMA section
    out.append("NUMA:\n")
    out.append(row("  NUMA node(s)", str(sockets)))
    for node_idx, phys_id in enumerate(sorted(socket_cpus)):
        out.append(
            row(f"  NUMA node{node_idx} CPU(s)", _format_cpu_list(socket_cpus[phys_id]))
        )

    return "".join(out)


class Command_lscpu(HoneyPotCommand):
    def call(self) -> None:
        # Honor an explicit operator override in [honeypot] txtcmds_path if present.
        override = self.protocol._operator_text_command_output("/usr/bin/lscpu")
        if override is not None:
            self.writeBytes(override)
            return

        try:
            raw = self.fs.file_contents("/proc/cpuinfo")
        except (fs.FileNotFound, IsADirectoryError):
            raw = b""
        self.write(format_lscpu_from_cpuinfo(raw))


commands["lscpu"] = Command_lscpu
commands["/usr/bin/lscpu"] = Command_lscpu
commands["/bin/lscpu"] = Command_lscpu
