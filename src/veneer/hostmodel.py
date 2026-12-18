"""Single source of truth for host facts that several rendered surfaces repeat.

``lsblk``, ``df``, ``/proc/partitions`` and ``/proc/mounts`` (storage), ``/proc/cpuinfo``
and ``lscpu`` (CPU identity), ``/proc/meminfo`` and the tmpfs sizes (memory), ``/etc/fstab``
and ``/proc/mounts`` (NFS), ``ss`` and ``/proc/net/tcp`` (listeners) are all rendered from
the functions below, so they cannot drift apart.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from veneer.entropy import rng_for

_TEAMS = ("ml", "ai", "research", "platform", "infra", "inference", "nlp", "search", "data",
          "applied", "core", "vision", "llm", "rag", "eval")


def team_name(profile: dict[str, Any]) -> str:
    return rng_for(profile["seed"], "team").choice(_TEAMS)


def root_fs_type(profile: dict[str, Any]) -> str:
    return "xfs" if profile["os"]["id"] in ("rocky", "rhel", "almalinux", "centos") else "ext4"


# ---------------------------------------------------------------- storage ---
@dataclass
class BlockDevice:
    name: str
    major: int
    minor: int
    kib: int
    kind: str
    mountpoint: str = ""
    children: list[BlockDevice] = field(default_factory=list)


def _disk_kib(size_gb: int) -> int:
    """Capacity of a drive sold as ``size_gb`` GB (IDEMA LBA count for >= 50 GB)."""
    if size_gb >= 50:
        return (97696368 + 1953504 * (size_gb - 50)) // 2
    return size_gb * 976562


def block_devices(profile: dict[str, Any]) -> list[BlockDevice]:
    """Physical disks of the host; RAID members share one ``md127`` child."""
    hw = profile["hardware"]
    total = _disk_kib(int(hw["disk_gb"]))
    efi = min(1048576, total // 16 & ~1023)
    disks = [BlockDevice("nvme0n1", 259, 0, total, "disk", children=[
        BlockDevice("nvme0n1p1", 259, 1, efi, "part", "/boot/efi"),
        BlockDevice("nvme0n1p2", 259, 2, total - efi - 2048, "part", "/"),
    ])]
    raid_tb = int(hw.get("raid_tb", 0))
    if raid_tb > 0:
        n = rng_for(profile["seed"], "storage").choice((4, 8)) if raid_tb > 8 else 2
        member = _disk_kib(-(-raid_tb * 1000 // n))
        # md metadata 1.2 reserves ~129 MiB per member; arrays are chunk (512K) aligned.
        array = BlockDevice("md127", 9, 127, (member - 132096 & ~511) * n, "raid0", "/raid")
        disks += [BlockDevice(f"nvme{i + 1}n1", 259, 3 + i, member, "disk", children=[array])
                  for i in range(n)]
    return disks


def flat_block_devices(profile: dict[str, Any]) -> list[BlockDevice]:
    """Every block device once, in ``/proc/partitions`` order."""
    out: dict[str, BlockDevice] = {}
    for disk in block_devices(profile):
        for dev in (disk, *disk.children):
            out.setdefault(dev.name, dev)
    return sorted(out.values(), key=lambda d: (d.major != 259, d.minor))


def lsblk_size(kib: int) -> str:
    """util-linux size column: one rounded decimal, dropped when zero."""
    value, unit = float(kib), "K"
    for nxt in "MGTP":
        if value < 1024:
            break
        value, unit = value / 1024, nxt
    return f"{value:.1f}".removesuffix(".0") + unit


def df_size(kib: int) -> str:
    """coreutils ``df -h`` size: always rounded up, one decimal below 10."""
    if kib <= 0:
        return "0"
    scale, unit = 1, "K"
    for nxt in "MGTP":
        if kib < 1024 * scale:
            break
        scale, unit = scale * 1024, nxt
    if kib < 10 * scale and unit != "K":
        tenths = -(-kib * 10 // scale)
        if tenths < 100:
            return f"{tenths // 10}.{tenths % 10}{unit}"
    return f"{-(-kib // scale)}{unit}"


def render_lsblk(profile: dict[str, Any]) -> str:
    rows: list[tuple[str, BlockDevice]] = []
    for disk in block_devices(profile):
        rows.append((disk.name, disk))
        for i, child in enumerate(disk.children):
            branch = "└─" if i == len(disk.children) - 1 else "├─"
            rows.append((branch + child.name, child))
    width = max(len(label) for label, _ in rows)
    lines = [f"{'NAME':<{width}} MAJ:MIN RM {'SIZE':>6} RO {'TYPE':<5} MOUNTPOINTS"]
    lines += [
        f"{label:<{width}} {d.major:>3}:{d.minor:<3}  0 {lsblk_size(d.kib):>6}  0 {d.kind:<5} "
        f"{d.mountpoint}".rstrip()
        for label, d in rows
    ]
    return "\n".join(lines) + "\n"


def render_partitions(profile: dict[str, Any]) -> str:
    rows = [f"{d.major:4d} {d.minor:8d} {d.kib:10d} {d.name}" for d in flat_block_devices(profile)]
    return "\n".join(["major minor  #blocks  name", "", *rows]) + "\n"


def render_df(profile: dict[str, Any]) -> str:
    rng = rng_for(profile["seed"], "df")
    mem = mem_total_kb(profile)
    root_xfs = root_fs_type(profile) == "xfs"
    rows: list[tuple[str, str, str, str, str, str]] = []

    def add(source: str, size: int, used: int, mount: str, reserved: int = 0) -> None:
        avail = max(0, size - used - reserved)
        pct = -(-used * 100 // (used + avail)) if used + avail else 0
        rows.append((source, df_size(size), df_size(used), df_size(avail), f"{pct}%", mount))

    by_mount = {d.mountpoint: d for d in flat_block_devices(profile) if d.mountpoint}
    root = by_mount["/"].kib
    root_size = int(root * (0.995 if root_xfs else 0.983))
    add("tmpfs", mem // 10, rng.randint(1800, 9000), "/run")
    add("/dev/nvme0n1p2", root_size, int(root_size * rng.uniform(0.14, 0.46)), "/",
        0 if root_xfs else root // 20)
    add("tmpfs", mem // 2, 0, "/dev/shm")
    add("tmpfs", 5120, 0, "/run/lock")
    efi = by_mount["/boot/efi"].kib
    add("/dev/nvme0n1p1", efi - efi // 512, 6248, "/boot/efi")
    if "/raid" in by_mount:
        size = int(by_mount["/raid"].kib * 0.9995)
        add("/dev/md127", size, int(size * rng.uniform(0.21, 0.72)), "/raid")
    nfs = nfs_mount(profile)
    if nfs:
        size = rng.choice((20, 48, 96, 120, 250)) << 30
        add(nfs.source, size, int(size * rng.uniform(0.3, 0.85)), nfs.mountpoint)

    head = ("Filesystem", "Size", "Used", "Avail", "Use%")
    widths = [max(14, *(len(r[0]) for r in rows))] + [
        max(len(head[i]), *(len(r[i]) for r in rows)) for i in range(1, 5)]
    return "".join(
        f"{r[0]:<{widths[0]}} " + " ".join(f"{r[i]:>{widths[i]}}" for i in range(1, 5)) + f" {r[5]}\n"
        for r in [(*head, "Mounted on"), *rows]
    )


@dataclass(frozen=True)
class NfsMount:
    server: str
    export: str
    mountpoint: str

    @property
    def source(self) -> str:
        return f"{self.server}:{self.export}"


def nfs_mount(profile: dict[str, Any]) -> NfsMount | None:
    """The shared dataset mount about half of the GPU hosts have."""
    rng = rng_for(profile["seed"], "nfs")
    if not profile["hardware"]["gpu"]["enabled"] or rng.random() >= 0.5:
        return None
    # .121+ stays clear of the bastion and slurm controller ranges.
    return NfsMount(
        server=f"{profile['identity']['subnet_prefix']}.0.{rng.randint(121, 200)}",
        export=f"/{rng.choice(('export', 'tank', 'vol1', 'datasets'))}/{team_name(profile)}",
        mountpoint=rng.choice(("/mnt/datasets", "/mnt/shared", "/data/shared", "/mnt/nfs/data")),
    )


def data_mountpoints(profile: dict[str, Any]) -> list[str]:
    """Directories that must exist because something is mounted on them."""
    nfs = nfs_mount(profile)
    raid = ["/raid"] if int(profile["hardware"].get("raid_tb", 0)) > 0 else []
    return raid + ([nfs.mountpoint] if nfs else [])


# ----------------------------------------------------------------- memory ---
def mem_total_kb(profile: dict[str, Any]) -> int:
    """MemTotal: installed RAM minus struct pages (1/64) and firmware/kernel reservations."""
    installed = int(profile["hardware"]["ram_gb"]) * 1024 * 1024
    rng = rng_for(profile["seed"], "meminfo-total")
    firmware = min(rng.randint(220 * 1024, 900 * 1024), installed // 32)
    return (installed - installed // 64 - firmware) & ~3


def render_meminfo(profile: dict[str, Any]) -> str:
    rng = rng_for(profile["seed"], "meminfo")
    total = mem_total_kb(profile)

    def pages(kb: float) -> int:
        return int(kb) & ~3  # the kernel counts 4 kB pages

    free = pages(total * rng.uniform(0.34, 0.66))
    cached = pages(total * rng.uniform(0.11, 0.27))
    buffers = pages(total * rng.uniform(0.002, 0.015))
    available = pages(free + cached * rng.uniform(0.86, 0.95) + buffers)
    rows = (("MemTotal", total), ("MemFree", free), ("MemAvailable", available),
            ("Buffers", buffers), ("Cached", cached), ("SwapCached", 0),
            ("SwapTotal", 8388604), ("SwapFree", 8388604))
    return "".join(f"{k + ':':<15} {v:>8} kB\n" for k, v in rows)


# -------------------------------------------------------------------- CPU ---
@dataclass(frozen=True)
class CpuIdentity:
    family: int
    model: int
    stepping: int
    microcode: str
    cpuid_level: int
    address_sizes: str
    l1d_kb: int  # per core
    l2_kb: int  # per core
    l3_kb_per_core: int


def _cpu(family: int, model: int, stepping: int, microcode: str, level: int, phys: int, virt: int,
         l1d: int, l2: int, l3: int) -> CpuIdentity:
    return CpuIdentity(family, model, stepping, microcode, level,
                       f"{phys} bits physical, {virt} bits virtual", l1d, l2, l3)


_ICELAKE = _cpu(6, 106, 6, "0xd0003e7", 27, 46, 57, 48, 1280, 1536)
_MILAN = _cpu(25, 1, 1, "0xa0011d5", 16, 48, 48, 32, 512, 4096)

# First match wins; patterns run against the marketing name in /proc/cpuinfo.
_AMD_CPUS: tuple[tuple[str, CpuIdentity], ...] = (
    (r"EPYC 9\d\d5", _cpu(26, 2, 1, "0xb002116", 16, 52, 57, 48, 1024, 4096)),
    (r"EPYC 9\d\d4", _cpu(25, 17, 1, "0xa101148", 16, 52, 57, 32, 1024, 4096)),
    (r"EPYC 7\w\w2", _cpu(23, 49, 0, "0x830107c", 16, 43, 48, 32, 512, 4096)),
    (r"Threadripper.* 7\d\d\d", _cpu(25, 24, 1, "0xa108108", 16, 52, 57, 32, 1024, 4096)),
    (r"Threadripper.* 5\d\d\d", _cpu(25, 8, 2, "0xa008209", 16, 48, 48, 32, 512, 4096)),
    (r"Threadripper.* 3\d\d\d", _cpu(23, 49, 0, "0x830107c", 16, 43, 48, 32, 512, 4096)),
)
_XEON = r"(?:Platinum|Gold|Silver|Bronze) \d"
_INTEL_CPUS: tuple[tuple[str, CpuIdentity], ...] = (
    (_XEON + r"5\d\d", _cpu(6, 207, 2, "0x21000230", 32, 46, 57, 48, 2048, 5120)),
    (_XEON + r"4\d\d", _cpu(6, 143, 8, "0x2b0005c0", 32, 46, 57, 48, 2048, 1920)),
    (_XEON + r"3\d\d", _ICELAKE),
    (_XEON + r"2\d\d", _cpu(6, 85, 7, "0x5003605", 22, 46, 48, 32, 1024, 1408)),
    (_XEON + r"1\d\d", _cpu(6, 85, 4, "0x2007006", 22, 46, 48, 32, 1024, 1408)),
)


def is_amd(cpu: dict[str, Any]) -> bool:
    return "AMD" in str(cpu["vendor"]).upper()


def cpu_identity(cpu: dict[str, Any]) -> CpuIdentity:
    """CPUID facts for a persona CPU; unknown names get the vendor's Zen 3 / Ice Lake values."""
    amd = is_amd(cpu)
    for pattern, ident in _AMD_CPUS if amd else _INTEL_CPUS:
        if re.search(pattern, str(cpu["model"])):
            return ident
    return _MILAN if amd else _ICELAKE


# -------------------------------------------------------------- listeners ---
@dataclass(frozen=True)
class Listener:
    ip: str
    port: int
    user: str  # account owning the socket


def tcp_listeners(profile: dict[str, Any]) -> list[Listener]:
    """Every listening TCP socket, shared by ``ss`` and ``/proc/net/tcp``."""
    svc = profile["services"]
    admin = profile["identity"]["admin_user"]
    out: list[Listener] = []
    if svc["ssh"]["enabled"]:
        out.append(Listener("0.0.0.0", int(svc["ssh"]["public_port"]), "root"))
    if profile["os"]["id"] == "ubuntu":
        out.append(Listener("127.0.0.53", 53, "systemd-resolve"))
    for key, user in (("vllm", admin), ("docker", "root"), ("ray", admin), ("jupyter", admin),
                      ("dcgm", "root"), ("ollama", "ollama"), ("mcp", admin)):
        if svc[key]["enabled"]:
            out.append(Listener("0.0.0.0", int(svc[key]["port"]), user))
    if svc["dcgm"]["enabled"] and profile["hardware"]["gpu"]["enabled"]:
        out.append(Listener("127.0.0.1", 5555, "root"))
    if svc["ray"]["enabled"]:
        out.append(Listener("0.0.0.0", 6379, admin))
    return list({lst.port: lst for lst in reversed(out)}.values())[::-1]


def render_ss(profile: dict[str, Any]) -> str:
    lines = [f"{'State':<10} {'Recv-Q':<6} {'Send-Q':<6} {'Local Address:Port':>21}  "
             f"{'Peer Address:Port':<18} Process"]
    for lst in tcp_listeners(profile):
        local = f"{lst.ip}{'%lo' if lst.ip == '127.0.0.53' else ''}:{lst.port}"
        backlog = 128 if lst.user == "root" and lst.ip == "0.0.0.0" else 4096
        lines.append(f"{'LISTEN':<10} {0:<6} {backlog:<6} {local:>21}  {'0.0.0.0:*':<18}".rstrip())
    return "\n".join(lines) + "\n"
