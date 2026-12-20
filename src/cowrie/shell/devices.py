# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The /dev tree of the simulated DGX H100 host: device numbers
# ABOUTME: for ls/stat/file, and the node list scripts/build_h100_fs.py writes.

"""Device nodes of the simulated host.

The filesystem pickle stores a device's type and mode but not its device
number, so ls -l, stat and file look it up here by path.
"""

from __future__ import annotations

import re
import stat
from typing import Any

# Group ids from honeyfs/etc/group.
ROOT, TTY, DISK, KMEM, DIALOUT, VIDEO, RENDER = 0, 5, 6, 15, 20, 44, 109

# (path, kind, major, minor, mode, gid) for character ("c") and block ("b")
# devices, as udev creates them on Ubuntu 22.04 on this hardware.
_NODES: list[tuple[str, str, int, int, int, int]] = [
    ("/dev/autofs", "c", 10, 235, 0o644, ROOT),
    ("/dev/btrfs-control", "c", 10, 234, 0o600, ROOT),
    ("/dev/console", "c", 5, 1, 0o600, ROOT),
    ("/dev/cpu_dma_latency", "c", 10, 61, 0o600, ROOT),
    ("/dev/cuse", "c", 10, 203, 0o600, ROOT),
    ("/dev/ecryptfs", "c", 10, 62, 0o600, ROOT),
    ("/dev/fb0", "c", 29, 0, 0o660, VIDEO),
    ("/dev/full", "c", 1, 7, 0o666, ROOT),
    ("/dev/fuse", "c", 10, 229, 0o666, ROOT),
    ("/dev/hpet", "c", 10, 228, 0o600, ROOT),
    ("/dev/hwrng", "c", 10, 183, 0o600, ROOT),
    ("/dev/ipmi0", "c", 239, 0, 0o600, ROOT),
    ("/dev/kmsg", "c", 1, 11, 0o644, ROOT),
    ("/dev/loop-control", "c", 10, 237, 0o660, DISK),
    ("/dev/mapper/control", "c", 10, 236, 0o600, ROOT),
    ("/dev/mcelog", "c", 10, 227, 0o600, ROOT),
    ("/dev/mem", "c", 1, 1, 0o640, KMEM),
    ("/dev/net/tun", "c", 10, 200, 0o666, ROOT),
    ("/dev/null", "c", 1, 3, 0o666, ROOT),
    ("/dev/port", "c", 1, 4, 0o640, KMEM),
    ("/dev/ppp", "c", 108, 0, 0o660, ROOT),
    ("/dev/psaux", "c", 10, 1, 0o600, ROOT),
    ("/dev/ptmx", "c", 5, 2, 0o666, TTY),
    ("/dev/pts/ptmx", "c", 5, 2, 0o000, ROOT),
    ("/dev/pts/0", "c", 136, 0, 0o620, TTY),
    ("/dev/random", "c", 1, 8, 0o666, ROOT),
    ("/dev/rtc0", "c", 248, 0, 0o600, ROOT),
    ("/dev/snapshot", "c", 10, 231, 0o600, ROOT),
    ("/dev/tty", "c", 5, 0, 0o666, TTY),
    ("/dev/uhid", "c", 10, 239, 0o600, ROOT),
    ("/dev/uinput", "c", 10, 223, 0o600, ROOT),
    ("/dev/urandom", "c", 1, 9, 0o666, ROOT),
    ("/dev/userfaultfd", "c", 10, 126, 0o600, ROOT),
    ("/dev/userio", "c", 10, 240, 0o600, ROOT),
    ("/dev/vcs", "c", 7, 0, 0o660, TTY),
    ("/dev/vcsa", "c", 7, 128, 0o660, TTY),
    ("/dev/vcsu", "c", 7, 64, 0o660, TTY),
    ("/dev/vfio/vfio", "c", 10, 196, 0o666, ROOT),
    ("/dev/vga_arbiter", "c", 10, 63, 0o660, ROOT),
    ("/dev/watchdog", "c", 10, 130, 0o600, ROOT),
    ("/dev/watchdog0", "c", 247, 0, 0o600, ROOT),
    ("/dev/zero", "c", 1, 5, 0o666, ROOT),
    ("/dev/dri/card0", "c", 226, 0, 0o660, VIDEO),
    ("/dev/dri/renderD128", "c", 226, 128, 0o660, RENDER),
    ("/dev/nvidiactl", "c", 195, 255, 0o666, ROOT),
    ("/dev/nvidia-modeset", "c", 195, 254, 0o666, ROOT),
    ("/dev/nvidia-uvm", "c", 508, 0, 0o666, ROOT),
    ("/dev/nvidia-uvm-tools", "c", 508, 1, 0o666, ROOT),
    ("/dev/nvidia-nvswitchctl", "c", 509, 255, 0o666, ROOT),
    ("/dev/nvidia-caps/nvidia-cap1", "c", 511, 1, 0o400, ROOT),
    ("/dev/nvidia-caps/nvidia-cap2", "c", 511, 2, 0o444, ROOT),
    ("/dev/infiniband/rdma_cm", "c", 10, 58, 0o666, ROOT),
    ("/dev/md0", "b", 9, 0, 0o660, DISK),
    ("/dev/md127", "b", 9, 127, 0o660, DISK),
]
_NODES += [(f"/dev/nvidia{i}", "c", 195, i, 0o666, ROOT) for i in range(8)]
_NODES += [(f"/dev/nvidia-nvswitch{i}", "c", 509, i, 0o666, ROOT) for i in range(4)]
_NODES += [(f"/dev/infiniband/uverbs{i}", "c", 231, 192 + i, 0o666, ROOT) for i in range(8)]
_NODES += [(f"/dev/infiniband/umad{i}", "c", 231, i, 0o600, ROOT) for i in range(8)]
_NODES += [(f"/dev/infiniband/issm{i}", "c", 231, 64 + i, 0o600, ROOT) for i in range(8)]
_NODES += [(f"/dev/loop{i}", "b", 7, i, 0o660, DISK) for i in range(8)]
_NODES += [(f"/dev/tty{i}", "c", 4, i, 0o620, TTY) for i in range(64)]
_NODES += [(f"/dev/ttyS{i}", "c", 4, 64 + i, 0o660, DIALOUT) for i in range(32)]
_NODES += [(f"/dev/vcs{i}", "c", 7, i, 0o660, TTY) for i in range(1, 7)]
_NODES += [(f"/dev/vcsa{i}", "c", 7, 128 + i, 0o660, TTY) for i in range(1, 7)]
_NODES += [(f"/dev/vcsu{i}", "c", 7, 64 + i, 0o660, TTY) for i in range(1, 7)]
# Two M.2 boot drives (EFI + RAID1 root) and eight U.2 data drives (RAID0
# /raid), as /proc/mounts and dmesg describe them.
_NODES += [(f"/dev/nvme{i}", "c", 240, i, 0o600, ROOT) for i in range(10)]
_BLOCK_DEVICES: list[tuple[str, int]] = []
_minor = 0
for _drive in range(10):
    _BLOCK_DEVICES.append((f"nvme{_drive}n1", _minor))
    _minor += 1
    if _drive < 2:
        for _part in (1, 2):
            _BLOCK_DEVICES.append((f"nvme{_drive}n1p{_part}", _minor))
            _minor += 1
_NODES += [(f"/dev/{name}", "b", 259, minor, 0o660, DISK) for name, minor in _BLOCK_DEVICES]

# Symbolic links udev and systemd create under /dev.
LINKS: dict[str, str] = {
    "/dev/core": "/proc/kcore",
    "/dev/fd": "/proc/self/fd",
    "/dev/stdin": "/proc/self/fd/0",
    "/dev/stdout": "/proc/self/fd/1",
    "/dev/stderr": "/proc/self/fd/2",
    "/dev/log": "/run/systemd/journal/dev-log",
    "/dev/initctl": "/run/initctl",
    "/dev/rtc": "rtc0",
}

# Directories under /dev and their modes; those not listed are 0755.
DIRECTORIES: dict[str, int] = {
    "/dev/shm": 0o1777,
    "/dev/mqueue": 0o1777,
    "/dev/hugepages": 0o755,
    "/dev/pts": 0o755,
}

DEVICE_NUMBERS: dict[str, tuple[int, int]] = {
    path: (major, minor) for path, _kind, major, minor, _mode, _gid in _NODES
}

# A session's own terminal, which devpts creates per login.
_PTS = re.compile(r"^/dev/pts/(\d+)$")

_NUMBERED = re.compile(r"^(\D+?)(\d+)$")

# Binaries and trees only a GPU host has; hidden on a CPU-only persona.
GPU_ONLY_PATHS: tuple[str, ...] = (
    "/usr/bin/nvidia-smi",
    "/usr/bin/nvidia-persistenced",
    "/usr/bin/nvidia-debugdump",
    "/usr/bin/nvidia-cuda-mps-control",
    "/usr/bin/nvidia-cuda-mps-server",
    "/usr/bin/nvidia-container-cli",
    "/usr/bin/nvidia-container-runtime",
    "/usr/bin/nvidia-ctk",
    "/usr/bin/nv-fabricmanager",
    "/usr/bin/nv-hostengine",
    "/usr/bin/dcgmi",
    "/usr/bin/nvcc",
    "/usr/bin/sinfo",
    "/usr/bin/squeue",
    "/usr/bin/srun",
    "/usr/bin/sbatch",
    "/usr/bin/scontrol",
    "/usr/sbin/ibstat",
    "/usr/bin/ibstat",
    "/usr/local/cuda",
    "/usr/local/cuda-12.4",
    "/usr/share/nvidia",
    "/var/run/nvidia-persistenced",
    "/run/nvidia-persistenced",
    "/proc/driver/nvidia",
    "/etc/slurm",
)


def _hw() -> Any:
    from cowrie.commands import hwprofile

    return hwprofile


def node_visible(path: str) -> bool:
    """Whether the device node at ``path`` exists on the configured persona.

    With no Veneer profile every node of the legacy DGX H100 tree exists. A
    persona exposes /dev/nvidiaN only for its own GPUs, NVSwitch nodes only on
    NVSwitch baseboards, /dev/infiniband only with ConnectX HCAs, and no
    NVIDIA node at all when it has no GPU."""
    hw = _hw()
    if not hw.profile_active():
        return True
    if path.startswith("/dev/nvidia"):
        n = hw.gpu_count()
        if n == 0:
            return False
        name = path[len("/dev/"):]
        if "nvswitch" in name:
            return hw.has_nvswitch()
        match = re.fullmatch(r"nvidia(\d+)", name)
        if match:
            return int(match.group(1)) < n
        return True
    if path.startswith("/dev/infiniband/"):
        count = hw.ib_hca_count()
        if count == 0:
            return False
        match = _NUMBERED.match(path.rsplit("/", 1)[-1])
        if match and match.group(1) in ("uverbs", "umad", "issm"):
            return int(match.group(2)) < count
        return True
    if path in ("/dev/md0", "/dev/md127"):
        return hw.gpu_count() >= 8
    return True


def gpu_only_paths_hidden() -> bool:
    """Whether GPU-only binaries and trees must be hidden."""
    hw = _hw()
    return not hw.gpus()


def nodes() -> list[tuple[str, int, int, int]]:
    """(path, stat mode, uid, gid) of every device node, for the builder."""
    out = []
    for path, kind, _major, _minor, mode, gid in _NODES:
        if not node_visible(path):
            continue
        fmt = stat.S_IFCHR if kind == "c" else stat.S_IFBLK
        out.append((path, fmt | mode, 0, gid))
    return out


def device_number(path: str) -> tuple[int, int] | None:
    """The (major, minor) of the device node at ``path``, if it is one."""
    if path in DEVICE_NUMBERS:
        if not node_visible(path):
            return None
        return DEVICE_NUMBERS[path]
    match = _PTS.match(path)
    if match:
        return 136, int(match.group(1))
    return None


def block_devices() -> list[tuple[str, int, int, int, str | None]]:
    """(name, major, minor, size in 1 KiB blocks, parent disk) of every block
    device with media, in /proc/partitions order. Partitions name their disk;
    whole disks and md arrays have no parent. Empty loop devices are left out,
    as the kernel leaves them out of /proc/partitions."""
    sizes = {
        "nvme0n1": 1875374424,
        "nvme0n1p1": 524288,
        "nvme0n1p2": 1874848768,
    }
    sizes["nvme1n1"], sizes["nvme1n1p1"], sizes["nvme1n1p2"] = (
        sizes["nvme0n1"],
        sizes["nvme0n1p1"],
        sizes["nvme0n1p2"],
    )
    out: list[tuple[str, int, int, int, str | None]] = []
    for name, minor in _BLOCK_DEVICES:
        parent = name.rpartition("p")[0] if re.fullmatch(r"nvme\d+n\d+p\d+", name) else None
        out.append((name, 259, minor, sizes.get(name, 3662109440), parent))
    out.append(("md0", 9, 0, 1874716672, None))
    out.append(("md127", 9, 127, 29296875008, None))
    return [b for b in out if not b[0].startswith("md") or node_visible(f"/dev/{b[0]}")]


def partitions_text() -> str:
    """/proc/partitions for the drives above."""
    lines = ["major minor  #blocks  name", ""]
    for name, major, minor, blocks, _parent in block_devices():
        lines.append(f"{major:4d}  {minor:7d} {blocks:10d} {name}")
    return "\n".join(lines) + "\n"


# The trees the kernel itself creates: (path, seconds after boot). procfs and
# sysfs exist from the first second; sysfs entries for devices and modules
# probed later (GPUs, NVMe, InfiniBand) appear while the machine boots.
_KERNEL_TREES = (("/proc", 1), ("/sys", 1))
_LATE_SYSFS = ("nvidia", "nvme", "mlx5", "ib_", "infiniband", "0000:")

# Trees already dated, by id, with the boot time they were dated for. The
# shared base tree is dated once per process; immutable tuple subtrees share
# a cached boot-stamped tuple so read-only sessions do zero deep copying.
_dated: dict[int, int] = {}
_stamped_tuples: dict[tuple[int, str, int], tuple[Any, ...]] = {}


def _swap_top_child(fs: Any, top_path: str, replacement: Any) -> None:
    """Replace a top-level directory (/dev, /proc, /sys) in fs.fs via shallow
    root COW without touching any other top-level subtree."""
    from cowrie.shell import fs as fsmod

    name = top_path.strip("/")
    root = fs._thaw_node(fs.fs)
    fs.fs = root
    children = root[fsmod.A_CONTENTS]
    for idx, child in enumerate(children):
        if child[fsmod.A_NAME] == name:
            children[idx] = replacement
            return


def _stamp_dev_tuple(node: tuple[Any, ...], boot_int: int) -> tuple[Any, ...]:
    from cowrie.shell import fs as fsmod

    def walk(entry: Any, depth: int) -> tuple[Any, ...]:
        name = str(entry[fsmod.A_NAME])
        late = name.startswith(("nvidia", "infiniband", "nvme", "md"))
        ctime = boot_int + (24 if late else 3) + depth
        contents = entry[fsmod.A_CONTENTS]
        if entry[fsmod.A_TYPE] == fsmod.T_DIR and isinstance(contents, (list, tuple)):
            contents = tuple(walk(c, depth + 1) for c in contents)
        out = list(entry)
        out[fsmod.A_CTIME] = ctime
        out[fsmod.A_CONTENTS] = contents
        return tuple(out)

    out = list(node)
    out[fsmod.A_CTIME] = boot_int + 24
    contents = node[fsmod.A_CONTENTS]
    if isinstance(contents, (list, tuple)):
        out[fsmod.A_CONTENTS] = tuple(walk(c, 0) for c in contents)
    return tuple(out)


def _stamp_kernel_tuple(
    node: tuple[Any, ...], start: int, offset: int
) -> tuple[Any, ...]:
    from cowrie.shell import fs as fsmod

    def walk(entry: Any, when: int, depth: int) -> tuple[Any, ...]:
        name = str(entry[fsmod.A_NAME])
        at = max(when, start + 21) if name.startswith(_LATE_SYSFS) else when
        ctime = at + (1 if depth > 2 else 0)
        contents = entry[fsmod.A_CONTENTS]
        if entry[fsmod.A_TYPE] == fsmod.T_DIR and isinstance(contents, (list, tuple)):
            contents = tuple(walk(c, at, depth + 1) for c in contents)
        out = list(entry)
        out[fsmod.A_CTIME] = ctime
        out[fsmod.A_CONTENTS] = contents
        return tuple(out)

    out = list(node)
    out[fsmod.A_CTIME] = start
    contents = node[fsmod.A_CONTENTS]
    if isinstance(contents, (list, tuple)):
        out[fsmod.A_CONTENTS] = tuple(walk(c, start + offset, 0) for c in contents)
    return tuple(out)


def _cache_stamped(
    orig: tuple[Any, ...], top: str, start: int, builder: Any
) -> tuple[Any, ...]:
    key = (id(orig), top, start)
    cached = _stamped_tuples.get(key)
    if cached is not None:
        return cached
    if len(_stamped_tuples) > 32:
        _stamped_tuples.clear()
    stamped = builder()
    _stamped_tuples[key] = stamped
    return stamped


def hidden_paths() -> list[str]:
    """Filesystem paths that must not exist on the configured persona."""
    hw = _hw()
    if not hw.profile_active():
        return []
    hidden: list[str] = []
    if not hw.gpus():
        hidden.extend(GPU_ONLY_PATHS)
    else:
        if hw.gpu_count() < 4:
            hidden.extend(p for p in GPU_ONLY_PATHS if p.rsplit("/", 1)[-1] in ("sinfo", "squeue", "srun", "sbatch", "scontrol", "slurm"))
        if not hw.has_nvswitch():
            hidden.extend(["/usr/bin/nv-fabricmanager", "/usr/share/nvidia/nvswitch"])
    if not hw.ib_hca_count():
        hidden.extend(["/usr/sbin/ibstat", "/usr/bin/ibstat"])
    return hidden


def prune_persona_tree(fs: Any) -> None:
    """Remove device nodes and GPU-only files the persona does not have from
    a filesystem built for the DGX H100 superset, so ls /dev, ls /usr/bin and
    which agree with lspci and nvidia-smi."""
    from cowrie.shell import fs as fsmod

    hw = _hw()
    if not hw.profile_active():
        return

    def remove(path: str) -> None:
        parent_path, _, name = path.rstrip("/").rpartition("/")
        try:
            parent = fs.getfile(parent_path or "/", follow_symlinks=False)
        except Exception:
            return
        if parent is None or parent[fsmod.A_TYPE] != fsmod.T_DIR:
            return
        contents = parent[fsmod.A_CONTENTS]
        if not any(e[fsmod.A_NAME] == name for e in contents):
            return
        parent_mut = fs._cow_path(parent_path or "/", follow_symlinks=False)
        if parent_mut is None or parent_mut[fsmod.A_TYPE] != fsmod.T_DIR:
            return
        parent_mut[fsmod.A_CONTENTS][:] = [
            e for e in parent_mut[fsmod.A_CONTENTS] if e[fsmod.A_NAME] != name
        ]

    def walk(dir_path: str) -> None:
        try:
            node = fs.getfile(dir_path, follow_symlinks=False)
        except Exception:
            return
        if node is None or node[fsmod.A_TYPE] != fsmod.T_DIR:
            return
        changed = False
        keep = []
        for entry in list(node[fsmod.A_CONTENTS]):
            child = f"{dir_path}/{entry[fsmod.A_NAME]}"
            if entry[fsmod.A_TYPE] == fsmod.T_DIR:
                walk(child)
                refreshed = fs.getfile(child, follow_symlinks=False)
                if refreshed is None:
                    changed = True
                    continue
                if child.startswith(("/dev/nvidia", "/dev/infiniband")) and not refreshed[fsmod.A_CONTENTS]:
                    changed = True
                    continue
                keep.append(refreshed)
            elif node_visible(child):
                keep.append(entry)
            else:
                changed = True
        if changed:
            node_mut = fs._cow_path(dir_path, follow_symlinks=False)
            if node_mut is not None and node_mut[fsmod.A_TYPE] == fsmod.T_DIR:
                node_mut[fsmod.A_CONTENTS][:] = keep

    walk("/dev")
    for path in hidden_paths():
        remove(path)


def stamp_boot_times(fs: Any, boot: float) -> None:
    """Date /dev the way devtmpfs does: udev creates it in the first seconds
    after boot, so its entries carry the boot time, not an install date.
    /proc and /sys are dated the same way (see stamp_kernel_trees)."""
    from cowrie.shell import fs as fsmod

    try:
        prune_persona_tree(fs)
    except Exception:
        pass
    if boot < 946684800:
        # No real start time (a test harness): keep the stored dates.
        return
    stamp_kernel_trees(fs, boot)
    node = fs.getfile("/dev", follow_symlinks=False)
    if node is None or node[fsmod.A_TYPE] != fsmod.T_DIR:
        return
    boot_int = int(boot)
    if isinstance(node, tuple):
        if int(node[fsmod.A_CTIME]) == boot_int + 24:
            return
        stamped = _cache_stamped(
            node, "/dev", boot_int, lambda: _stamp_dev_tuple(node, boot_int)
        )
        _swap_top_child(fs, "/dev", stamped)
        return

    def walk(entries: Any, depth: int) -> None:
        for idx, entry in enumerate(entries):
            if isinstance(entry, tuple):
                entry = _stamp_dev_tuple(entry, boot_int)
                entries[idx] = entry
                continue
            name = str(entry[fsmod.A_NAME])
            # Firmware-backed nodes appear later than the console and ttys.
            late = name.startswith(("nvidia", "infiniband", "nvme", "md"))
            entry[fsmod.A_CTIME] = boot_int + (24 if late else 3) + depth
            if entry[fsmod.A_TYPE] == fsmod.T_DIR:
                if isinstance(entry[fsmod.A_CONTENTS], tuple):
                    entry[fsmod.A_CONTENTS] = list(entry[fsmod.A_CONTENTS])
                walk(entry[fsmod.A_CONTENTS], depth + 1)

    if isinstance(node[fsmod.A_CONTENTS], tuple):
        node[fsmod.A_CONTENTS] = list(node[fsmod.A_CONTENTS])
    walk(node[fsmod.A_CONTENTS], 0)
    node[fsmod.A_CTIME] = boot_int + 24


def stamp_kernel_trees(fs: Any, boot: float) -> None:
    """Date /proc and /sys from the emulated boot. The kernel creates their
    inodes at boot, or as devices are probed and modules loaded in the
    following seconds; dates from the machine the filesystem was captured
    on (or the image build date) give the honeypot away."""
    from cowrie.shell import fs as fsmod

    tree = getattr(fs, "fs", None)
    if tree is None or boot < 946684800:
        return
    start = int(boot)
    if _dated.get(id(tree)) == start:
        return

    def walk(entries: Any, when: int, depth: int) -> None:
        for entry in entries:
            if isinstance(entry, tuple):
                continue
            name = str(entry[fsmod.A_NAME])
            at = when
            if name.startswith(_LATE_SYSFS):
                at = max(when, start + 21)
            entry[fsmod.A_CTIME] = at + (1 if depth > 2 else 0)
            if entry[fsmod.A_TYPE] == fsmod.T_DIR:
                walk(entry[fsmod.A_CONTENTS], at, depth + 1)

    for path, offset in _KERNEL_TREES:
        node = fs.getfile(path, follow_symlinks=False)
        if node is None or node[fsmod.A_TYPE] != fsmod.T_DIR:
            continue
        if isinstance(node, tuple):
            if int(node[fsmod.A_CTIME]) == start:
                continue
            stamped = _cache_stamped(
                node,
                path,
                start,
                lambda n=node, off=offset: _stamp_kernel_tuple(n, start, off),
            )
            _swap_top_child(fs, path, stamped)
            continue
        node[fsmod.A_CTIME] = start
        walk(node[fsmod.A_CONTENTS], start + offset, 0)
    _dated[id(fs.fs)] = start
