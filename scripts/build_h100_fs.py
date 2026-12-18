#!/usr/bin/env python3
"""Build etc/fs.pickle for the 8x NVIDIA H100 GPU server Cowrie profile.

Usage:
    python scripts/build_h100_fs.py

Any custom files or folders placed under `honeyfs/` (for example
`honeyfs/root/my_secret.txt` or `honeyfs/home/mladmin/weights.bin`) are
automatically registered in `etc/fs.pickle` with matching UID/GID ownership,
accurate byte sizes (required for SFTP/SCP downloads), and embedded contents.
"""

from __future__ import annotations

import math
import pickle
import posixpath
import re
import stat
import zlib
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BASE_PICKLE = ROOT / "src" / "cowrie" / "data" / "fs.pickle"
OUT_PICKLE = ROOT / "etc" / "fs.pickle"
HONEYFS = ROOT / "honeyfs"
TXTCMDS = ROOT / "txtcmds"

sys.path.insert(0, str(ROOT / "src"))
from cowrie.core.node_profile import node_admin_user, node_hostname  # noqa: E402
from cowrie.shell import devices  # noqa: E402

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)

T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = range(7)

# Realistic timestamp (2024-10-14 11:30:00 UTC, matching DGX OS 6.2.2 build)
DEFAULT_CTIME = 1728905400

GPUS = [
    ("0000:1b:00.0", "GPU-8c4a19e2-7b11-4d0e-9a52-1f08d3c940a0", 214, 0),
    ("0000:43:00.0", "GPU-3e71b408-19c4-4a83-b120-6c4d9e8211b1", 215, 1),
    ("0000:52:00.0", "GPU-9f02d841-6a23-4f19-83e4-2b7a5c1902c2", 216, 2),
    ("0000:61:00.0", "GPU-5a18c734-8d05-4e62-a791-4d8e0b3723d3", 217, 3),
    ("0000:9d:00.0", "GPU-c264e910-3f48-4b77-9c05-8a1f6d4834e4", 218, 4),
    ("0000:c3:00.0", "GPU-71b9a356-2e17-4c91-b543-9e2c7a5945f5", 219, 5),
    ("0000:d1:00.0", "GPU-d480f267-5c89-4d30-8e16-3f9b1c6056a6", 220, 6),
    ("0000:df:00.0", "GPU-19e5c678-4a32-4f88-9d27-7b0d2e7167b7", 221, 7),
]


def parse_passwd_ugids() -> dict[str, tuple[int, int, str]]:
    """Map username -> (uid, gid, home_dir) from honeyfs/etc/passwd."""
    users: dict[str, tuple[int, int, str]] = {}
    passwd_file = HONEYFS / "etc" / "passwd"
    if not passwd_file.is_file():
        return users
    for line in passwd_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split(":")
        if len(parts) >= 7 and parts[2].isdigit() and parts[3].isdigit():
            users[parts[0]] = (int(parts[2]), int(parts[3]), parts[5])
    return users


def owner_for_vpath(vpath: str, home_owners: dict[str, tuple[int, int]]) -> tuple[int, int]:
    for home_prefix, ugid in home_owners.items():
        if vpath == home_prefix or vpath.startswith(home_prefix + "/"):
            return ugid
    return (0, 0)


def find_child(dir_node: list[Any], name: str) -> list[Any] | None:
    for child in dir_node[A_CONTENTS]:
        if child[A_NAME] == name:
            return child
    return None


def resolve_dir(tree: list[Any], vpath: str, home_owners: dict[str, tuple[int, int]]) -> list[Any]:
    """Walk or create directory nodes for vpath, following T_LINK symlinks."""
    parts = [p for p in vpath.strip("/").split("/") if p]
    curr = tree
    built = ""
    for part in parts:
        built += "/" + part
        child = find_child(curr, part)
        if child is None:
            uid, gid = owner_for_vpath(built, home_owners)
            mode = stat.S_IFDIR | (0o700 if built == "/root" else 0o755)
            child = [part, T_DIR, uid, gid, 4096, mode, DEFAULT_CTIME, [], None, None]
            curr[A_CONTENTS].append(child)
            curr = child
        elif child[A_TYPE] == T_LINK:
            target = "/" + str(child[A_TARGET]).lstrip("/")
            curr = resolve_dir(tree, target, home_owners)
        elif child[A_TYPE] == T_DIR:
            curr = child
        else:
            raise RuntimeError(f"Expected directory at {built}, found type {child[A_TYPE]}")
    return curr


def put_entry(
    tree: list[Any],
    vpath: str,
    entry_type: int,
    uid: int,
    gid: int,
    size: int,
    mode: int,
    contents: Any = b"",
    target: str | None = None,
    home_owners: dict[str, tuple[int, int]] | None = None,
) -> None:
    owners = home_owners or {}
    parent_path, _, name = vpath.rstrip("/").rpartition("/")
    parent = resolve_dir(tree, parent_path or "/", owners)
    existing = find_child(parent, name)
    node = [name, entry_type, uid, gid, size, mode, DEFAULT_CTIME, contents, target, None]
    if existing is not None:
        idx = parent[A_CONTENTS].index(existing)
        parent[A_CONTENTS][idx] = node
    else:
        parent[A_CONTENTS].append(node)


def remove_entry(tree: list[Any], vpath: str, home_owners: dict[str, tuple[int, int]]) -> None:
    parent_path, _, name = vpath.rstrip("/").rpartition("/")
    parent = resolve_dir(tree, parent_path or "/", home_owners)
    existing = find_child(parent, name)
    if existing is not None:
        parent[A_CONTENTS].remove(existing)


def get_node(tree: list[Any], vpath: str) -> list[Any] | None:
    """The entry at vpath, following no symlinks."""
    node = tree
    for part in [p for p in vpath.split("/") if p]:
        if node[A_TYPE] != T_DIR:
            return None
        node = find_child(node, part)
        if node is None:
            return None
    return node


def sysfs_link(tree: list[Any], vpath: str, target: str) -> None:
    """A sysfs symlink at vpath to the absolute path target. sysfs writes
    every link relative to its directory ("../devices/..."), and the link's
    size is the length of that text."""
    relative = posixpath.relpath(target, posixpath.dirname(vpath))
    put_entry(tree, vpath, T_LINK, 0, 0, len(relative), stat.S_IFLNK | 0o777, [], target.lstrip("/"))


def sysfs_dir(tree: list[Any], vpath: str, files: dict[str, str] | None = None) -> list[Any]:
    """A sysfs directory holding the given attribute files (0444 unless the
    attribute is writable on a real kernel, which callers do not need here)."""
    node = resolve_dir(tree, vpath, {})
    for name, value in (files or {}).items():
        raw = value.encode()
        put_entry(tree, f"{vpath}/{name}", T_FILE, 0, 0, 4096, stat.S_IFREG | 0o444, raw)
    return node


def proc_file(tree: list[Any], vpath: str, value: str, mode: int = 0o644) -> None:
    """A /proc file: procfs lists every file as 0 bytes."""
    parent = vpath.rpartition("/")[0]
    node = tree
    built = ""
    for part in [p for p in parent.split("/") if p]:
        built += "/" + part
        child = find_child(node, part)
        if child is None:
            child = [part, T_DIR, 0, 0, 0, stat.S_IFDIR | 0o555, DEFAULT_CTIME, [], None, None]
            node[A_CONTENTS].append(child)
        node = child
    put_entry(tree, vpath, T_FILE, 0, 0, 0, stat.S_IFREG | mode, value.encode())


def main() -> None:
    with BASE_PICKLE.open("rb") as f:
        tree: list[Any] = pickle.load(f)

    # The persona's admin account (scripts/apply_persona.py renames it in
    # honeyfs before this runs).
    admin = node_admin_user()
    users = parse_passwd_ugids()
    home_owners: dict[str, tuple[int, int]] = {
        home: (uid, gid)
        for _uname, (uid, gid, home) in users.items()
        if home.startswith("/home/")
    }

    # 1. Remove default Cowrie/Debian 12 container fingerprint artifacts
    for stale in (
        "/home/phil",
        "/proc/.reset",
        "/var/log/runit",
        "/etc/apt/sources.list.d/debian.sources",
        "/usr/bin/yum",
        "/usr/bin/php",
    ):
        remove_entry(tree, stale, home_owners)

    # Remove Debian Bookworm apt keys & package lists inherited from base pickle
    for dir_vpath, prefix in (
        ("/etc/apt/trusted.gpg.d", "debian-archive-bookworm"),
        ("/var/lib/apt/lists", "deb.debian.org"),
    ):
        dnode = resolve_dir(tree, dir_vpath, home_owners)
        dnode[A_CONTENTS] = [
            c for c in dnode[A_CONTENTS] if not c[A_NAME].startswith(prefix)
        ]

    # Fix /proc/1/exe symlink so PID 1 is systemd instead of container dash
    put_entry(
        tree,
        "/proc/1/exe",
        T_LINK,
        0,
        0,
        20,
        stat.S_IFLNK | 0o777,
        [],
        "/lib/systemd/systemd",
        home_owners,
    )

    # 64 GiB swap file matching SwapTotal: 67108864 kB in /proc/meminfo
    put_entry(
        tree,
        "/swap.img",
        T_FILE,
        0,
        0,
        67108864 * 1024,
        stat.S_IFREG | 0o600,
        b"",
        None,
        home_owners,
    )
    proc_file(
        tree,
        "/proc/swaps",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        "/swap.img                               file\t\t67108864\t0\t\t-2\n",
        mode=0o444,
    )

    # Populate realistic bare-metal NVIDIA DGX H100 sysfs DMI, NVMe block devices, and systemd cgroup
    for dmi_name, dmi_val in (
        ("sys_vendor", "NVIDIA\n"),
        ("product_name", "DGXH100\n"),
        ("product_version", "920-24287-2530-000\n"),
        ("bios_vendor", "American Megatrends International, LLC.\n"),
        ("bios_version", "01.02.07\n"),
        ("board_vendor", "NVIDIA\n"),
        ("board_name", "DGXH100\n"),
    ):
        raw_dmi = dmi_val.encode("utf-8")
        put_entry(
            tree,
            f"/sys/class/dmi/id/{dmi_name}",
            T_FILE,
            0,
            0,
            len(raw_dmi),
            stat.S_IFREG | 0o444,
            raw_dmi,
            None,
            home_owners,
        )
    # Populate /sys/bus/pci/devices/<bus_id>/{vendor,device,class,subsystem_device} for all 8 H100s
    for bus_id, _uuid, _irq, _minor in GPUS:
        pci_base = f"/sys/bus/pci/devices/{bus_id}"
        for fname, val in (
            ("vendor", b"0x10de\n"),
            ("device", b"0x2330\n"),
            ("class", b"0x030200\n"),
            ("subsystem_vendor", b"0x10de\n"),
            ("subsystem_device", b"0x1641\n"),
        ):
            put_entry(
                tree,
                f"{pci_base}/{fname}",
                T_FILE,
                0,
                0,
                len(val),
                stat.S_IFREG | 0o444,
                val,
                None,
                home_owners,
            )
    put_entry(
        tree,
        "/proc/1/cgroup",
        T_FILE,
        0,
        0,
        15,
        stat.S_IFREG | 0o444,
        b"0::/init.scope\n",
        None,
        home_owners,
    )
    for self_file, self_raw in (
        ("/proc/self/stat", b"1204 (bash) S 1 1204 1204 34816 1204 4194304 128 0 0 0 1 0 0 0 20 0 1 0 33148200 9420800 412 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"),
        ("/proc/self/status", b"Name:\tbash\nState:\tS (sleeping)\nPid:\t1204\nPPid:\t1\nNSpid:\t1204\n"),
    ):
        put_entry(
            tree,
            self_file,
            T_FILE,
            0,
            0,
            len(self_raw),
            stat.S_IFREG | 0o444,
            self_raw,
            None,
            home_owners,
        )

    # Populate realistic Ubuntu 22.04 kernel /boot and /lib/modules entries
    for boot_path, boot_size in (
        ("/boot/vmlinuz-5.15.0-122-generic", 11842912),
        ("/boot/initrd.img-5.15.0-122-generic", 68419200),
        ("/boot/System.map-5.15.0-122-generic", 6412800),
        ("/boot/config-5.15.0-122-generic", 264192),
        ("/lib/modules/5.15.0-122-generic/modules.dep", 481200),
    ):
        put_entry(
            tree,
            boot_path,
            T_FILE,
            0,
            0,
            boot_size,
            stat.S_IFREG | 0o644,
            b"",
            None,
            home_owners,
        )

    # 2. Ensure realistic server directories exist
    for d in [
        "/root",
        f"/home/{admin}",
        "/home/ubuntu",
        "/home/nvidia",
        "/raid",
        "/raid/models",
        "/raid/checkpoints",
        "/raid/training",
        "/mnt/datasets",
        "/opt/conda/bin",
        "/usr/local/cuda-12.4/bin",
        "/usr/local/cuda-12.4/lib64",
        "/usr/local/cuda-12.4/include",
        "/usr/share/nvidia/nvswitch",
        "/var/run/nvidia-persistenced",
    ]:
        resolve_dir(tree, d, home_owners)

    # 3. Create /usr/local/cuda -> /usr/local/cuda-12.4 symlink
    put_entry(
        tree,
        "/usr/local/cuda",
        T_LINK,
        0,
        0,
        20,
        stat.S_IFLNK | 0o777,
        [],
        "/usr/local/cuda-12.4",
        home_owners,
    )

    # 4. Rebuild /dev as udev populates it on this hardware. The base pickle's
    # /dev came from a container: device nodes stored as plain files and
    # stdin/stdout/fd links into a dead process's /proc entry.
    dev = resolve_dir(tree, "/dev", home_owners)
    dev[A_CONTENTS] = []
    dev[A_SIZE] = 4560
    for dir_path, dir_mode in devices.DIRECTORIES.items():
        put_entry(tree, dir_path, T_DIR, 0, 0, 40, stat.S_IFDIR | dir_mode, [], None, home_owners)
    for dev_path, dev_mode, dev_uid, dev_gid in devices.nodes():
        parent_path = dev_path.rpartition("/")[0]
        if parent_path != "/dev" and find_child(dev, parent_path.split("/")[2]) is None:
            put_entry(
                tree, parent_path, T_DIR, 0, 0, 60, stat.S_IFDIR | 0o755, [], None, home_owners
            )
        put_entry(
            tree,
            dev_path,
            T_CHR if stat.S_ISCHR(dev_mode) else T_BLK,
            dev_uid,
            dev_gid,
            0,
            dev_mode,
            b"",
            None,
            home_owners,
        )
    for link_path, link_target in devices.LINKS.items():
        put_entry(
            tree,
            link_path,
            T_LINK,
            0,
            0,
            len(link_target),
            stat.S_IFLNK | 0o777,
            [],
            link_target,
            home_owners,
        )
    # tmpfs reports a directory's size as 40 bytes plus 20 per entry.
    for child in dev[A_CONTENTS]:
        if child[A_TYPE] == T_DIR:
            child[A_SIZE] = 40 + 20 * len(child[A_CONTENTS])

    # 5. Embed /proc/driver/nvidia/gpus/<bus_id>/information directly in pickle
    for bus_id, uuid, irq, minor in GPUS:
        info_bytes = (
            f"Model: \t\t NVIDIA H100 80GB HBM3\n"
            f"IRQ:   \t\t {irq}\n"
            f"GPU UUID: \t {uuid}\n"
            f"Video BIOS: \t 96.00.89.00.01\n"
            f"Bus Type: \t PCIe\n"
            f"DMA Size: \t 52 bits\n"
            f"DMA Mask: \t 0xfffffffffffff\n"
            f"Bus Location: \t {bus_id}\n"
            f"Device Minor: \t {minor}\n"
            f"GPU Excluded: \t No\n"
        ).encode("utf-8")
        put_entry(
            tree,
            f"/proc/driver/nvidia/gpus/{bus_id}/information",
            T_FILE,
            0,
            0,
            len(info_bytes),
            stat.S_IFREG | 0o444,
            info_bytes,
            None,
            home_owners,
        )

    # 6. Register GPU, CUDA, Conda, and txtcmds binaries as executables in VFS
    extra_bins = [
        ("/usr/bin/nvidia-smi", 914832),
        ("/usr/bin/nvidia-persistenced", 51408),
        ("/usr/bin/nv-fabricmanager", 2418560),
        ("/usr/bin/nv-hostengine", 389120),
        ("/usr/bin/dcgmi", 742800),
        ("/usr/bin/nvcc", 712480),
        ("/usr/local/cuda-12.4/bin/nvcc", 712480),
        ("/usr/bin/python3", 5912808),
        ("/opt/conda/bin/python3", 18412032),
        ("/opt/conda/bin/python", 18412032),
        ("/usr/bin/docker", 48120320),
        ("/usr/bin/dockerd", 79240192),
        ("/usr/bin/containerd", 54120960),
        ("/usr/bin/ip", 648912),
        ("/usr/bin/systemctl", 1042816),
        ("/usr/bin/ss", 218496),
        ("/usr/bin/pip", 12480),
        ("/usr/bin/pip3", 12480),
        ("/opt/conda/bin/pip", 12480),
        ("/opt/conda/bin/pip3", 12480),
        ("/usr/sbin/ibstat", 84120),
        ("/usr/bin/ibstat", 84120),
        ("/usr/bin/sinfo", 194200),
        ("/usr/bin/squeue", 204800),
        ("/usr/bin/getconf", 51480),
        ("/usr/bin/setsid", 35120),
        ("/usr/bin/readlink", 47200),
        ("/usr/bin/realpath", 51200),
        ("/usr/bin/dirname", 35120),
        ("/usr/bin/basename", 35120),
        ("/usr/bin/od", 71800),
        ("/usr/bin/md5sum", 47200),
        ("/usr/bin/sha1sum", 47200),
        ("/usr/bin/sha256sum", 51200),
        ("/usr/sbin/lsmod", 28400),
        ("/usr/bin/lsb_release", 11420),
        ("/usr/bin/hostnamectl", 68400),
        ("/usr/sbin/dmidecode", 112400),
        ("/usr/bin/systemd-detect-virt", 35120),
        ("/usr/bin/stat", 84120),
        ("/usr/sbin/sysctl", 41200),
        ("/usr/bin/pgrep", 35120),
        ("/usr/bin/pkill", 35120),
        ("/usr/bin/killall", 35120),
        ("/usr/bin/timeout", 43200),
        ("/usr/bin/dpkg", 312400),
        ("/usr/bin/dpkg-query", 164200),
        ("/usr/bin/lsof", 172400),
        ("/usr/bin/file", 31200),
        ("/usr/bin/gzip", 98400),
        ("/usr/bin/gunzip", 2400),
        ("/usr/bin/zcat", 2400),
        ("/usr/bin/xargs", 71200),
        ("/usr/sbin/cron", 52496),
    ]
    for bin_path, fake_size in extra_bins:
        put_entry(
            tree,
            bin_path,
            T_FILE,
            0,
            0,
            fake_size,
            stat.S_IFREG | 0o755,
            b"",
            None,
            home_owners,
        )

    # 6a. Cron spool directories and setgid crontab binary (Ubuntu 22.04 cron 3.0pl1)
    crontab_gid = 104
    group_file = HONEYFS / "etc" / "group"
    if group_file.is_file():
        for line in group_file.read_text(encoding="utf-8").splitlines():
            gparts = line.strip().split(":")
            if len(gparts) >= 3 and gparts[0] == "crontab" and gparts[2].isdigit():
                crontab_gid = int(gparts[2])
                break
    put_entry(
        tree,
        "/usr/bin/crontab",
        T_FILE,
        0,
        crontab_gid,
        43952,
        stat.S_IFREG | 0o2755,
        b"",
        None,
        home_owners,
    )
    put_entry(
        tree,
        "/var/spool/cron",
        T_DIR,
        0,
        0,
        4096,
        stat.S_IFDIR | 0o755,
        [],
        None,
        home_owners,
    )
    put_entry(
        tree,
        "/var/spool/cron/crontabs",
        T_DIR,
        0,
        crontab_gid,
        4096,
        stat.S_IFDIR | 0o1730,
        [],
        None,
        home_owners,
    )

    if TXTCMDS.is_dir():
        for cmd_file in sorted(TXTCMDS.rglob("*")):
            if cmd_file.is_file():
                rel = "/" + cmd_file.relative_to(TXTCMDS).as_posix()
                parent_p, _, cname = rel.rpartition("/")
                parent_node = resolve_dir(tree, parent_p or "/", home_owners)
                if find_child(parent_node, cname) is None:
                    put_entry(
                        tree,
                        rel,
                        T_FILE,
                        0,
                        0,
                        68416,
                        stat.S_IFREG | 0o755,
                        b"",
                        None,
                        home_owners,
                    )

    # 6b. Populate realistic 70B Llama-3.1 SafeTensors model shards (metadata ~4.9 GB each, valid header stub)
    import json as _json
    import struct as _struct

    shard_header = _json.dumps(
        {
            "__metadata__": {"format": "pt"},
            "model.layers.0.self_attn.q_proj.weight": {
                "dtype": "BF16",
                "shape": [8192, 8192],
                "data_offsets": [0, 134217728],
            },
        }
    ).encode("utf-8")
    stub_bytes = _struct.pack("<Q", len(shard_header)) + shard_header
    weight_map: dict[str, str] = {}
    for idx in range(1, 31):
        fname = f"model-{idx:05d}-of-00030.safetensors"
        put_entry(
            tree,
            f"/raid/models/Llama-3.1-70B-Instruct/{fname}",
            T_FILE,
            1000,
            1000,
            4921483264 if idx < 30 else 3842109440,
            stat.S_IFREG | 0o644,
            stub_bytes,
            None,
            home_owners,
        )
        weight_map[f"model.layers.{idx - 1}.self_attn.q_proj.weight"] = fname
    index_bytes = (
        _json.dumps(
            {
                "metadata": {"total_size": 141105643520},
                "weight_map": weight_map,
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")
    put_entry(
        tree,
        "/raid/models/Llama-3.1-70B-Instruct/model.safetensors.index.json",
        T_FILE,
        1000,
        1000,
        len(index_bytes),
        stat.S_IFREG | 0o644,
        index_bytes,
        None,
        home_owners,
    )

    # 7. Sync ALL files & directories from honeyfs/ into fs.pickle
    synced_files = 0
    for item in sorted(HONEYFS.rglob("*")):
        rel_vpath = "/" + item.relative_to(HONEYFS).as_posix()
        if item.is_dir():
            resolve_dir(tree, rel_vpath, home_owners)
        elif item.is_file():
            raw = item.read_bytes()
            # Normalize CRLF -> LF for text files edited on Windows so Linux
            # tools inside the honeypot see authentic Unix line endings.
            if b"\x00" not in raw:
                raw = raw.replace(b"\r\n", b"\n")
            uid, gid = owner_for_vpath(rel_vpath, home_owners)
            if item.name == "shadow":
                uid, gid = 0, 42
                fmode = stat.S_IFREG | 0o640
            elif item.name.endswith(".sh") or "/bin/" in rel_vpath:
                fmode = stat.S_IFREG | 0o755
            elif item.name in (
                ".bash_history",
                ".env",
                "credentials",
                "token",
                "authorized_keys",
                "wg-wan0.conf",
            ) or (item.name == "config" and "/.ssh/" in rel_vpath):
                fmode = stat.S_IFREG | 0o600
            elif item.name == "auth.log":
                fmode = stat.S_IFREG | 0o640
            elif rel_vpath.startswith("/proc/"):
                fmode = stat.S_IFREG | 0o444
            else:
                fmode = stat.S_IFREG | 0o644
            put_entry(
                tree,
                rel_vpath,
                T_FILE,
                uid,
                gid,
                len(raw),
                fmode,
                raw,
                None,
                home_owners,
            )
            synced_files += 1

    # 8. Make /proc and /sys look like a bare-metal kernel rather than a
    # container. procfs lists every regular file as 0 bytes (the honeyfs copies
    # above carry their real length). The base pickle came from
    # Docker, which masks /proc/kcore, keys, timer_list and interrupts with
    # /dev/null bind mounts and /proc/acpi and /sys/firmware with empty tmpfs.
    proc = resolve_dir(tree, "/proc", home_owners)
    for masked in ("interrupts", "keys", "timer_list"):
        put_entry(tree, f"/proc/{masked}", T_FILE, 0, 0, 0, stat.S_IFREG | 0o444, b"", None, home_owners)
    put_entry(
        tree, "/proc/kcore", T_FILE, 0, 0, 140737471594496, stat.S_IFREG | 0o400, b"", None, home_owners
    )
    stack = [proc]
    while stack:
        node = stack.pop()
        for child in node[A_CONTENTS]:
            if child[A_TYPE] == T_DIR:
                stack.append(child)
            elif child[A_TYPE] == T_FILE and child[A_NAME] != "kcore":
                child[A_SIZE] = 0
    for tmpfs_dir, subdirs in (
        ("/proc/acpi", ("button",)),
        ("/sys/firmware", ("acpi", "dmi", "efi", "memmap")),
    ):
        node = resolve_dir(tree, tmpfs_dir, home_owners)
        node[A_MODE] = stat.S_IFDIR | (0o555 if tmpfs_dir.startswith("/proc") else 0o755)
        node[A_SIZE] = 0
        for sub in subdirs:
            put_entry(
                tree,
                f"{tmpfs_dir}/{sub}",
                T_DIR,
                0,
                0,
                0,
                node[A_MODE],
                [],
                None,
                home_owners,
            )
    put_entry(tree, "/proc/acpi/wakeup", T_FILE, 0, 0, 0, stat.S_IFREG | 0o644, b"", None, home_owners)

    # /proc/self is /proc/969, the process the base pickle was captured from.
    # Its root, cwd and exe links were captured empty.
    for name, target in (("root", ""), ("cwd", "root"), ("exe", "usr/bin/bash")):
        put_entry(
            tree, f"/proc/969/{name}", T_LINK, 0, 0, len("/" + target), stat.S_IFLNK | 0o777, [], target
        )

    build_proc_sys(tree)
    scrub_sysfs(tree)

    OUT_PICKLE.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PICKLE.open("wb") as f:
        pickle.dump(tree, f, protocol=pickle.HIGHEST_PROTOCOL)

    print(f"Built {OUT_PICKLE} ({synced_files} honeyfs files embedded and indexed).")


def _mem_total_kib() -> int:
    meminfo = HONEYFS / "proc" / "meminfo"
    if meminfo.is_file():
        match = re.search(rb"^MemTotal:\s+(\d+) kB", meminfo.read_bytes(), re.M)
        if match:
            return int(match.group(1))
    return 2113929216


def build_proc_sys(tree: list[Any]) -> None:
    """9. /proc/sys as Ubuntu 22.04 (5.15) sets it on this machine. The base
    pickle's directories were empty, and probes read kernel/hostname (to
    compare with `hostname`) and net/core/somaxconn. hostname, osrelease,
    version, random/uuid and random/boot_id are generated per read by the
    shell; the values written here stand in when nothing generates them."""
    mem_kib = _mem_total_kib()
    threads_max = mem_kib // 4 // 32
    boot_seed = zlib.crc32(node_hostname().encode())
    values: list[tuple[str, str, int]] = [
        ("kernel/hostname", node_hostname(), 0o644),
        ("kernel/domainname", "(none)", 0o644),
        ("kernel/ostype", "Linux", 0o444),
        ("kernel/osrelease", "5.15.0-122-generic", 0o444),
        ("kernel/version", "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024", 0o444),
        ("kernel/pid_max", "4194304", 0o644),
        ("kernel/threads-max", str(threads_max), 0o644),
        ("kernel/ngroups_max", "65536", 0o444),
        ("kernel/randomize_va_space", "2", 0o644),
        ("kernel/kptr_restrict", "1", 0o644),
        ("kernel/dmesg_restrict", "1", 0o644),
        ("kernel/perf_event_paranoid", "4", 0o644),
        ("kernel/unprivileged_bpf_disabled", "2", 0o644),
        ("kernel/sysrq", "176", 0o644),
        ("kernel/panic", "0", 0o644),
        ("kernel/printk", "4\t4\t1\t7", 0o644),
        # The NVIDIA driver taints the kernel: proprietary (P) and out of tree (O).
        ("kernel/tainted", "4097", 0o644),
        ("kernel/core_pattern", "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", 0o644),
        ("kernel/shmmax", "18446744073692774399", 0o644),
        ("kernel/shmall", "18446744073692774399", 0o644),
        ("kernel/msgmax", "8192", 0o644),
        ("kernel/nmi_watchdog", "1", 0o644),
        ("kernel/watchdog", "1", 0o644),
        ("kernel/numa_balancing", "1", 0o644),
        ("kernel/sched_autogroup_enabled", "1", 0o644),
        ("kernel/hung_task_timeout_secs", "120", 0o644),
        ("kernel/yama/ptrace_scope", "1", 0o644),
        ("kernel/random/boot_id", "%08x-%04x-4%03x-a%03x-%012x" % (boot_seed, boot_seed & 0xFFFF, boot_seed & 0xFFF, (boot_seed >> 4) & 0xFFF, boot_seed * 7919 & 0xFFFFFFFFFFFF), 0o444),
        ("kernel/random/uuid", "6f1c2d4e-8a3b-4c5d-9e7f-0a1b2c3d4e5f", 0o444),
        ("kernel/random/entropy_avail", "256", 0o444),
        ("kernel/random/poolsize", "256", 0o444),
        ("net/core/somaxconn", "4096", 0o644),
        ("net/core/netdev_max_backlog", "1000", 0o644),
        ("net/core/rmem_max", "212992", 0o644),
        ("net/core/wmem_max", "212992", 0o644),
        ("net/core/rmem_default", "212992", 0o644),
        ("net/core/wmem_default", "212992", 0o644),
        # Docker turns forwarding on.
        ("net/ipv4/ip_forward", "1", 0o644),
        ("net/ipv4/tcp_syncookies", "1", 0o644),
        ("net/ipv4/ip_local_port_range", "32768\t60999", 0o644),
        ("net/ipv4/tcp_congestion_control", "cubic", 0o644),
        ("net/ipv4/tcp_available_congestion_control", "reno cubic", 0o444),
        ("net/ipv4/tcp_keepalive_time", "7200", 0o644),
        ("net/ipv4/icmp_echo_ignore_all", "0", 0o644),
        ("net/ipv4/conf/all/rp_filter", "2", 0o644),
        ("net/ipv4/conf/default/rp_filter", "2", 0o644),
        ("net/ipv6/conf/all/disable_ipv6", "0", 0o644),
        ("vm/swappiness", "60", 0o644),
        ("vm/overcommit_memory", "0", 0o644),
        ("vm/overcommit_ratio", "50", 0o644),
        ("vm/max_map_count", "65530", 0o644),
        ("vm/nr_hugepages", "0", 0o644),
        ("vm/dirty_ratio", "20", 0o644),
        ("vm/dirty_background_ratio", "10", 0o644),
        ("vm/min_free_kbytes", str(min(262144, int(math.sqrt(mem_kib * 16)))), 0o644),
        ("vm/drop_caches", "0", 0o200),
        ("fs/file-max", "9223372036854775807", 0o644),
        ("fs/file-nr", "13344\t0\t9223372036854775807", 0o444),
        ("fs/nr_open", "1048576", 0o644),
        ("fs/inotify/max_user_watches", "1048576", 0o644),
        ("fs/inotify/max_user_instances", "128", 0o644),
        ("fs/protected_symlinks", "1", 0o600),
        ("fs/protected_hardlinks", "1", 0o600),
        ("fs/protected_regular", "2", 0o600),
        ("fs/protected_fifos", "1", 0o600),
        ("fs/suid_dumpable", "2", 0o644),
        ("user/max_user_namespaces", str(threads_max // 2), 0o644),
    ]
    for rel, value, mode in values:
        proc_file(tree, f"/proc/sys/{rel}", value + "\n", mode)


# Names in the base pickle's /sys that come from the Docker Desktop VM it was
# captured in, not from an Ubuntu server: virtio and QEMU devices, Hyper-V
# and VM-only modules, the 9p/virtiofs shares, Docker Desktop's own
# filesystems, ram and nbd block devices, and the container's eth0 next to
# tunnel devices that only exist while their modules are loaded.
_VM_SYSFS = re.compile(
    r"^(virtio.*|vd[a-z]+\d*|QEMU\d+:\d+|hv_\w+|\w*haltpoll|virtiofs|9p|erofs|vmw_\w+|vmxnet3"
    r"|vhost\w*|grpcfuse|fakeowner|selfowner|shiftfs|rosetta|page_reporting|ram\d+|nbd\d*|brd"
    r"|eth0|erspan0|gre0|gretap0|ip6_vti0|ip6gre0|ip6tnl0|ip_vti0|sit0|tunl0|bonding_masters"
    r"|sit|ipip|ip_gre|ip6_gre|ip6_tunnel)$"
)

# PCI placement of the NVMe controllers (root port, endpoint): the two M.2
# boot drives on the first root complex, the U.2 data drives behind the
# PCIe switches beside the GPUs.
_NVME_PCI = [("0000:00:01.1", "0000:01:00.0"), ("0000:00:01.2", "0000:02:00.0")] + [
    (f"0000:00:{3 + k // 4:02x}.{k % 4 + 1}", f"0000:{bus:02x}:00.0")
    for k, bus in enumerate((0x1D, 0x45, 0x54, 0x63, 0x9F, 0xC5, 0xD3, 0xE1))
]
_GPU_PORTS = [f"0000:00:{0x10 + i:02x}.0" for i in range(8)]
_NICS = {
    # name: (root port, endpoint, ifindex, type, mtu, address, operstate)
    "enp8s0f0np0": ("0000:00:01.3", "0000:08:00.0", 2, 1, 1500, "b8:ce:f6:4a:91:08", "up"),
    "ibp25s0": (
        "0000:00:01.4",
        "0000:19:00.0",
        3,
        32,
        4092,
        "00:00:09:49:fe:80:00:00:00:00:00:00:b8:ce:f6:03:00:4a:91:10",
        "up",
    ),
}


def _vm_subtree(node: list[Any]) -> bool:
    if _VM_SYSFS.match(str(node[A_NAME])) or (
        node[A_TYPE] == T_LINK and "virtio" in str(node[A_TARGET])
    ):
        return True
    return node[A_TYPE] == T_DIR and any(_vm_subtree(c) for c in node[A_CONTENTS])


def _remove_where(node: list[Any], path: str, doomed: Any, removed: list[str]) -> None:
    keep = []
    for child in node[A_CONTENTS]:
        child_path = f"{path}/{child[A_NAME]}"
        if doomed(child, child_path):
            removed.append(child_path)
            continue
        keep.append(child)
        if child[A_TYPE] == T_DIR:
            _remove_where(child, child_path, doomed, removed)
    node[A_CONTENTS] = keep


def build_cpu_sysfs(tree: list[Any]) -> None:
    """/sys/devices/system/cpu and node for the CPUs /proc/cpuinfo lists (two
    56-core sockets with two threads per core), instead of the build VM's
    three."""
    cpuinfo = HONEYFS / "proc" / "cpuinfo"
    cpus = len(re.findall(rb"^processor\s*:", cpuinfo.read_bytes(), re.M)) if cpuinfo.is_file() else 224
    sockets = 2
    per_socket = max(1, cpus // sockets // 2)
    cores = per_socket * sockets
    base = "/sys/devices/system/cpu"
    top = resolve_dir(tree, base, {})
    top[A_CONTENTS] = [c for c in top[A_CONTENTS] if not re.fullmatch(r"cpu\d+", str(c[A_NAME]))]
    last = f"0-{cpus - 1}"
    for name, value in (("online", last), ("possible", last), ("present", last), ("offline", ""),
                        ("kernel_max", "8191")):
        put_entry(tree, f"{base}/{name}", T_FILE, 0, 0, 4096, stat.S_IFREG | 0o444, f"{value}\n".encode())

    def span(lo: int, hi: int) -> str:
        return f"{lo}-{hi - 1}"

    node_cpus: dict[int, list[str]] = {s: [] for s in range(sockets)}
    for cpu in range(cpus):
        core = cpu % cores
        package = core // per_socket
        sibling = cpu + cores if cpu < cores else cpu - cores
        siblings = f"{min(cpu, sibling)},{max(cpu, sibling)}"
        files = {
            "online": "1\n",
            "uevent": "DRIVER=processor\nMODALIAS=cpu:type:x86,ven0000fam0006mod008F:feature:\n",
        }
        if cpu == 0:
            files.pop("online")
        sysfs_dir(tree, f"{base}/cpu{cpu}", files)
        sysfs_dir(tree, f"{base}/cpu{cpu}/cache")
        sysfs_dir(tree, f"{base}/cpu{cpu}/hotplug")
        sysfs_dir(
            tree,
            f"{base}/cpu{cpu}/topology",
            {
                "physical_package_id": f"{package}\n",
                "die_id": "0\n",
                "core_id": f"{core % per_socket}\n",
                "thread_siblings_list": f"{siblings}\n",
                "core_cpus_list": f"{siblings}\n",
                "package_cpus_list": f"{span(package * per_socket, (package + 1) * per_socket)},"
                f"{span(cores + package * per_socket, cores + (package + 1) * per_socket)}\n",
            },
        )
    for s in range(sockets):
        cpulist = f"{span(s * per_socket, (s + 1) * per_socket)},{span(cores + s * per_socket, cores + (s + 1) * per_socket)}"
        sysfs_dir(tree, f"/sys/devices/system/node/node{s}", {"cpulist": f"{cpulist}\n"})
        for cpu in list(range(s * per_socket, (s + 1) * per_socket)) + list(
            range(cores + s * per_socket, cores + (s + 1) * per_socket)
        ):
            sysfs_link(tree, f"/sys/devices/system/node/node{s}/cpu{cpu}", f"{base}/cpu{cpu}")
    nodes = f"0-{sockets - 1}"
    sysfs_dir(tree, "/sys/devices/system/node", {"online": f"{nodes}\n", "possible": f"{nodes}\n",
                                                 "has_cpu": f"{nodes}\n", "has_memory": f"{nodes}\n",
                                                 "has_normal_memory": f"{nodes}\n"})


def scrub_sysfs(tree: list[Any]) -> None:
    """10. Make /sys an Ubuntu 22.04 DGX H100's rather than the build VM's."""
    sys_node = get_node(tree, "/sys")
    if sys_node is None:
        return
    removed: list[str] = []
    pci_root = "/sys/devices/pci0000:00"

    def vm_entry(node: list[Any], path: str) -> bool:
        if _VM_SYSFS.match(str(node[A_NAME])):
            return True
        # Writeback devices of the ram (major 1), nbd (43) and virtio (254) disks.
        if path.startswith("/sys/devices/virtual/bdi/") and re.match(r"^(1|43|254):\d+$", str(node[A_NAME])):
            return True
        # Whole PCI functions of the virtual hardware (virtio disks and NIC).
        return path.startswith(pci_root + "/") and path.count("/") == 4 and _vm_subtree(node)

    _remove_where(sys_node, "/sys", vm_entry, removed)

    # Links into anything removed would dangle.
    gone = tuple(p.lstrip("/") for p in removed)

    def dangling(node: list[Any], _path: str) -> bool:
        if node[A_TYPE] != T_LINK:
            return False
        target = str(node[A_TARGET] or "").lstrip("/")
        return any(target == g or target.startswith(g + "/") for g in gone)

    _remove_where(sys_node, "/sys", dangling, removed)

    # The root filesystem is ext4 on md0 and /raid xfs on md127.
    ext4 = get_node(tree, "/sys/fs/ext4")
    if ext4 is not None:
        ext4[A_CONTENTS] = [c for c in ext4[A_CONTENTS] if c[A_NAME] != "vda1"]
    for fs_dir in ("/sys/fs/ext4/md0", "/sys/fs/xfs/md127"):
        sysfs_dir(tree, fs_dir)

    # Block devices, consistent with /dev and /proc/partitions.
    for d in ("/sys/block", "/sys/class/block", "/sys/dev/block"):
        node = resolve_dir(tree, d, {})
        node[A_CONTENTS] = []
    disk_paths: dict[str, str] = {}
    for i, (port, endpoint) in enumerate(_NVME_PCI):
        ctrl = f"{pci_root}/{port}/{endpoint}"
        sysfs_dir(tree, ctrl, {"vendor": "0x144d\n", "device": "0xa80a\n", "class": "0x010802\n"})
        sysfs_link(tree, f"/sys/bus/pci/devices/{endpoint}", ctrl)
        disk_paths[f"nvme{i}n1"] = f"{ctrl}/nvme/nvme{i}/nvme{i}n1"
        sysfs_link(tree, f"/sys/class/nvme/nvme{i}", f"{ctrl}/nvme/nvme{i}")
    for i in range(8):
        disk_paths[f"loop{i}"] = f"/sys/devices/virtual/block/loop{i}"
    disk_paths["md0"] = "/sys/devices/virtual/block/md0"
    disk_paths["md127"] = "/sys/devices/virtual/block/md127"
    entries = [(f"loop{i}", 7, i, 0, None) for i in range(8)] + devices.block_devices()
    for name, major, minor, kib, parent in entries:
        path = f"{disk_paths[parent]}/{name}" if parent else disk_paths[name]
        files = {
            "dev": f"{major}:{minor}\n",
            "size": f"{kib * 2}\n",
            "ro": "0\n",
            "uevent": f"MAJOR={major}\nMINOR={minor}\nDEVNAME={name}\n"
            f"DEVTYPE={'partition' if parent else 'disk'}\n",
        }
        if parent:
            files["partition"] = f"{name.rpartition('p')[2]}\n"
        else:
            files["removable"] = "0\n"
            sysfs_link(tree, f"/sys/block/{name}", path)
        sysfs_dir(tree, path, files)
        sysfs_link(tree, f"/sys/class/block/{name}", path)
        sysfs_link(tree, f"/sys/dev/block/{major}:{minor}", path)

    # The GPUs were listed as plain directories in /sys/bus/pci/devices;
    # there every entry is a link into /sys/devices.
    pci_devices = resolve_dir(tree, "/sys/bus/pci/devices", {})
    for (bus_id, _uuid, _irq, _minor), port in zip(GPUS, _GPU_PORTS):
        gpu = find_child(pci_devices, bus_id)
        if gpu is None or gpu[A_TYPE] != T_DIR:
            continue
        pci_devices[A_CONTENTS].remove(gpu)
        port_dir = resolve_dir(tree, f"{pci_root}/{port}", {})
        port_dir[A_CONTENTS] = [c for c in port_dir[A_CONTENTS] if c[A_NAME] != bus_id] + [gpu]
        sysfs_link(tree, f"/sys/bus/pci/devices/{bus_id}", f"{pci_root}/{port}/{bus_id}")

    build_cpu_sysfs(tree)

    # Network interfaces, as `ip link` and ifconfig list them.
    for name, (port, endpoint, ifindex, iftype, mtu, address, oper) in _NICS.items():
        dev = f"{pci_root}/{port}/{endpoint}"
        sysfs_dir(tree, dev, {"vendor": "0x15b3\n", "device": "0x1021\n", "class": "0x020000\n"})
        sysfs_link(tree, f"/sys/bus/pci/devices/{endpoint}", dev)
        net = f"{dev}/net/{name}"
        sysfs_dir(
            tree,
            net,
            {
                "address": f"{address}\n",
                "ifindex": f"{ifindex}\n",
                "iflink": f"{ifindex}\n",
                "type": f"{iftype}\n",
                "mtu": f"{mtu}\n",
                "operstate": f"{oper}\n",
                "carrier": "1\n",
                "uevent": f"INTERFACE={name}\nIFINDEX={ifindex}\n",
            },
        )
        sysfs_link(tree, f"/sys/class/net/{name}", net)
    for name, files in (
        ("lo", {"address": "00:00:00:00:00:00\n", "ifindex": "1\n", "iflink": "1\n", "type": "772\n",
                "mtu": "65536\n", "operstate": "unknown\n", "carrier": "1\n"}),
        ("docker0", {"address": "02:42:9e:14:21:0b\n", "ifindex": "4\n", "iflink": "4\n", "type": "1\n",
                     "mtu": "1500\n", "operstate": "down\n",
                     "uevent": "DEVTYPE=bridge\nINTERFACE=docker0\nIFINDEX=4\n"}),
    ):
        sysfs_dir(tree, f"/sys/devices/virtual/net/{name}", files)
        sysfs_link(tree, f"/sys/class/net/{name}", f"/sys/devices/virtual/net/{name}")

    # Loaded modules, as /proc/modules lists them.
    modules_file = HONEYFS / "proc" / "modules"
    version_file = HONEYFS / "proc" / "driver" / "nvidia" / "version"
    nv_version = ""
    if version_file.is_file():
        match = re.search(rb"Kernel Module\s+([\d.]+)", version_file.read_bytes())
        nv_version = match.group(1).decode() if match else ""
    if modules_file.is_file():
        for line in modules_file.read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if len(fields) < 3:
                continue
            name, size, refcnt = fields[0], fields[1], fields[2]
            taint = fields[6].strip("()") if len(fields) > 6 and fields[6].startswith("(") else ""
            files = {"initstate": "live\n", "refcnt": f"{refcnt}\n", "coresize": f"{size}\n",
                     "taint": f"{taint}\n"}
            if name == "nvidia" and nv_version:
                files["version"] = f"{nv_version}\n"
            sysfs_dir(tree, f"/sys/module/{name}", files)
            for sub in ("holders", "notes", "sections"):
                sysfs_dir(tree, f"/sys/module/{name}/{sub}")

    # sysfs lists directories as 0 bytes, and writes each link relative to
    # its directory; the base pickle's links carry no length.
    stack: list[tuple[list[Any], str]] = [(sys_node, "/sys")]
    while stack:
        node, path = stack.pop()
        for child in node[A_CONTENTS]:
            child_path = f"{path}/{child[A_NAME]}"
            if child[A_TYPE] == T_DIR:
                child[A_SIZE] = 0
                stack.append((child, child_path))
            elif child[A_TYPE] == T_LINK and child[A_TARGET] and not str(child[A_TARGET]).startswith("/"):
                rel = posixpath.relpath("/" + str(child[A_TARGET]), path)
                child[A_SIZE] = len(rel)
    sys_node[A_SIZE] = 0

    left = []
    stack = [(sys_node, "/sys")]
    while stack:
        node, path = stack.pop()
        for child in node[A_CONTENTS]:
            child_path = f"{path}/{child[A_NAME]}"
            if _VM_SYSFS.match(str(child[A_NAME])):
                left.append(child_path)
            if child[A_TYPE] == T_DIR:
                stack.append((child, child_path))
    print(f"/sys: removed {len(removed)} build-VM entries; {len(left)} left {left[:5]}")


if __name__ == "__main__":
    main()
