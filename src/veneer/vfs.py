"""Pure-Python builder for Cowrie's virtual filesystem (``fs.pickle``).

The pickle is a nested list tree that Cowrie's ``HoneyPotFilesystem`` loads
directly, so building it needs nothing but the standard library: no Twisted,
no Cowrie import. Virtual paths are POSIX strings, which means PCI bus
directories such as ``/proc/driver/nvidia/gpus/0000:1b:00.0`` live here even
on Windows hosts where NTFS cannot store a ``:`` in a filename.
"""

from __future__ import annotations

import hashlib
import json
import pickle
import stat
import zlib
from pathlib import Path
from typing import Any

from veneer.entropy import home_dir
from veneer.hostmodel import flat_block_devices, root_fs_type

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = range(7)

GPU_MANIFEST_NAME = "nvidia_gpus.json"

# Paths that only exist on a host with the NVIDIA driver loaded. On CPU-only
# personas every one of these is purged from the tree as a final guarantee.
_NVIDIA_PREFIXES = (
    "/dev/nvidia",
    "/proc/driver/nvidia",
    "/usr/bin/nvidia-",
    "/sys/module/nvidia",
    "/var/run/nvidia-persistenced",
    "/usr/share/nvidia",
    "/usr/local/cuda",
)

# Leftovers of the container the base pickle was captured from.
_STALE_PATHS = (
    "/home/phil",
    "/proc/.reset",
    "/var/log/runit",
    "/etc/apt/sources.list.d/debian.sources",
    "/usr/bin/yum",
    "/usr/bin/php",
)

# Group ids from honeyfs/etc/group.
_TTY, _DISK, _KMEM, _DIALOUT = 5, 6, 15, 20

# Core /dev nodes every bare-metal Ubuntu/Debian server has (path, kind, mode, gid).
_CORE_DEVICES: list[tuple[str, str, int, int]] = [
    ("/dev/autofs", "c", 0o644, 0),
    ("/dev/btrfs-control", "c", 0o600, 0),
    ("/dev/console", "c", 0o600, 0),
    ("/dev/cpu_dma_latency", "c", 0o600, 0),
    ("/dev/full", "c", 0o666, 0),
    ("/dev/fuse", "c", 0o666, 0),
    ("/dev/hpet", "c", 0o600, 0),
    ("/dev/kmsg", "c", 0o644, 0),
    ("/dev/loop-control", "c", 0o660, _DISK),
    ("/dev/mapper/control", "c", 0o600, 0),
    ("/dev/mem", "c", 0o640, _KMEM),
    ("/dev/net/tun", "c", 0o666, 0),
    ("/dev/null", "c", 0o666, 0),
    ("/dev/port", "c", 0o640, _KMEM),
    ("/dev/ptmx", "c", 0o666, _TTY),
    ("/dev/pts/ptmx", "c", 0o000, 0),
    ("/dev/random", "c", 0o666, 0),
    ("/dev/rtc0", "c", 0o600, 0),
    ("/dev/tty", "c", 0o666, _TTY),
    ("/dev/urandom", "c", 0o666, 0),
    ("/dev/zero", "c", 0o666, 0),
]
_CORE_DEVICES += [(f"/dev/loop{i}", "b", 0o660, _DISK) for i in range(8)]
_CORE_DEVICES += [(f"/dev/tty{i}", "c", 0o620, _TTY) for i in range(64)]
_CORE_DEVICES += [(f"/dev/ttyS{i}", "c", 0o660, _DIALOUT) for i in range(4)]

_DEV_LINKS = {
    "/dev/core": "/proc/kcore",
    "/dev/fd": "/proc/self/fd",
    "/dev/stdin": "/proc/self/fd/0",
    "/dev/stdout": "/proc/self/fd/1",
    "/dev/stderr": "/proc/self/fd/2",
    "/dev/log": "/run/systemd/journal/dev-log",
    "/dev/rtc": "rtc0",
}
_DEV_DIRS = {"/dev/shm": 0o1777, "/dev/mqueue": 0o1777, "/dev/hugepages": 0o755, "/dev/pts": 0o755}

_SECRET_NAMES = (
    ".bash_history",
    ".env",
    ".env.local",
    ".env.prod",
    "credentials",
    "token",
    "authorized_keys",
    "id_ed25519",
    "id_ed25519_cluster",
    "id_ed25519_deploy",
    "id_rsa",
    ".git-credentials",
    ".pgpass",
    ".netrc",
)
_SECRET_DIRS = ("/etc/wireguard/",)


class _Builder:
    def __init__(self, tree: list[Any], fs_ctime: int, seed: str) -> None:
        self.tree = tree
        self.fs_ctime = int(fs_ctime)
        self.seed = seed
        self.home_owners: dict[str, tuple[int, int]] = {}

    # -- timestamps -------------------------------------------------------
    def ctime_for(self, vpath: str) -> int:
        """Jittered, per-deployment ctime: system files cluster within hours of
        the install date, user data spreads across the following ~80 days."""
        h = zlib.crc32(f"{self.seed}:{vpath}".encode())
        user_area = vpath.startswith(("/home", "/root", "/raid", "/mnt", "/var/log", "/srv", "/opt"))
        span = 80 * 86400 if user_area else 6 * 3600
        return self.fs_ctime + (h % span)

    # -- tree primitives --------------------------------------------------
    @staticmethod
    def find_child(dir_node: list[Any], name: str) -> list[Any] | None:
        for child in dir_node[A_CONTENTS]:
            if child[A_NAME] == name:
                return child
        return None

    def owner_for(self, vpath: str) -> tuple[int, int]:
        for prefix, ugid in self.home_owners.items():
            if vpath == prefix or vpath.startswith(prefix + "/"):
                return ugid
        return (0, 0)

    def resolve_dir(self, vpath: str, depth: int = 0) -> list[Any]:
        if depth > 16:
            raise RuntimeError(f"Symlink loop resolving {vpath}")
        curr = self.tree
        built = ""
        for part in [p for p in vpath.strip("/").split("/") if p]:
            built += "/" + part
            child = self.find_child(curr, part)
            if child is None:
                uid, gid = self.owner_for(built)
                mode = stat.S_IFDIR | (0o700 if built == "/root" else 0o755)
                child = [part, T_DIR, uid, gid, 4096, mode, self.ctime_for(built), [], None, None]
                curr[A_CONTENTS].append(child)
                curr = child
            elif child[A_TYPE] == T_LINK:
                target = str(child[A_TARGET] or "")
                if not target.startswith("/"):
                    target = built.rpartition("/")[0] + "/" + target
                curr = self.resolve_dir(target, depth + 1)
            elif child[A_TYPE] == T_DIR:
                curr = child
            else:
                raise RuntimeError(f"Expected directory at {built}, found type {child[A_TYPE]}")
        return curr

    def put(
        self,
        vpath: str,
        entry_type: int,
        mode: int,
        contents: Any = b"",
        size: int | None = None,
        uid: int | None = None,
        gid: int | None = None,
        target: str | None = None,
    ) -> None:
        parent_path, _, name = vpath.rstrip("/").rpartition("/")
        parent = self.resolve_dir(parent_path or "/")
        if uid is None or gid is None:
            uid, gid = self.owner_for(vpath)
        if size is None:
            size = len(contents) if isinstance(contents, bytes | str) else 4096
        node = [name, entry_type, uid, gid, size, mode, self.ctime_for(vpath), contents, target, None]
        existing = self.find_child(parent, name)
        if existing is not None:
            parent[A_CONTENTS][parent[A_CONTENTS].index(existing)] = node
        else:
            parent[A_CONTENTS].append(node)

    def remove(self, vpath: str) -> None:
        node = self.tree
        parts = [p for p in vpath.split("/") if p]
        for part in parts[:-1]:
            child = self.find_child(node, part)
            if child is None or child[A_TYPE] != T_DIR:
                return
            node = child
        existing = self.find_child(node, parts[-1]) if parts else None
        if existing is not None:
            node[A_CONTENTS].remove(existing)

    def purge_prefixes(self, prefixes: tuple[str, ...]) -> None:
        def walk(node: list[Any], path: str) -> None:
            keep = []
            for child in node[A_CONTENTS]:
                cpath = f"{path}/{child[A_NAME]}" if path != "/" else f"/{child[A_NAME]}"
                if cpath.startswith(prefixes):
                    continue
                keep.append(child)
                if child[A_TYPE] == T_DIR:
                    walk(child, cpath)
            node[A_CONTENTS] = keep

        walk(self.tree, "/")

    def restamp(self) -> None:
        """Replace the base pickle's single static capture time with jittered ctimes."""
        stack: list[tuple[list[Any], str]] = [(self.tree, "")]
        self.tree[A_CTIME] = self.fs_ctime
        while stack:
            node, path = stack.pop()
            for child in node[A_CONTENTS]:
                cpath = f"{path}/{child[A_NAME]}"
                child[A_CTIME] = self.ctime_for(cpath)
                if child[A_TYPE] == T_DIR:
                    stack.append((child, cpath))


def _parse_passwd(honeyfs: Path) -> dict[str, tuple[int, int]]:
    owners: dict[str, tuple[int, int]] = {}
    passwd = honeyfs / "etc" / "passwd"
    if not passwd.is_file():
        return owners
    for line in passwd.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split(":")
        if (
            len(parts) >= 7
            and parts[2].isdigit()
            and parts[3].isdigit()
            and parts[5].startswith("/home/")
        ):
            owners[parts[5]] = (int(parts[2]), int(parts[3]))
    return owners


def _file_mode(rel: str, name: str, rhel: bool) -> tuple[int, tuple[int, int] | None]:
    if name == "shadow":  # root:root 0000 on RHEL, root:shadow 0640 on Debian/Ubuntu
        return (stat.S_IFREG, (0, 0)) if rhel else (stat.S_IFREG | 0o640, (0, 42))
    if rel == "/var/log/secure":
        return stat.S_IFREG | 0o600, (0, 0)
    if name.endswith(".sh") or "/bin/" in rel:
        return stat.S_IFREG | 0o755, None
    if name in _SECRET_NAMES or rel.startswith(_SECRET_DIRS) or (name == "config" and "/.ssh/" in rel):
        return stat.S_IFREG | 0o600, None
    if name == "auth.log":
        return stat.S_IFREG | 0o640, None
    if rel == "/proc/sys/fs/binfmt_misc/register":
        return stat.S_IFREG | 0o200, None
    if rel.startswith("/proc/sys/") and not rel.startswith(_PROC_SYS_READ_ONLY):
        # sysctls are root-writable; a few are fixed at build or boot.
        return stat.S_IFREG | 0o644, None
    if rel.startswith("/proc/"):
        return stat.S_IFREG | 0o444, None
    return stat.S_IFREG | 0o644, None


_PROC_SYS_READ_ONLY = (
    "/proc/sys/kernel/ostype",
    "/proc/sys/kernel/osrelease",
    "/proc/sys/kernel/version",
    "/proc/sys/kernel/ngroups_max",
    "/proc/sys/kernel/random/",
    "/proc/sys/fs/file-nr",
)


def gpu_information(dev: dict[str, Any]) -> str:
    return (
        f"Model: \t\t {dev['model']}\n"
        f"IRQ:   \t\t {214 + int(dev['index'])}\n"
        f"GPU UUID: \t {dev['uuid']}\n"
        "Video BIOS: \t 96.00.89.00.01\n"
        "Bus Type: \t PCIe\n"
        "DMA Size: \t 52 bits\n"
        "DMA Mask: \t 0xfffffffffffff\n"
        f"Bus Location: \t {dev['pci_bus']}\n"
        f"Device Minor: \t {dev['minor']}\n"
        "GPU Excluded: \t No\n"
    )


_GCC_VERSIONS = {
    "ubuntu-22.04": "11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04)",
    "ubuntu-24.04": "13.2.0 (Ubuntu 13.2.0-23ubuntu4)",
    "debian-12": "12.2.0 (Debian 12.2.0-14)",
    "rocky-9": "11.4.1 20231218 (Red Hat 11.4.1-3) (GCC)",
}


def gpu_driver_version(gpu: dict[str, Any], os_profile: str) -> str:
    drv = gpu.get("driver_version") or "550.127.05"
    return (
        f"NVRM version: NVIDIA UNIX x86_64 Kernel Module  {drv}  Tue Oct  1 16:15:02 UTC 2024\n"
        f"GCC version:  gcc version {_GCC_VERSIONS[os_profile]} \n"
    )


def build_gpu_manifest(profile: dict[str, Any]) -> dict[str, Any]:
    gpu = profile["hardware"]["gpu"]
    return {
        "enabled": bool(gpu["enabled"]),
        "count": int(gpu["count"]) if gpu["enabled"] else 0,
        "model": gpu.get("model", ""),
        "driver_version": gpu.get("driver_version", ""),
        "devices": [
            {
                "index": d["index"],
                "pci_bus": d["pci_bus"],
                "uuid": d["uuid"],
                "minor": d["minor"],
                "proc_path": f"/proc/driver/nvidia/gpus/{d['pci_bus']}",
                "dev_path": f"/dev/nvidia{d['minor']}",
            }
            for d in (gpu.get("devices", []) if gpu["enabled"] else [])
        ],
    }


def _empty_root(ctime: int) -> list[Any]:
    return ["/", T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, ctime, [], None, None]


def _model_shards(b: _Builder, honeyfs: Path) -> None:
    """The weight shards a model's safetensors index names, at their real
    sizes. Their bytes are synthesized on read (a safetensors header), so a
    70B model directory is ~140 GB to ls and du, not a few KB of JSON."""
    if not honeyfs.is_dir():
        return
    for index in sorted(honeyfs.rglob("model.safetensors.index.json")):
        try:
            meta = json.loads(index.read_text(encoding="utf-8"))
            shards = sorted(set(meta.get("weight_map", {}).values()))
            total = int(meta.get("metadata", {}).get("total_size", 0))
        except (ValueError, OSError, AttributeError, TypeError):
            continue
        if not shards or total <= 0:
            continue
        rel_dir = "/" + index.parent.relative_to(honeyfs).as_posix()
        per = total // len(shards)
        for i, name in enumerate(shards):
            jitter = (zlib.crc32(f"{b.seed}:{rel_dir}/{name}".encode()) % 4096) * 1024
            size = per - jitter if i < len(shards) - 1 else total - per * (len(shards) - 1)
            b.put(f"{rel_dir}/{name}", T_FILE, stat.S_IFREG | 0o644, [], size=max(size, 1 << 20))


def _systemd_links(b: _Builder, profile: dict[str, Any], rhel: bool) -> None:
    """systemd's binaries and the links reboot, shutdown and friends are:
    `type reboot` finds /sbin/reboot, so ls and file must find it too."""
    usr_bin = b.resolve_dir("/usr/bin")
    if b.find_child(usr_bin, "systemctl") is None:
        b.put("/usr/bin/systemctl", T_FILE, stat.S_IFREG | 0o755, [], size=182352, uid=0, gid=0)
    sysd = b.resolve_dir("/usr/lib/systemd")
    if b.find_child(sysd, "systemd") is None:
        b.put("/usr/lib/systemd/systemd", T_FILE, stat.S_IFREG | 0o755, [], size=1849624, uid=0, gid=0)
    for name in ("reboot", "shutdown", "poweroff", "halt", "telinit", "runlevel"):
        if b.find_child(b.resolve_dir("/usr/sbin"), name) is None:
            target = "/bin/systemctl"
            b.put(f"/usr/sbin/{name}", T_LINK, stat.S_IFLNK | 0o777, [], size=len(target),
                  uid=0, gid=0, target=target)
    if b.find_child(b.resolve_dir("/usr/sbin"), "init") is None:
        target = "/lib/systemd/systemd"
        b.put("/usr/sbin/init", T_LINK, stat.S_IFLNK | 0o777, [], size=len(target),
              uid=0, gid=0, target=target)
    # /run is a tmpfs systemd fills at boot; the base image's leftovers
    # (adduser, runit) are not what a booted host has in it.
    run = b.resolve_dir("/run")
    run[A_CONTENTS] = []
    svc = profile.get("services", {})
    gpu = bool(profile.get("hardware", {}).get("gpu", {}).get("enabled"))
    docker = bool(svc.get("docker", {}).get("enabled")) or gpu
    dirs = ["credentials", "dbus", "lock", "log", "mount", "network", "sendsigs.omit.d", "shm",
            "sshd", "sudo", "systemd", "systemd/system", "systemd/users", "systemd/sessions",
            "systemd/inaccessible", "tmpfiles.d", "udev", "user", "user/0", "lvm", "mdadm"]
    if docker:
        dirs += ["containerd", "docker", "docker/netns", "containerd/io.containerd.runtime.v2.task"]
    if gpu:
        dirs += ["nvidia-persistenced", "nvidia-xdriver-" + format(zlib.crc32(b.seed.encode()) & 0xFFFFFFFF, "08x")]
    for d in dirs:
        b.put(f"/run/{d}", T_DIR, stat.S_IFDIR | 0o755, [], size=60, uid=0, gid=0)
    # PID files hold the PIDs `ps` shows for their daemons.
    pids = _daemon_pids(profile)
    files = {"agetty.reload": b"", "motd.dynamic": b"", "utmp": b"",
             "mdadm/map": b"md127 1.2 00000000:00000000:00000000:00000000 /dev/md/data\n"}
    for name, key in (("sshd.pid", "sshd"), ("crond.pid", "cron"), ("docker.pid", "dockerd"),
                      ("nvidia-persistenced/nvidia-persistenced.pid", "nvidia-persistenced")):
        if key in pids:
            files[name] = f"{pids[key]}\n".encode()
    for name, data in files.items():
        b.put(f"/run/{name}", T_FILE, stat.S_IFREG | 0o644, data, size=len(data), uid=0, gid=0)
    b.put("/run/initctl", T_FIFO, stat.S_IFIFO | 0o600, b"", size=0, uid=0, gid=0)
    b.put("/run/systemd/notify", T_SOCK, stat.S_IFSOCK | 0o777, b"", size=0, uid=0, gid=0)
    if docker:
        b.put("/run/docker.sock", T_SOCK, stat.S_IFSOCK | 0o660, b"", size=0, uid=0, gid=999)
        b.put("/run/containerd/containerd.sock", T_SOCK, stat.S_IFSOCK | 0o660, b"", size=0, uid=0, gid=0)
    run[A_SIZE] = 40 + 20 * len(run[A_CONTENTS])


def _python_310(b: _Builder) -> None:
    """Ubuntu 22.04 ships Python 3.10; the base image's 3.11 paths would
    contradict `python3 --version`."""
    for parent, old, new in (("/usr/bin", "python3.11", "python3.10"), ("/usr/lib", "python3.11", "python3.10")):
        pdir = b.resolve_dir(parent)
        node = b.find_child(pdir, old)
        if node is not None and b.find_child(pdir, new) is None:
            node[A_NAME] = new
    link = b.find_child(b.resolve_dir("/usr/bin"), "python3")
    target = str(link[A_TARGET] or "") if link is not None else ""
    if link is not None and link[A_TYPE] == T_LINK and target.rsplit("/", 1)[-1].startswith("python3.1"):
        # Keep the base image's form of the target (relative or absolute).
        head = target.rsplit("/", 1)[0] + "/" if "/" in target else ""
        link[A_TARGET] = head + "python3.10"
        link[A_SIZE] = len("python3.10")


def _daemon_pids(profile: dict[str, Any]) -> dict[str, int]:
    """PIDs of the persona's daemons in the generated process table."""
    from veneer.procs import build_process_table

    out: dict[str, int] = {}
    for row in build_process_table(profile):
        args = str(row["COMMAND"])
        head = args.split(" ", 1)[0]
        key = (
            "sshd" if args.startswith("sshd: /usr/sbin/sshd")
            else "cron" if head in ("/usr/sbin/cron", "/usr/sbin/crond")
            else "dockerd" if head == "/usr/bin/dockerd"
            else "nvidia-persistenced" if head == "/usr/bin/nvidia-persistenced"
            else None
        )
        if key and key not in out:
            out[key] = int(row["PID"])
    return out


def _boot_tree(b: _Builder, profile: dict[str, Any], rhel: bool) -> None:
    """/boot and /lib/modules for the running kernel: `ls /boot` on a real host
    is never empty, and dpkg/rpm list these files for the kernel package."""
    rel = str(profile["os"]["kernel_version"])
    h = int(hashlib.sha256(rel.encode()).hexdigest()[:8], 16)
    ubuntu = str(profile["os"].get("id", "")) == "ubuntu"
    secret = 0o600 if ubuntu else 0o644  # Ubuntu keeps the image and System.map root-only
    files = [
        (f"/boot/vmlinuz-{rel}", secret, 11_400_000 + h % 3_900_000),
        (f"/boot/System.map-{rel}", secret, 6_100_000 + h % 2_300_000),
        (f"/boot/config-{rel}", 0o644, 255_000 + h % 30_000),
        (f"/boot/initramfs-{rel}.img" if rhel else f"/boot/initrd.img-{rel}", 0o600 if rhel else 0o644, 62_000_000 + h % 48_000_000),
    ]
    for path, mode, size in files:
        b.put(path, T_FILE, stat.S_IFREG | mode, [], size=size, uid=0, gid=0)
    if not rhel:
        for link, target in (("vmlinuz", f"vmlinuz-{rel}"), ("initrd.img", f"initrd.img-{rel}")):
            b.put(f"/boot/{link}", T_LINK, stat.S_IFLNK | 0o777, [], size=len(target), uid=0, gid=0, target=target)
    b.put("/boot/grub2" if rhel else "/boot/grub", T_DIR, stat.S_IFDIR | 0o755, [], uid=0, gid=0)
    mods = f"/lib/modules/{rel}"
    for sub in ("kernel", "kernel/drivers", "kernel/fs", "kernel/net"):
        b.put(f"{mods}/{sub}", T_DIR, stat.S_IFDIR | 0o755, [], uid=0, gid=0)
    for name, size in (("modules.dep", 460_000 + h % 90_000), ("modules.dep.bin", 640_000 + h % 90_000),
                       ("modules.alias", 1_400_000 + h % 200_000), ("modules.builtin", 30_000 + h % 6_000),
                       ("modules.order", 220_000 + h % 40_000), ("modules.symbols", 600_000 + h % 80_000)):
        b.put(f"{mods}/{name}", T_FILE, stat.S_IFREG | 0o644, [], size=size, uid=0, gid=0)


def build_fs_pickle(
    profile: dict[str, Any],
    runtime_dir: Path,
    base_pickle: Path | None = None,
    out_path: Path | None = None,
) -> dict[str, int]:
    """Build ``runtime_dir/fs.pickle`` from runtime/honeyfs, runtime/txtcmds and the profile.

    Returns simple stats (``files``, ``txtcmds``, ``gpus``) for reporting/tests.
    """
    runtime_dir = Path(runtime_dir)
    honeyfs = runtime_dir / "honeyfs"
    txtcmds = runtime_dir / "txtcmds"
    out_path = out_path or (runtime_dir / "fs.pickle")
    fs_ctime = int(profile["os"]["fs_ctime"])
    gpu = profile["hardware"]["gpu"]
    gpu_enabled = bool(gpu["enabled"])

    if base_pickle is not None:
        if not Path(base_pickle).is_file():
            raise ValueError(f"base virtual filesystem not found: {base_pickle}")
        with Path(base_pickle).open("rb") as f:
            tree = pickle.load(f)  # trusted, repo-shipped base tree
    else:
        tree = _empty_root(fs_ctime)

    b = _Builder(tree, fs_ctime, str(profile.get("seed", "")))
    b.restamp()
    b.home_owners = _parse_passwd(honeyfs)

    for stale in _STALE_PATHS:
        b.remove(stale)

    # Skeleton directories
    admin = profile["identity"]["admin_user"]
    rhel = root_fs_type(profile) == "xfs"
    if rhel:  # the base tree is Debian-flavoured: gid 42 is not a RHEL group
        for node in b.resolve_dir("/etc")[A_CONTENTS]:
            if node[A_NAME] in ("gshadow", "gshadow-", "shadow-"):
                node[A_GID], node[A_MODE] = 0, stat.S_IFREG
    for d in ("/root", "/home", home_dir(admin), "/tmp", "/var/log", "/etc", "/proc", "/sys"):
        b.resolve_dir(d)

    # /dev as udev populates it on bare metal (never the container's /dev)
    dev = b.resolve_dir("/dev")
    dev[A_CONTENTS] = []
    for dpath, dmode in _DEV_DIRS.items():
        b.put(dpath, T_DIR, stat.S_IFDIR | dmode, [], size=40, uid=0, gid=0)
    for dpath, kind, dmode, dgid in _CORE_DEVICES:
        fmt = stat.S_IFCHR if kind == "c" else stat.S_IFBLK
        b.put(dpath, T_CHR if kind == "c" else T_BLK, fmt | dmode, b"", size=0, uid=0, gid=dgid)
    for blk in flat_block_devices(profile):
        b.put(f"/dev/{blk.name}", T_BLK, stat.S_IFBLK | 0o660, b"", size=0, uid=0, gid=_DISK)
        if blk.kind == "disk":
            b.put(f"/dev/{blk.name[:-2]}", T_CHR, stat.S_IFCHR | 0o600, b"", size=0, uid=0, gid=0)
    for lpath, ltarget in _DEV_LINKS.items():
        b.put(lpath, T_LINK, stat.S_IFLNK | 0o777, [], size=len(ltarget), uid=0, gid=0,
              target=ltarget)

    # honeyfs -> VFS (contents embedded so SFTP/cat/stat agree on sizes)
    files = 0
    if honeyfs.is_dir():
        for item in sorted(honeyfs.rglob("*")):
            rel = "/" + item.relative_to(honeyfs).as_posix()
            if item.is_symlink():
                continue
            if item.is_dir():
                b.resolve_dir(rel)
                continue
            raw = item.read_bytes()
            if b"\x00" not in raw:
                raw = raw.replace(b"\r\n", b"\n")
            mode, forced = _file_mode(rel, item.name, rhel)
            uid, gid = forced if forced else b.owner_for(rel)
            b.put(rel, T_FILE, mode, raw, size=len(raw), uid=uid, gid=gid)
            files += 1

    _model_shards(b, honeyfs)
    _systemd_links(b, profile, rhel)
    if not rhel:
        _python_310(b)
    _boot_tree(b, profile, rhel)

    # txtcmds -> executables in the VFS so `which`/`ls -l` find them
    cmds = 0
    if txtcmds.is_dir():
        for cmd in sorted(txtcmds.rglob("*")):
            if not cmd.is_file():
                continue
            rel = "/" + cmd.relative_to(txtcmds).as_posix()
            size = 24576 + (zlib.crc32(f"{b.seed}:{rel}".encode()) % 180000)
            b.put(rel, T_FILE, stat.S_IFREG | 0o755, [], size=size, uid=0, gid=0)
            cmds += 1

    # GPU topology lives only in the VFS (colon-safe on every host OS)
    gpu_count = 0
    if gpu_enabled:
        b.put("/proc/driver/nvidia/version", T_FILE, stat.S_IFREG | 0o444,
              gpu_driver_version(gpu, profile["os"]["profile"]).encode(), size=0, uid=0, gid=0)
        b.put("/dev/nvidiactl", T_CHR, stat.S_IFCHR | 0o666, b"", size=0, uid=0, gid=0)
        b.put("/dev/nvidia-uvm", T_CHR, stat.S_IFCHR | 0o666, b"", size=0, uid=0, gid=0)
        b.put("/dev/nvidia-uvm-tools", T_CHR, stat.S_IFCHR | 0o666, b"", size=0, uid=0, gid=0)
        b.put("/dev/nvidia-modeset", T_CHR, stat.S_IFCHR | 0o666, b"", size=0, uid=0, gid=0)
        # No stored bytes ([]): fs synthesizes an ELF of the listed size on read.
        b.put("/usr/bin/nvidia-smi", T_FILE, stat.S_IFREG | 0o755, [], size=914832, uid=0, gid=0)
        b.put("/usr/bin/nvidia-persistenced", T_FILE, stat.S_IFREG | 0o755, [], size=51408,
              uid=0, gid=0)
        for d in gpu["devices"]:
            bus = d["pci_bus"]
            info = gpu_information(d).encode()
            b.put(f"/proc/driver/nvidia/gpus/{bus}/information", T_FILE, stat.S_IFREG | 0o444,
                  info, size=0, uid=0, gid=0)
            b.put(f"/dev/nvidia{d['minor']}", T_CHR, stat.S_IFCHR | 0o666, b"", size=0, uid=0, gid=0)
            for fname, val in (
                ("vendor", b"0x10de\n"),
                ("class", b"0x030200\n"),
                ("subsystem_vendor", b"0x10de\n"),
            ):
                b.put(f"/sys/bus/pci/devices/{bus}/{fname}", T_FILE, stat.S_IFREG | 0o444, val,
                      size=4096, uid=0, gid=0)
            gpu_count += 1
    else:
        b.purge_prefixes(_NVIDIA_PREFIXES)

    # tmpfs-style sizes for /dev directories
    for child in dev[A_CONTENTS]:
        if child[A_TYPE] == T_DIR:
            child[A_SIZE] = 40 + 20 * len(child[A_CONTENTS])
    dev[A_SIZE] = 40 + 20 * len(dev[A_CONTENTS])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as f:
        pickle.dump(tree, f, protocol=4)

    return {"files": files, "txtcmds": cmds, "gpus": gpu_count}


def load_fs_pickle(path: Path) -> list[Any]:
    with Path(path).open("rb") as f:
        return pickle.load(f)  # locally compiled artifact


def vfs_get(tree: list[Any], vpath: str) -> list[Any] | None:
    """Return the node at vpath (no symlink following), or None."""
    node = tree
    for part in [p for p in vpath.split("/") if p]:
        if node[A_TYPE] != T_DIR:
            return None
        node = _Builder.find_child(node, part)
        if node is None:
            return None
    return node


def vfs_nvidia_paths(tree: list[Any]) -> list[str]:
    """Every /dev/nvidia* and /proc/driver/nvidia* path present in the tree."""
    found: list[str] = []
    for root in ("/dev", "/proc/driver"):
        node = vfs_get(tree, root)
        if node is None or node[A_TYPE] != T_DIR:
            continue
        for child in node[A_CONTENTS]:
            if str(child[A_NAME]).startswith("nvidia"):
                found.append(f"{root}/{child[A_NAME]}")
    return found


def write_gpu_manifest(profile: dict[str, Any], runtime_dir: Path) -> Path | None:
    """Write runtime/nvidia_gpus.json for GPU personas; remove stale ones otherwise."""
    path = Path(runtime_dir) / GPU_MANIFEST_NAME
    manifest = build_gpu_manifest(profile)
    if not manifest["enabled"]:
        if path.exists():
            path.unlink()
        return None
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return path
