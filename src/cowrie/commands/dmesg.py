from __future__ import annotations

import hashlib
import re
from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

DGX_DMESG = """[    0.000000] Linux version 5.15.0-122-generic (buildd@lcy02-amd64-044) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024
[    0.000000] Command line: BOOT_IMAGE=/vmlinuz-5.15.0-122-generic root=/dev/md0 ro nvidia-drm.modeset=1 iommu=pt
[    0.000000] DMI: NVIDIA DGX H100/DGX H100, BIOS 1.02.04 08/19/2024
[    0.412801] smpboot: Allowing 224 CPUs, 0 hotplug CPUs
[    0.428114] Memory: 2113929216K/2147483648K available (16392K kernel code, 4398K rwdata, 10844K rodata)
[    2.184012] pci 0000:1b:00.0: [10de:2330] type 00 class 0x030200
[    2.184991] pci 0000:43:00.0: [10de:2330] type 00 class 0x030200
[    2.185804] pci 0000:52:00.0: [10de:2330] type 00 class 0x030200
[    2.186612] pci 0000:61:00.0: [10de:2330] type 00 class 0x030200
[    2.187440] pci 0000:9d:00.0: [10de:2330] type 00 class 0x030200
[    2.188219] pci 0000:c3:00.0: [10de:2330] type 00 class 0x030200
[    2.189004] pci 0000:d1:00.0: [10de:2330] type 00 class 0x030200
[    2.189811] pci 0000:df:00.0: [10de:2330] type 00 class 0x030200
[    4.812033] nvme nvme0: pci function 0000:04:00.0
[    5.104892] md/raid1:md0: active with 2 out of 2 mirrors
[    5.419204] md/raid0:md127: md_size is 58593750016 sectors.
[    7.912445] mlx5_core 0000:08:00.0: firmware version: 22.39.2048
[    8.104218] mlx5_core 0000:19:00.0: firmware version: 28.41.1000
[   12.308411] nvidia: loading out-of-tree module taints kernel.
[   12.482910] nvidia-nvlink: Nvlink Core is being initialized, major device number 234
[   13.094218] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  550.127.05  Tue Oct  1 16:15:02 UTC 2024
[   14.210944] nvidia_uvm: module uses symbols from proprietary module nvidia, inheriting taint.
[   14.882019] XFS (md127): Mounting V5 Filesystem
[   15.014820] XFS (md127): Ending clean mount
"""


def _proc_line(fs: Any, path: str) -> str:
    try:
        return fs.file_contents(path).decode("utf-8", "replace").rstrip("\n") if fs is not None else ""
    except Exception:
        return ""


def render_dmesg(fs: Any = None) -> str:
    """Kernel ring buffer for the configured persona (legacy DGX text when no
    Veneer profile is configured). Its first two lines are what /proc/version
    and /proc/cmdline say, as on a real host."""
    prof = veneer_profile()
    if not prof:
        return DGX_DMESG

    os_info = prof.get("os", {})
    kver = str(os_info.get("kernel_version") or "5.15.0-122-generic")
    kbuild = str(os_info.get("kernel_build_string") or "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024")
    is_debian = "debian" in f"{os_info.get('id', '')} {os_info.get('profile', '')}".lower()
    if is_debian:
        builder = "debian-kernel@lists.debian.org"
        cc = "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40"
        boot = f"BOOT_IMAGE=/boot/vmlinuz-{kver} root=UUID=4e1f0c2a-9b3d-4a51-8f6e-2c7d1b90e4a3 ro quiet"
    else:
        builder = "buildd@lcy02-amd64-044"
        cc = "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0"
        root = "/dev/md0" if hwprofile.gpu_count() >= 8 else "/dev/nvme0n1p2"
        boot = f"BOOT_IMAGE=/vmlinuz-{kver} root={root} ro"
        if hwprofile.gpu_enabled() and hwprofile.gpu_count():
            boot += " nvidia-drm.modeset=1 iommu=pt"

    manu, product = hwprofile.platform()
    total = hwprofile.cpu_total()
    ram_k = hwprofile.ram_gb() * 1024 * 1024
    avail_k = int(ram_k * 0.984375)
    lines = [
        f"[    0.000000] {_proc_line(fs, '/proc/version') or f'Linux version {kver} ({builder}) ({cc}) {kbuild}'}",
        f"[    0.000000] Command line: {_proc_line(fs, '/proc/cmdline') or boot}",
        f"[    0.000000] DMI: {manu} {product}/{product}, BIOS 2.14.1 06/12/2024",
        f"[    0.412801] smpboot: Allowing {total} CPUs, 0 hotplug CPUs",
        f"[    0.428114] Memory: {avail_k}K/{ram_k}K available (16392K kernel code, 4398K rwdata, 10844K rodata)",
    ]
    t = 2.184012
    for g in hwprofile.gpus():
        info = hwprofile.gpu_pci_info(g["model"])
        lines.append(f"[{t:12.6f}] pci 0000:{g['bus']}: [{info['vd']}] type 00 class 0x{info['class_id']}00")
        t += 0.000811
    lines.append("[    4.812033] nvme nvme0: pci function 0000:04:00.0")
    if hwprofile.gpu_count() >= 8:
        lines.append("[    5.104892] md/raid1:md0: active with 2 out of 2 mirrors")
        lines.append("[    5.419204] md/raid0:md127: md_size is 58593750016 sectors.")
    lines.append("[    7.912445] mlx5_core 0000:08:00.0: firmware version: 22.39.2048")
    if hwprofile.ib_hca_count():
        lines.append("[    8.104218] mlx5_core 0000:19:00.0: firmware version: 28.41.1000")
    if hwprofile.gpus():
        drv = hwprofile.gpu_driver()
        lines += [
            "[   12.308411] nvidia: loading out-of-tree module taints kernel.",
            "[   12.482910] nvidia-nvlink: Nvlink Core is being initialized, major device number 234",
            f"[   13.094218] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  {drv}  Tue Oct  1 16:15:02 UTC 2024",
            "[   14.210944] nvidia_uvm: module uses symbols from proprietary module nvidia, inheriting taint.",
        ]
    if hwprofile.gpu_count() >= 8:
        lines += [
            "[   14.882019] XFS (md127): Mounting V5 Filesystem",
            "[   15.014820] XFS (md127): Ending clean mount",
        ]
    else:
        lines.append("[    6.201933] EXT4-fs (nvme0n1p2): mounted filesystem with ordered data mode. Quota mode: none.")
        lines.sort(key=lambda ln: float(ln[1:13]))
    return "\n".join(_retime(lines, fs)) + "\n"


def _retime(lines: list[str], fs: Any) -> list[str]:
    """Scale the boot timeline per sensor and per boot, as real firmware and
    device probing never take the same time twice."""
    from cowrie.shell.daemons import sensor_seed

    key = f"{sensor_seed()}:{_proc_line(fs, '/proc/sys/kernel/random/boot_id')}"
    h = hashlib.sha256(key.encode()).digest()
    scale = 0.86 + h[0] / 750
    out = []
    for ln in lines:
        m = re.match(r"\[\s*(\d+\.\d+)\]", ln)
        t = float(m.group(1)) if m else 0.0
        if t <= 0:
            out.append(ln)
            continue
        out.append(f"[{t * scale + h[1] / 1e6:12.6f}]{ln[m.end():]}")
    return out


class Command_dmesg(HoneyPotCommand):
    def call(self) -> None:
        if self.user["uid"] != 0:
            self.errorWrite("dmesg: read kernel buffer failed: Operation not permitted\n")
            self.exit_code = 1
            return
        self.write(render_dmesg(self.fs))


commands["/bin/dmesg"] = Command_dmesg
commands["/usr/bin/dmesg"] = Command_dmesg
commands["dmesg"] = Command_dmesg
