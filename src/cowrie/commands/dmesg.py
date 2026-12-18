from __future__ import annotations

from typing import Any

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


class Command_dmesg(HoneyPotCommand):
    def call(self) -> None:
        if self.user["uid"] != 0:
            self.errorWrite("dmesg: read kernel buffer failed: Operation not permitted\n")
            self.exit_code = 1
            return
        self.write(DGX_DMESG)


commands["/bin/dmesg"] = Command_dmesg
commands["/usr/bin/dmesg"] = Command_dmesg
commands["dmesg"] = Command_dmesg
