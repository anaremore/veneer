from __future__ import annotations

from typing import Any

from cowrie.shell.command import HoneyPotCommand

PCI_DEVICES: list[tuple[str, str, str, str, str]] = [
    ("00:00.0", "Host bridge", "0600", "Intel Corporation Device", "8086:344a"),
    ("00:01.0", "PCI bridge", "0604", "Intel Corporation PCI Express Root Port", "8086:352a"),
    ("00:1f.0", "ISA bridge", "0601", "Intel Corporation C741 Chipset LPC/eSPI Controller", "8086:1b81"),
    ("00:1f.4", "SMBus", "0c05", "Intel Corporation C741 Chipset SMBus", "8086:1b84"),
    ("04:00.0", "Non-Volatile memory controller", "0108", "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", "144d:a80a"),
    ("05:00.0", "Non-Volatile memory controller", "0108", "Samsung Electronics Co Ltd NVMe SSD Controller PM9A3", "144d:a80a"),
    ("08:00.0", "Ethernet controller", "0200", "Mellanox Technologies MT2892 Family [ConnectX-6 Dx]", "15b3:101d"),
    ("08:00.1", "Ethernet controller", "0200", "Mellanox Technologies MT2892 Family [ConnectX-6 Dx]", "15b3:101d"),
    ("19:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("1b:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("41:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("43:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("50:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("52:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("5f:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("61:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("6a:00.0", "Bridge", "0680", "NVIDIA Corporation GH100 [H100 NVSwitch] (rev a1)", "10de:22a3"),
    ("6b:00.0", "Bridge", "0680", "NVIDIA Corporation GH100 [H100 NVSwitch] (rev a1)", "10de:22a3"),
    ("9b:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("9d:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("c1:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("c3:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("cf:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("d1:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("dd:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"),
    ("df:00.0", "3D controller", "0302", "NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)", "10de:2330"),
    ("e8:00.0", "Bridge", "0680", "NVIDIA Corporation GH100 [H100 NVSwitch] (rev a1)", "10de:22a3"),
    ("e9:00.0", "Bridge", "0680", "NVIDIA Corporation GH100 [H100 NVSwitch] (rev a1)", "10de:22a3"),
]

commands: dict[str, Any] = {}


class Command_lspci(HoneyPotCommand):
    latency_range = (0.035, 0.075)

    def call(self) -> None:
        show_numeric = "-nn" in self.args or "-n" in self.args
        only_numeric = "-n" in self.args and "-nn" not in self.args
        verbose = "-v" in self.args or "-vv" in self.args
        vendor_filter = ""
        slot_filter = ""

        for idx, arg in enumerate(self.args):
            if arg == "-d" and idx + 1 < len(self.args):
                vendor_filter = self.args[idx + 1].lower()
            elif arg.startswith("-d") and len(arg) > 2:
                vendor_filter = arg[2:].lower()
            elif arg == "-s" and idx + 1 < len(self.args):
                slot_filter = self.args[idx + 1].lower()

        for bdf, cls_name, cls_id, desc, vd_id in PCI_DEVICES:
            if vendor_filter:
                v_part, _, d_part = vendor_filter.partition(":")
                dev_v, _, dev_d = vd_id.partition(":")
                if v_part and v_part != dev_v:
                    continue
                if d_part and d_part != dev_d:
                    continue
            if slot_filter and not bdf.lower().startswith(slot_filter):
                continue

            if only_numeric:
                self.write(f"{bdf} {cls_id}: {vd_id}\n")
            elif show_numeric:
                self.write(f"{bdf} {cls_name} [{cls_id}]: {desc} [{vd_id}]\n")
            else:
                self.write(f"{bdf} {cls_name}: {desc}\n")

            if verbose:
                if "10de:2330" in vd_id:
                    self.write(
                        "\tSubsystem: NVIDIA Corporation GH100 [DGX H100]\n"
                        "\tFlags: bus master, fast devsel, latency 0, NUMA node 0\n"
                        "\tKernel driver in use: nvidia\n"
                        "\tKernel modules: nvidia_drm, nvidia\n\n"
                    )
                elif "15b3:" in vd_id:
                    self.write(
                        "\tFlags: bus master, fast devsel, latency 0\n"
                        "\tKernel driver in use: mlx5_core\n"
                        "\tKernel modules: mlx5_core\n\n"
                    )


commands["/usr/bin/lspci"] = Command_lspci
commands["lspci"] = Command_lspci
