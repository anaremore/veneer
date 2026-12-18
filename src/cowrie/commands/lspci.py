from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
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

_IB_SLOTS = ("19", "41", "50", "5f", "9b", "c1", "cf", "dd")
_NVSWITCH_SLOTS = ("6a", "6b", "e8", "e9")


def pci_devices() -> list[tuple[str, str, str, str, str]]:
    """The PCI device list for the configured persona.

    With no Veneer profile this is exactly the legacy DGX H100 list. With a
    profile the GPUs, InfiniBand HCAs and NVSwitches follow the hardware
    section, and a CPU-only persona shows no NVIDIA device at all.
    """
    if not hwprofile.profile_active():
        return list(PCI_DEVICES)

    if hwprofile.is_amd():
        base = [
            ("00:00.0", "Host bridge", "0600", "Advanced Micro Devices, Inc. [AMD] Starship/Matisse Root Complex", "1022:1480"),
            ("00:01.0", "Host bridge", "0600", "Advanced Micro Devices, Inc. [AMD] Starship/Matisse PCIe Dummy Host Bridge", "1022:1482"),
            ("00:14.0", "SMBus", "0c05", "Advanced Micro Devices, Inc. [AMD] FCH SMBus Controller (rev 61)", "1022:790b"),
            ("00:14.3", "ISA bridge", "0601", "Advanced Micro Devices, Inc. [AMD] FCH LPC Bridge (rev 51)", "1022:790e"),
        ]
    else:
        base = [d for d in PCI_DEVICES if d[4].startswith("8086:")]
    devs = list(base)
    devs.append(PCI_DEVICES[4])  # boot NVMe
    if hwprofile.gpu_count() or int(hwprofile.ram_gb()) >= 128:
        devs.append(PCI_DEVICES[5])
    devs += [d for d in PCI_DEVICES if d[1] == "Ethernet controller"]

    gpus = hwprofile.gpus()
    used = {d[0].split(":")[0] for d in devs}
    for g in gpus:
        info = hwprofile.gpu_pci_info(g["model"])
        devs.append((g["bus"], info["class_name"], info["class_id"], info["desc"], info["vd"]))
        used.add(g["bus"].split(":")[0])
        if info["class_id"] == "0300":
            # Consumer boards expose their HDMI audio function too.
            devs.append(
                (g["bus"].rsplit(".", 1)[0] + ".1", "Audio device", "0403", "NVIDIA Corporation AD102 High Definition Audio Controller (rev a1)", "10de:22ba")
            )
    for slot in _IB_SLOTS[: hwprofile.ib_hca_count()]:
        if slot not in used:
            devs.append((f"{slot}:00.0", "Infiniband controller", "0207", "Mellanox Technologies MT2910 Family [ConnectX-7]", "15b3:1021"))
    if hwprofile.has_nvswitch():
        model = hwprofile.gpu_pci_info(hwprofile.gpu_model())["codename"]
        short = hwprofile.gpu_short_name() or "H100"
        for slot in _NVSWITCH_SLOTS:
            devs.append((f"{slot}:00.0", "Bridge", "0680", f"NVIDIA Corporation {model} [{short} NVSwitch] (rev a1)", "10de:22a3"))
    devs.sort(key=lambda d: d[0])
    return devs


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

        for bdf, cls_name, cls_id, desc, vd_id in pci_devices():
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
                if vd_id.startswith("10de:") and cls_id in ("0300", "0302"):
                    sub = desc.split(" (rev")[0].replace("NVIDIA Corporation ", "")
                    if not hwprofile.profile_active():
                        sub = "GH100 [DGX H100]"
                    self.write(
                        f"\tSubsystem: NVIDIA Corporation {sub}\n"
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
