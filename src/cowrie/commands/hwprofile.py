"""Hardware facts for command emulation, derived from the Veneer profile.

Every command that prints hardware (lspci, dmesg, nvidia-smi, getconf, ...)
reads it from here so a persona is consistent across tools. When no Veneer
profile is configured (``veneer_profile() == {}``) the legacy DGX H100 values
are returned unchanged, so existing behaviour and tests are preserved.

This is a helper module, not a command module: it registers no commands.
"""

from __future__ import annotations

from typing import Any

from cowrie.core.node_profile import (
    node_cpu_info,
    node_gpu_cuda,
    node_gpu_devices,
    node_gpu_driver,
    node_gpu_enabled,
    node_hostname,
    node_ram_gb,
    veneer_profile,
)

# Legacy DGX H100 defaults (no Veneer profile configured).
LEGACY_GPU_BUSES = ("1b", "43", "52", "61", "9d", "c3", "d1", "df")
LEGACY_GPU_MODEL = "NVIDIA H100 80GB HBM3"
LEGACY_CPU = {
    "model": "Intel(R) Xeon(R) Platinum 8480+",
    "vendor": "GenuineIntel",
    "sockets": 2,
    "cores_per_socket": 56,
    "threads_per_core": 2,
    "total_vcpus": 224,
    "mhz": 2000.0,
}
LEGACY_DRIVER = "550.127.05"
LEGACY_CUDA = "12.4"

# Known GPU models: (lspci description, vendor:device id, PCI class name,
# class id, architecture, compute capability, SM count, codename).
_GPU_PCI: tuple[tuple[str, tuple[str, str, str, str, str, str, int, str]], ...] = (
    ("H100", ("GH100 [H100 SXM5 80GB]", "10de:2330", "3D controller", "0302", "Hopper", "9.0", 132, "GH100")),
    ("H200", ("GH100 [H200 SXM 141GB]", "10de:2335", "3D controller", "0302", "Hopper", "9.0", 132, "GH100")),
    ("A100", ("GA100 [A100 SXM4 80GB]", "10de:20b2", "3D controller", "0302", "Ampere", "8.0", 108, "GA100")),
    ("L40S", ("AD102GL [L40S]", "10de:26b9", "3D controller", "0302", "Ada Lovelace", "8.9", 142, "AD102")),
    ("L4", ("AD104GL [L4]", "10de:27b8", "3D controller", "0302", "Ada Lovelace", "8.9", 58, "AD104")),
    ("A10", ("GA102GL [A10]", "10de:2236", "3D controller", "0302", "Ampere", "8.6", 72, "GA102")),
    ("RTX 4090", ("AD102 [GeForce RTX 4090]", "10de:2684", "VGA compatible controller", "0300", "Ada Lovelace", "8.9", 128, "AD102")),
    ("RTX 3090", ("GA102 [GeForce RTX 3090]", "10de:2204", "VGA compatible controller", "0300", "Ampere", "8.6", 82, "GA102")),
    ("RTX 6000", ("AD102GL [RTX 6000 Ada Generation]", "10de:26b1", "VGA compatible controller", "0300", "Ada Lovelace", "8.9", 142, "AD102")),
    ("V100", ("GV100GL [Tesla V100 SXM2 32GB]", "10de:1db5", "3D controller", "0302", "Volta", "7.0", 80, "GV100")),
    ("T4", ("TU104GL [Tesla T4]", "10de:1eb8", "3D controller", "0302", "Turing", "7.5", 40, "TU104")),
)


def profile_active() -> bool:
    return bool(veneer_profile())


def gpu_enabled() -> bool:
    return node_gpu_enabled()


def gpu_pci_info(model: str) -> dict[str, Any]:
    """lspci-style identity for a GPU marketing name."""
    upper = model.upper()
    for key, (desc, vd, cls_name, cls_id, arch, cc, sms, codename) in _GPU_PCI:
        if key.upper() in upper:
            return {
                "desc": f"NVIDIA Corporation {desc} (rev a1)",
                "vd": vd,
                "class_name": cls_name,
                "class_id": cls_id,
                "arch": arch,
                "compute_cap": cc,
                "sm_count": sms,
                "codename": codename,
            }
    return {
        "desc": "NVIDIA Corporation Device (rev a1)",
        "vd": "10de:2330",
        "class_name": "3D controller",
        "class_id": "0302",
        "arch": "Unknown",
        "compute_cap": "8.0",
        "sm_count": 80,
        "codename": "Device",
    }


def gpus() -> list[dict[str, Any]]:
    """Normalised GPU list: index, bus (short 'bb:dd.f'), model, memory_mib,
    uuid, serial, tdp. Empty when the persona has no GPU."""
    if not node_gpu_enabled():
        return []
    devs = node_gpu_devices()
    if not devs:
        if profile_active():
            return []
        return [
            {
                "index": i,
                "bus": f"{b}:00.0",
                "model": LEGACY_GPU_MODEL,
                "memory_mib": 81559,
                "uuid": "",
                "serial": f"165392300411{i}",
                "tdp": 700.0,
            }
            for i, b in enumerate(LEGACY_GPU_BUSES)
        ]
    out: list[dict[str, Any]] = []
    for pos, d in enumerate(devs):
        bus = str(d.get("pci_bus", f"0000:{LEGACY_GPU_BUSES[pos % 8]}:00.0")).lower()
        if bus.count(":") == 2:
            bus = bus.split(":", 1)[1]
        out.append(
            {
                "index": int(d.get("index", pos)),
                "bus": bus,
                "model": str(d.get("model") or LEGACY_GPU_MODEL),
                "memory_mib": int(d.get("memory_mib", 81920) or 81920),
                "uuid": str(d.get("uuid", "")),
                "serial": str(d.get("serial", "")),
                "tdp": float(d.get("tdp_watts", 700) or 700),
            }
        )
    return out


def gpu_count() -> int:
    return len(gpus())


def gpu_model() -> str:
    g = gpus()
    return g[0]["model"] if g else ""


def gpu_short_name() -> str:
    prof = veneer_profile()
    short = str(prof.get("hardware", {}).get("gpu", {}).get("short_name", "") or "")
    if short:
        return short
    model = gpu_model()
    for key, _ in _GPU_PCI:
        if key.upper() in model.upper():
            return key
    return "gpu" if model else ""


def gpu_driver() -> str:
    if not profile_active():
        return LEGACY_DRIVER
    return node_gpu_driver() or LEGACY_DRIVER


def gpu_cuda() -> str:
    if not profile_active():
        return LEGACY_CUDA
    return node_gpu_cuda() or LEGACY_CUDA


def has_nvswitch() -> bool:
    """NVSwitch fabric exists only on 8-way SXM baseboards (DGX/HGX)."""
    model = gpu_model().upper()
    return gpu_count() >= 8 and ("H100" in model or "H200" in model or "A100" in model)


def ib_hca_count() -> int:
    """ConnectX InfiniBand HCAs: one per GPU on data-center GPU nodes, none on
    CPU-only servers or workstations."""
    n = gpu_count()
    if n == 0:
        return 0
    info = gpu_pci_info(gpu_model())
    if info["class_id"] == "0300":  # GeForce / workstation boards
        return 0
    return min(n, 8)


def cpu() -> dict[str, Any]:
    info = node_cpu_info()
    if not info:
        return dict(LEGACY_CPU)
    merged = dict(LEGACY_CPU)
    merged.update({k: v for k, v in info.items() if v not in (None, "")})
    try:
        sockets = int(merged["sockets"])
        cores = int(merged["cores_per_socket"])
        threads = int(merged["threads_per_core"])
    except (TypeError, ValueError):
        sockets, cores, threads = 1, 1, 1
    if not info.get("total_vcpus"):
        merged["total_vcpus"] = sockets * cores * threads
    return merged


def cpu_total() -> int:
    try:
        return max(1, int(cpu()["total_vcpus"]))
    except (TypeError, ValueError):
        return 1


def cpu_vendor() -> str:
    return str(cpu().get("vendor", "GenuineIntel"))


def is_amd() -> bool:
    return "AMD" in cpu_vendor().upper()


def ram_gb() -> int:
    if not profile_active():
        return 2048
    try:
        return max(1, int(node_ram_gb()))
    except (TypeError, ValueError):
        return 2048


def ram_kb() -> int:
    """MemTotal-style kB value (a little below the installed size)."""
    return int(ram_gb() * 1024 * 1024 * 0.984375)


def platform() -> tuple[str, str]:
    """(manufacturer, product name) of the chassis."""
    hw = veneer_profile().get("hardware", {})
    manu = str(hw.get("manufacturer") or "NVIDIA")
    product = str(hw.get("platform_name") or "DGX H100")
    return manu, product


def peer_hostnames(n: int = 3) -> list[str]:
    """Plausible sibling node names derived from this node's hostname
    (dgx-h100-01 -> dgx-h100-02..04, gpu-node-17 -> gpu-node-18..20)."""
    host = node_hostname()
    stem = host.rstrip("0123456789")
    digits = host[len(stem):]
    if digits:
        width = len(digits)
        base = int(digits)
        return [f"{stem}{base + i:0{width}d}" for i in range(1, n + 1)]
    return [f"{host}-{i:02d}" for i in range(2, n + 2)]


def docker_installed() -> bool:
    prof = veneer_profile()
    if not prof:
        return True
    return bool(gpus()) or bool(prof.get("services", {}).get("docker", {}).get("enabled", False))


def service_visible(name: str) -> bool:
    """Whether a systemd unit exists on this persona (legacy: all of them)."""
    if not profile_active():
        return True
    if name == "nvidia-fabricmanager":
        return has_nvswitch()
    if name == "nvidia-dcgm":
        return bool(gpus()) and gpu_pci_info(gpu_model())["class_id"] == "0302"
    if name.startswith("nvidia"):
        return bool(gpus())
    if name in ("docker", "containerd"):
        return docker_installed()
    return True


def command_not_found(cmd: Any, name: str) -> None:
    """Make a HoneyPotCommand behave as if the binary were not installed."""
    prefix = "-bash: "
    try:
        prefix = cmd.shell.error_prefix()
    except Exception:
        pass
    cmd.errorWrite(f"{prefix}{name}: command not found\n")
    cmd.exit_code = 127
