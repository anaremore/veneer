"""Pre-flight anti-fingerprinting and cross-surface consistency verifier."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from veneer.vfs import (
    A_CONTENTS,
    A_TYPE,
    GPU_MANIFEST_NAME,
    T_DIR,
    load_fs_pickle,
    vfs_get,
    vfs_nvidia_paths,
)

_PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
_BANNED_PUBLIC_CANARIES = (
    "AKIAX7Q4M9N2R5T8W3K6",
    "hf_kR9mP2xL7vN4qT8wY1zB5cF0jH3dG6sA",
    "hf_xK9mP2vQ8rT4nL7wB5cJ1yF6dH3sA0eU9z",
    "sk-vllm-prod-9f2c7e1a4b8d603e5a9c1f7b2d4e8a6c",
    "sk-dgx-internal-94f2a8c1e7b043d6a51f82c9e0b471d3",
)


@dataclass
class VerifyReport:
    passed: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def verify_runtime(runtime_dir: Path) -> VerifyReport:
    """Verify that a compiled runtime/ bundle is consistent and free of static tells."""
    report = VerifyReport()
    runtime_dir = runtime_dir.resolve()

    profile_path = runtime_dir / "profile.json"
    cfg_path = runtime_dir / "cowrie.cfg"
    honeyfs_dir = runtime_dir / "honeyfs"
    txtcmds_dir = runtime_dir / "txtcmds"
    canaries_path = runtime_dir / "canaries.json"

    for req in (profile_path, cfg_path, honeyfs_dir, txtcmds_dir, canaries_path):
        if not req.exists():
            report.errors.append(f"Missing required compiled artifact: {req.name}")
    if not report.ok:
        return report

    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    ident = profile["identity"]
    hw = profile["hardware"]
    os_info = profile["os"]
    services = profile["services"]
    cfg_text = cfg_path.read_text(encoding="utf-8")

    # 1. Hostname consistency across profile, cowrie.cfg, /etc/hostname, /etc/hosts
    etc_hostname = (honeyfs_dir / "etc" / "hostname").read_text(encoding="utf-8").strip()
    if etc_hostname != ident["hostname"]:
        report.errors.append(
            f"/etc/hostname ({etc_hostname!r}) != profile hostname ({ident['hostname']!r})"
        )
    elif f"hostname = {ident['hostname']}" not in cfg_text:
        report.errors.append("cowrie.cfg hostname does not match profile.json")
    else:
        report.passed.append(f"Hostname consistent across all layers ({ident['hostname']})")

    # 2. OS & SSH banner consistency
    os_release = (honeyfs_dir / "etc" / "os-release").read_text(encoding="utf-8")
    if os_info["pretty_name"] not in os_release:
        report.errors.append("/etc/os-release does not match compiled OS profile")
    elif f"version = {os_info['ssh_banner']}" not in cfg_text:
        report.errors.append("cowrie.cfg SSH banner does not match compiled OS profile")
    else:
        report.passed.append(f"OS & OpenSSH banner consistent ({os_info['profile']})")

    # 3. CPU count consistency (/proc/cpuinfo vs nproc vs lscpu)
    cpuinfo = (honeyfs_dir / "proc" / "cpuinfo").read_text(encoding="utf-8")
    proc_cpus = cpuinfo.count("processor\t:")
    nproc_val = int((txtcmds_dir / "usr" / "bin" / "nproc").read_text(encoding="utf-8").strip())
    expected_cpus = int(hw["cpu"]["total_vcpus"])
    if proc_cpus != expected_cpus or nproc_val != expected_cpus:
        report.errors.append(
            f"CPU mismatch: profile={expected_cpus}, /proc/cpuinfo={proc_cpus}, nproc={nproc_val}"
        )
    else:
        report.passed.append(f"CPU count consistent ({expected_cpus} vCPUs)")

    # 4. GPU presence / absence consistency (manifest + fs.pickle; on-disk honeyfs
    # PCI dirs are only checked on POSIX since NTFS cannot hold ':' filenames)
    _check_gpu_topology(runtime_dir, honeyfs_dir, hw, report)

    # 5. Zero unrendered placeholders & zero banned static public canaries
    unrendered: list[str] = []
    leaked_canaries: list[str] = []
    for root in (honeyfs_dir, txtcmds_dir):
        for p in root.rglob("*"):
            if not p.is_file() or p.is_symlink():
                continue
            raw = p.read_bytes()
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="ignore")
            if _PLACEHOLDER_RE.search(text):
                unrendered.append(str(p.relative_to(runtime_dir)))
            for banned in _BANNED_PUBLIC_CANARIES:
                if banned in text:
                    leaked_canaries.append(str(p.relative_to(runtime_dir)))

    if unrendered:
        report.errors.append(f"Unrendered template placeholders in: {', '.join(unrendered[:5])}")
    else:
        report.passed.append("Zero unrendered template placeholders")

    if leaked_canaries:
        report.errors.append(f"Banned static canary tokens found in: {', '.join(leaked_canaries[:5])}")
    else:
        report.passed.append("Zero static/public canary tokens leaked")

    # 6. Stealth check on exposed port count
    beacon_ports = services["beacon_ports"]
    if len(beacon_ports) >= 5:
        report.warnings.append(
            f"{len(beacon_ports)} beacon ports enabled ({beacon_ports}); "
            "exposing 5+ services on one IP increases Shodan/Censys fingerprintability."
        )
    else:
        report.passed.append(f"Exposed service surface realistic ({len(beacon_ports)} beacon port(s))")

    return report


def _check_gpu_topology(
    runtime_dir: Path, honeyfs_dir: Path, hw: dict, report: VerifyReport
) -> None:
    gpu = hw["gpu"]
    manifest_path = runtime_dir / GPU_MANIFEST_NAME
    pickle_path = runtime_dir / "fs.pickle"
    nvidia_proc = honeyfs_dir / "proc" / "driver" / "nvidia"
    tree = load_fs_pickle(pickle_path) if pickle_path.is_file() else None
    if tree is None:
        report.errors.append("Missing compiled virtual filesystem: fs.pickle")

    if not gpu["enabled"]:
        leaks: list[str] = []
        if nvidia_proc.exists():
            leaks.append("honeyfs /proc/driver/nvidia/")
        if (honeyfs_dir / "raid").exists():
            leaks.append("honeyfs /raid/")
        if manifest_path.exists():
            leaks.append(GPU_MANIFEST_NAME)
        if tree is not None:
            leaks.extend(f"fs.pickle {p}" for p in vfs_nvidia_paths(tree))
        if leaks:
            report.errors.append(f"Non-GPU persona leaked NVIDIA/AI artifacts: {', '.join(leaks[:5])}")
        else:
            report.passed.append("Non-GPU persona clean (zero NVIDIA/AI filesystem leaks)")
        return

    expected = int(gpu["count"])
    expected_buses = sorted(d["pci_bus"] for d in gpu["devices"])
    problems: list[str] = []

    if not manifest_path.is_file():
        problems.append(f"missing {GPU_MANIFEST_NAME}")
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        buses = sorted(d["pci_bus"] for d in manifest.get("devices", []))
        if buses != expected_buses:
            problems.append(f"{GPU_MANIFEST_NAME} lists {len(buses)} GPU(s)")

    if tree is not None:
        gpus_node = vfs_get(tree, "/proc/driver/nvidia/gpus")
        vfs_buses = (
            sorted(
                str(c[0])
                for c in gpus_node[A_CONTENTS]
                if c[A_TYPE] == T_DIR and vfs_get(c, "information") is not None
            )
            if gpus_node is not None
            else []
        )
        if vfs_buses != expected_buses:
            problems.append(f"fs.pickle /proc/driver/nvidia/gpus has {len(vfs_buses)}")
        dev_nodes = [p for p in vfs_nvidia_paths(tree) if re.fullmatch(r"/dev/nvidia\d+", p)]
        if len(dev_nodes) != expected:
            problems.append(f"fs.pickle has {len(dev_nodes)} /dev/nvidiaN node(s)")

    if os.name != "nt":
        disk = len(list((nvidia_proc / "gpus").glob("*/information")))
        if disk != expected:
            problems.append(f"honeyfs /proc/driver/nvidia/gpus has {disk}")

    if problems:
        report.errors.append(f"GPU topology mismatch (profile={expected}): {'; '.join(problems)}")
    else:
        report.passed.append(f"GPU topology consistent ({expected}x {gpu['short_name']})")
