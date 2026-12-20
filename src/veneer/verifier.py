"""Pre-flight anti-fingerprinting and cross-surface consistency verifier."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from veneer.decoys import ssh_fingerprint
from veneer.entropy import home_dir
from veneer.hostmodel import cpu_identity, data_mountpoints, is_amd, lsblk_size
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
    cfg_path = runtime_dir / "ssh.cfg"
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

    # 1. Hostname consistency across profile, ssh.cfg, /etc/hostname, /etc/hosts
    etc_hostname = (honeyfs_dir / "etc" / "hostname").read_text(encoding="utf-8").strip()
    if etc_hostname != ident["hostname"]:
        report.errors.append(
            f"/etc/hostname ({etc_hostname!r}) != profile hostname ({ident['hostname']!r})"
        )
    elif f"hostname = {ident['hostname']}" not in cfg_text:
        report.errors.append("ssh.cfg hostname does not match profile.json")
    else:
        report.passed.append(f"Hostname consistent across all layers ({ident['hostname']})")

    # 2. OS & SSH banner consistency
    os_release = (honeyfs_dir / "etc" / "os-release").read_text(encoding="utf-8")
    if os_info["pretty_name"] not in os_release:
        report.errors.append("/etc/os-release does not match compiled OS profile")
    elif f"version = {os_info['ssh_banner']}" not in cfg_text:
        report.errors.append("ssh.cfg SSH banner does not match compiled OS profile")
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

    # 4b. Surfaces that describe the same fact must agree with each other
    for ok_msg, problems in (
        ("Storage layout consistent (lsblk, df, /proc/partitions, mounts)",
         _storage_problems(profile, honeyfs_dir, txtcmds_dir)),
        ("Root filesystem UUID consistent (fstab, cmdline)", _root_uuid_problems(honeyfs_dir)),
        ("NFS mounts consistent (fstab, mounts)", _nfs_problems(honeyfs_dir)),
        ("SSH login fingerprints match authorized_keys", _fingerprint_problems(honeyfs_dir)),
        ("CPU identity consistent (vendor, family, microcode)", _cpu_problems(hw["cpu"], cpuinfo)),
        ("Memory counters page-aligned and plausible", _meminfo_problems(hw, honeyfs_dir)),
        ("TCP listeners consistent (ss, /proc/net/tcp)",
         _listener_problems(honeyfs_dir, txtcmds_dir)),
    ):
        if problems:
            report.errors.extend(problems)
        else:
            report.passed.append(ok_msg)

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

    # 5b. Passive canary callback check (when canary_domain is configured)
    canary_domain = profile.get("canaries", {}).get("canary_domain", "")
    if canary_domain:
        sensor_tag = profile["canaries"].get("sensor_tag", "")
        needle = f"-{sensor_tag}.{canary_domain}"
        found = any(
            p.is_file() and needle in _read(p)
            for p in honeyfs_dir.rglob("*")
            if p.suffix not in (".png", ".jpg", ".gz", ".bin", ".pickle")
        )
        if found:
            report.passed.append(f"Canary callback endpoints wired (*.{canary_domain}, tag={sensor_tag})")
        else:
            report.errors.append(f"canary_domain={canary_domain!r} configured but no decoy references {needle}")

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


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def _size_kib(text: str) -> float:
    unit = "KMGTP".find(text[-1:])
    return float(text[:-1]) * 1024**unit if unit >= 0 else float(text) / 1024


def _storage_problems(profile: dict, honeyfs: Path, txtcmds: Path) -> list[str]:
    problems: list[str] = []
    parts = {f[3]: int(f[2]) for f in map(str.split, _read(honeyfs / "proc/partitions").splitlines())
             if len(f) == 4 and f[2].isdigit()}
    lsblk: dict[str, tuple[str, str]] = {}
    for line in _read(txtcmds / "usr/bin/lsblk").splitlines()[1:]:
        f = line.lstrip("├└─│ ").split()
        lsblk[f[0]] = (f[3], f[6] if len(f) > 6 else "")
    if {n: lsblk_size(kib) for n, kib in parts.items()} != {n: s for n, (s, _) in lsblk.items()}:
        problems.append(f"lsblk devices {sorted(lsblk)} do not match /proc/partitions {sorted(parts)}")

    df = {f[5]: (f[0], f[1]) for f in map(str.split, _read(txtcmds / "bin/df").splitlines()[1:])}
    mounts = {f[1]: f[0] for f in map(str.split, _read(honeyfs / "proc/mounts").splitlines())}
    on_lsblk = {mnt: f"/dev/{name}" for name, (_, mnt) in lsblk.items() if mnt}
    for label, table in (("df", {m: dev for m, (dev, _) in df.items()}), ("/proc/mounts", mounts)):
        on_table = {m: dev for m, dev in table.items() if dev.startswith("/dev/")}
        if on_table != on_lsblk:
            problems.append(f"{label} block mounts {on_table} != lsblk {on_lsblk}")
    for mnt, (dev, size) in df.items():
        kib = parts.get(dev.removeprefix("/dev/"))
        if kib and not 0.9 <= _size_kib(size) / kib <= 1.12:
            problems.append(f"df size {size} of {mnt} does not fit {dev} ({lsblk_size(kib)})")

    if ("/raid" in on_lsblk) != (int(profile["hardware"]["raid_tb"]) > 0):
        problems.append("lsblk /raid array does not match profile raid_tb")
    missing = [m for m in data_mountpoints(profile) if not (honeyfs / m.lstrip("/")).is_dir()]
    if missing:
        problems.append(f"mountpoint directories missing from honeyfs: {', '.join(missing)}")
    return problems


def _root_uuid_problems(honeyfs: Path) -> list[str]:
    fstab = re.search(r"^UUID=(\S+)\s+/\s", _read(honeyfs / "etc/fstab"), re.M)
    cmdline = re.search(r"\broot=UUID=(\S+)", _read(honeyfs / "proc/cmdline"))
    if fstab and cmdline and fstab[1] != cmdline[1]:
        return [f"root UUID differs: /etc/fstab {fstab[1]} vs /proc/cmdline {cmdline[1]}"]
    return []


def _nfs_problems(honeyfs: Path) -> list[str]:
    fstab, mounts = (
        {(f[0], f[1]) for f in map(str.split, _read(honeyfs / rel).splitlines())
         if len(f) > 2 and f[2].startswith("nfs") and not f[0].startswith("#")}
        for rel in ("etc/fstab", "proc/mounts")
    )
    if fstab != mounts:
        return [f"NFS mounts differ: /etc/fstab {sorted(fstab)} vs /proc/mounts {sorted(mounts)}"]
    return [f"NFS mountpoint {m} missing from honeyfs" for _, m in sorted(mounts)
            if not (honeyfs / m.lstrip("/")).is_dir()]


def _fingerprint_problems(honeyfs: Path) -> list[str]:
    logins = {
        m.groups()
        for log in ("auth.log", "secure")
        for m in re.finditer(r"Accepted publickey for (\S+) .*(SHA256:\S+)",
                             _read(honeyfs / "var/log" / log))
    }
    problems = []
    for user, fp in sorted(logins):
        home = honeyfs / home_dir(user).lstrip("/")
        keys = re.findall(r"^(?:ssh|ecdsa|sk)-\S+ \S+", _read(home / ".ssh/authorized_keys"), re.M)
        if fp not in map(ssh_fingerprint, keys):
            problems.append(f"auth log key {fp} for {user} is not in their authorized_keys")
    return problems


def _cpu_problems(cpu: dict, cpuinfo: str) -> list[str]:
    def values(key: str) -> set[str]:
        return set(re.findall(rf"^{key}\s*: (.*)$", cpuinfo, re.M))

    want = cpu_identity(cpu)
    problems = [
        f"/proc/cpuinfo {key} {sorted(values(key))} is wrong for {cpu['model']} (expected {expected})"
        for key, expected in (
            ("vendor_id", cpu["vendor"]), ("model name", cpu["model"]), ("cpu family", want.family),
            ("model", want.model), ("stepping", want.stepping), ("microcode", want.microcode),
            ("address sizes", want.address_sizes),
        )
        if values(key) != {str(expected)}
    ]
    # Independent of the identity table: Intel server parts are family 6, AMD ones are not.
    if any((fam == "6") == is_amd(cpu) for fam in values("cpu family")):
        problems.append(f"/proc/cpuinfo family does not fit vendor {cpu['vendor']}")
    return problems


def _meminfo_problems(hw: dict, honeyfs: Path) -> list[str]:
    mem = {k: int(v) for k, v in
           re.findall(r"^(\w+):\s+(\d+) kB$", _read(honeyfs / "proc/meminfo"), re.M)}
    total = mem.get("MemTotal", 0)
    # VmallocTotal is a fixed address-space size (34359738367 kB on x86_64), not a page count.
    problems = [f"/proc/meminfo {k} ({v} kB) is not a multiple of 4 kB"
                for k, v in mem.items() if v % 4 and k != "VmallocTotal"]
    if not 0 < total < int(hw["ram_gb"]) * 1024 * 1024:
        problems.append(f"/proc/meminfo MemTotal ({total} kB) lacks the kernel reservation")
    if not mem.get("MemFree", 0) <= mem.get("MemAvailable", 0) <= total:
        problems.append("/proc/meminfo MemFree <= MemAvailable <= MemTotal does not hold")
    return problems


def _listener_problems(honeyfs: Path, txtcmds: Path) -> list[str]:
    ss = {f[3].replace("%lo", "") for f in map(str.split, _read(txtcmds / "usr/bin/ss").splitlines())
          if f and f[0] == "LISTEN"}
    tcp = set()
    for ip, port in re.findall(r"^\s*\d+: ([0-9A-F]{8}):([0-9A-F]{4}) \S+ 0A ",
                               _read(honeyfs / "proc/net/tcp"), re.M):
        tcp.add(".".join(str(b) for b in reversed(bytes.fromhex(ip))) + f":{int(port, 16)}")
    return [] if ss == tcp else [f"listeners differ: ss {sorted(ss)} vs /proc/net/tcp {sorted(tcp)}"]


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
        if int(hw["raid_tb"]) == 0 and (honeyfs_dir / "raid").exists():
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
