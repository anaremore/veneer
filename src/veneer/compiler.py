"""Compile persona.yaml into a consistent, zero-static-tell runtime/ bundle."""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

from veneer.decoys import generate_decoys, peer_hostnames, purge_static_decoys, write_tree
from veneer.entropy import home_dir, resolve_profile
from veneer.hostkeys import HOST_KEY_TYPES, ensure_host_keys, host_key_paths
from veneer.hostmodel import (
    cpu_identity,
    data_mountpoints,
    is_amd,
    render_df,
    render_lsblk,
    render_meminfo,
    render_ss,
)
from veneer.procs import render_cmdoutput
from veneer.runtime.facts import build_facts, write_facts
from veneer.runtime.vfs_sqlite import SQLITE_NAME, write_vfs_sqlite
from veneer.schema import PersonaSpec
from veneer.vfs import (
    build_fs_pickle,
    gpu_driver_version,
    gpu_information,
    load_fs_pickle,
    write_gpu_manifest,
)

# NTFS forbids ':' in filenames, so PCI bus directories (0000:1b:00.0) are only
# materialised on disk on POSIX hosts; they always exist in fs.pickle.
COLON_PATHS_ON_DISK = os.name != "nt"

_CPU_FLAGS_INTEL = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 "
    "clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp "
    "lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc "
    "cpuid aperfmperf pni pclmulqdq monitor ds_cpl vmx smx est tm2 ssse3 sdbg fma "
    "cx16 xtpr pdcm pcid dca sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer "
    "aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb invpcid_single "
    "ssbd ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid "
    "avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni "
    "avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves avx512_bf16"
)

_CPU_FLAGS_AMD = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 "
    "clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm "
    "constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni "
    "pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes "
    "xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a "
    "misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core "
    "perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 hw_pstate ssbd mba "
    "ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a "
    "rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves"
)


def _render_os_release(os_info: dict[str, Any]) -> str:
    lines = [
        f'PRETTY_NAME="{os_info["pretty_name"]}"',
        f'NAME="{os_info["name"]}"',
        f'VERSION_ID="{os_info["version_id"]}"',
        f'ID={os_info["id"]}',
    ]
    if os_info.get("id_like"):
        lines.append(f'ID_LIKE={os_info["id_like"]}')
    if os_info.get("version_codename"):
        lines.append(f'VERSION_CODENAME={os_info["version_codename"]}')
    return "\n".join(lines) + "\n"


def _cpu_flags(cpu: dict[str, Any]) -> str:
    if is_amd(cpu):
        return _CPU_FLAGS_AMD
    absent = {106: {"avx512_bf16"}, 85: {"avx512_bf16", "avx512ifma", "sha_ni"}}
    drop = absent.get(cpu_identity(cpu).model, set())
    return " ".join(f for f in _CPU_FLAGS_INTEL.split() if f not in drop)


def _render_cpuinfo(hw: dict[str, Any]) -> str:
    cpu = hw["cpu"]
    total = int(cpu["total_vcpus"])
    cores = int(cpu["cores_per_socket"])
    threads = int(cpu["threads_per_core"])
    phys_total = cores * int(cpu["sockets"])
    siblings = cores * threads
    mhz = float(cpu["mhz"])
    amd = is_amd(cpu)
    cid = cpu_identity(cpu)
    flags = _cpu_flags(cpu)
    # Linux reports the per-core L2 as "cache size" on AMD and the shared L3 on Intel.
    cache_kb = cid.l2_kb if amd else cid.l3_kb_per_core * cores
    apic_shift = (siblings - 1).bit_length()

    blocks: list[str] = []
    for i in range(total):
        # Linux enumerates the first thread of every core, then the SMT siblings.
        thread, core = divmod(i, phys_total)
        phys_id, core_id = divmod(core, cores)
        apicid = (phys_id << apic_shift) | (core_id * threads + thread)
        blocks.append(
            f"processor\t: {i}\n"
            f"vendor_id\t: {cpu['vendor']}\n"
            f"cpu family\t: {cid.family}\n"
            f"model\t\t: {cid.model}\n"
            f"model name\t: {cpu['model']}\n"
            f"stepping\t: {cid.stepping}\n"
            f"microcode\t: {cid.microcode}\n"
            f"cpu MHz\t\t: {mhz:.3f}\n"
            f"cache size\t: {cache_kb} KB\n"
            f"physical id\t: {phys_id}\n"
            f"siblings\t: {siblings}\n"
            f"core id\t\t: {core_id}\n"
            f"cpu cores\t: {cores}\n"
            f"apicid\t\t: {apicid}\n"
            f"initial apicid\t: {apicid}\n"
            f"fpu\t\t: yes\n"
            f"fpu_exception\t: yes\n"
            f"cpuid level\t: {cid.cpuid_level}\n"
            f"wp\t\t: yes\n"
            f"flags\t\t: {flags}\n"
            f"bogomips\t: {mhz * 2:.2f}\n"
            + ("TLB size\t: 2560 4K pages\n" if amd else "")
            + f"clflush size\t: 64\n"
            f"cache_alignment\t: 64\n"
            f"address sizes\t: {cid.address_sizes}\n"
            f"power management:{' ts ttp tm hwpstate cpb eff_freq_ro [13] [14]' if amd else ''}\n"
        )
    return "\n".join(blocks) + "\n"


def _render_lscpu(hw: dict[str, Any]) -> str:
    cpu = hw["cpu"]
    total = int(cpu["total_vcpus"])
    cid = cpu_identity(cpu)
    return (
        "Architecture:            x86_64\n"
        "  CPU op-mode(s):        32-bit, 64-bit\n"
        f"  Address sizes:         {cid.address_sizes}\n"
        "  Byte Order:            Little Endian\n"
        f"CPU(s):                  {total}\n"
        f"  On-line CPU(s) list:   0-{total - 1}\n"
        f"Vendor ID:               {cpu['vendor']}\n"
        f"  Model name:            {cpu['model']}\n"
        f"    CPU family:          {cid.family}\n"
        f"    Model:               {cid.model}\n"
        f"    Thread(s) per core:  {cpu['threads_per_core']}\n"
        f"    Core(s) per socket:  {cpu['cores_per_socket']}\n"
        f"    Socket(s):           {cpu['sockets']}\n"
        f"    Stepping:            {cid.stepping}\n"
        f"    CPU max MHz:         {cpu['mhz']:.4f}\n"
        f"    BogoMIPS:            {cpu['mhz'] * 2:.2f}\n"
        f"NUMA node(s):            {cpu['sockets']}\n"
    )


def _render_dmidecode(hw: dict[str, Any]) -> str:
    return (
        "# dmidecode 3.3\n"
        "Getting SMBIOS data from sysfs.\n"
        "SMBIOS 3.4.0 present.\n\n"
        "Handle 0x0001, DMI type 1, 27 bytes\n"
        "System Information\n"
        f"\tManufacturer: {hw['manufacturer']}\n"
        f"\tProduct Name: {hw['platform_name']}\n"
        "\tVersion: 1.0\n"
        f"\tSerial Number: {hw['chassis_serial']}\n"
        "\tWake-up Type: Power Switch\n"
        "\tFamily: Server\n"
    )


def _render_cowrie_cfg(profile: dict[str, Any], runtime_dir: Path, data_dir: Path) -> str:
    ident = profile["identity"]
    os_info = profile["os"]
    ssh = profile["services"]["ssh"]
    vllm = profile["services"]["vllm"]
    beacon_ports = ",".join(str(p) for p in profile["services"]["beacon_ports"])
    auth_class = "AuthRandom" if ssh["auth_mode"] == "random" else "UserDB"
    key_lines = []
    for kind in HOST_KEY_TYPES:
        priv, pub = host_key_paths(runtime_dir, kind)
        key_lines.append(f"{kind}_public_key = {pub.as_posix()}")
        key_lines.append(f"{kind}_private_key = {priv.as_posix()}")
    host_keys = "\n".join(key_lines)

    return f"""# Auto-generated by Veneer compiler (preset={profile['preset']}, seed={profile['seed']})
# Do not commit this file; regenerate from persona.yaml with `veneer build`.

[honeypot]
hostname = {ident['hostname']}
sensor_name = {ident['hostname']}
node_admin_user = {ident['admin_user']}
node_subnet_prefix = {ident['subnet_prefix']}
node_internal_ip = {ident['internal_ip']}
node_bastion_ip = {ident['bastion_ip']}
node_bastion_ip2 = {ident['bastion_ip2']}
node_vllm_container = {vllm['container_name']}
node_beacon_ports = {beacon_ports}
veneer_profile = {(runtime_dir / 'profile.json').as_posix()}
log_path = {(data_dir / 'log').as_posix()}
download_path = {(data_dir / 'downloads').as_posix()}
state_path = {data_dir.as_posix()}
etc_path = {runtime_dir.as_posix()}
txtcmds_path = {(runtime_dir / 'txtcmds').as_posix()}
ttylog = true
ttylog_path = {(data_dir / 'tty').as_posix()}
idle_timeout = 1800
interact_timeout = 600
authentication_timeout = 120
download_limit_size = {int(ssh['download_limit_mb']) * 1024 * 1024}
share_instance_by_ip = true
share_instance_scope = {ssh['share_instance_scope']}
persist_instances = true
backend = shell
logtype = rotating
timezone = {ident['timezone']}
boot_offset = {os_info['boot_offset']}
auth_class = {auth_class}
auth_class_parameters = {ssh['auth_min_failures']}, {ssh['auth_max_failures']}, {ssh['auth_cache_size']}

[shell]
filesystem = {(runtime_dir / 'fs.pickle').as_posix()}
processes = {(runtime_dir / 'cmdoutput.json').as_posix()}
arch = linux-x64-lsb
kernel_name = {os_info['kernel_name']}
kernel_version = {os_info['kernel_version']}
kernel_build_string = {os_info['kernel_build_string']}
hardware_platform = x86_64
operating_system = GNU/Linux
ssh_version = {os_info['ssh_version']}

[ssh]
enabled = {'true' if ssh['enabled'] else 'false'}
version = {os_info['ssh_banner']}
ciphers = {os_info['ssh_ciphers']}
macs = {os_info['ssh_macs']}
compression = none,zlib@openssh.com
{host_keys}
listen_endpoints = tcp:{ssh['listen_port']}:interface=0.0.0.0
sftp_enabled = {'true' if ssh['sftp_enabled'] else 'false'}
forwarding = false

[telnet]
enabled = false

[output_jsonlog]
enabled = true
logfile = {(data_dir / 'log' / 'cowrie.json').as_posix()}
epoch_timestamp = false
"""


def _render_compose_override(profile: dict[str, Any]) -> str:
    ssh = profile["services"]["ssh"]
    beacon_ports = profile["services"]["beacon_ports"]
    lines = [
        "# Auto-generated by Veneer compiler; exposes only enabled persona ports.",
        "services:",
    ]
    if ssh["enabled"]:
        lines.extend(
            [
                "  ssh:",
                "    ports:",
                f'      - "${{VENEER_SSH_BIND_PORT:-{ssh["listen_port"]}}}:{ssh["listen_port"]}"',
            ]
        )
    if beacon_ports:
        lines.append("  beacon:")
        lines.append("    ports:")
        for port in beacon_ports:
            lines.append(f'      - "{port}:{port}"')
    return "\n".join(lines) + "\n"


def _render_ports_env(profile: dict[str, Any]) -> str:
    """Declarative listener ports for deploy templates (``runtime/ports.env``)."""
    ssh = profile["services"]["ssh"]
    beacon_ports = [int(p) for p in profile["services"]["beacon_ports"]]
    return (
        "# Auto-generated by Veneer compiler; source this instead of hard-coding ports.\n"
        f"VENEER_SSH_PORT={int(ssh['listen_port']) if ssh['enabled'] else 0}\n"
        f"VENEER_BEACON_PORTS={','.join(str(p) for p in beacon_ports)}\n"
        f"VENEER_BEACON_ENABLED={'true' if beacon_ports else 'false'}\n"
    )


def _public_host_keys(runtime_dir: Path) -> dict[str, str]:
    """Public halves of the deployment's SSH host keys (never the private keys)."""
    keys: dict[str, str] = {}
    for kind in HOST_KEY_TYPES:
        _priv, pub = host_key_paths(runtime_dir, kind)
        if pub.is_file():
            keys[kind] = pub.read_text(encoding="utf-8").strip()
    return keys


def _strip_nvidia_module_refs(line: str) -> str:
    """Drop nvidia* entries from a /proc/modules 'used by' column."""
    fields = line.split(" ")
    if len(fields) < 4 or "nvidia" not in fields[3]:
        return line
    users = [u for u in fields[3].split(",") if u and not u.startswith("nvidia")]
    fields[3] = "".join(u + "," for u in users) or "-"
    return " ".join(fields)


def template_tokens(profile: dict[str, Any]) -> dict[str, str]:
    """``{{TOKEN}}`` values available to base templates and operator decoy overlays."""
    ident = profile["identity"]
    can = profile["canaries"]
    vllm = profile["services"]["vllm"]
    return {
        "HOSTNAME": ident["hostname"],
        "DOMAIN": ident["domain"],
        "FQDN": ident["fqdn"],
        "ADMIN_USER": ident["admin_user"],
        "SUBNET_PREFIX": ident["subnet_prefix"],
        "INTERNAL_IP": ident["internal_ip"],
        "BASTION_IP": ident["bastion_ip"],
        "BASTION_IP2": ident["bastion_ip2"],
        "CANARY_AWS_ACCESS_KEY": can["aws_access_key"],
        "CANARY_AWS_SECRET_KEY": can["aws_secret_key"],
        "CANARY_HF_TOKEN": can["hf_token"],
        "CANARY_WANDB_KEY": can["wandb_key"],
        "CANARY_VLLM_KEY": can["vllm_api_key"],
        "PRIMARY_MODEL": vllm["primary_model"],
        "SECONDARY_MODEL": vllm["secondary_model"],
        "MODEL_PATH": vllm["model_path"],
        "VLLM_CONTAINER": vllm["container_name"],
        "VLLM_PORT": str(vllm["port"]),
    }


def _render_tokens(data: bytes, tokens: dict[str, str]) -> bytes:
    # "home/{{ADMIN_USER}}" is the admin home, which is /root when the admin is root.
    home = home_dir(tokens["ADMIN_USER"]).lstrip("/").encode()
    data = data.replace(b"home/{{ADMIN_USER}}", home)
    for key, value in tokens.items():
        marker = b"{{" + key.encode() + b"}}"
        if marker in data:
            data = data.replace(marker, value.encode())
    return data


def overlay_decoys(src: Path, honeyfs: Path, profile: dict[str, Any]) -> int:
    """Copy an operator's private decoy tree over runtime/honeyfs.

    Files are copied verbatim, except that known ``{{TOKEN}}`` placeholders (see
    :func:`template_tokens`) are rendered in text contents and path segments, so
    ``home/{{ADMIN_USER}}/notes.txt`` lands in the persona's admin home. Overlay
    files win over anything Veneer generated. Returns the number of files copied.
    """
    src = Path(src)
    if not src.is_dir():
        raise ValueError(f"--decoys directory not found: {src}")
    honeyfs_root = honeyfs.resolve()
    tokens = template_tokens(profile)
    count = 0
    for item in sorted(src.rglob("*")):
        if item.is_symlink():
            continue
        rel = item.relative_to(src).as_posix()
        rel = _render_tokens(rel.encode(), tokens).decode().lstrip("/")
        dest = (honeyfs_root / rel).resolve()
        if not dest.is_relative_to(honeyfs_root):
            raise ValueError(f"--decoys overlay path escapes honeyfs root: {rel!r}")
        if item.is_dir():
            if dest.exists() and not dest.is_dir():
                dest.unlink()
            dest.mkdir(parents=True, exist_ok=True)
            continue
        if dest.is_dir():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = item.read_bytes()
        dest.write_bytes(raw if b"\x00" in raw else _render_tokens(raw, tokens))
        count += 1
    return count


# Repo inputs (and the checkout itself) that a build must never write into or delete.
_REPO_INPUT_DIRS = (".git", ".github", "deploy", "docker", "docs", "etc", "honeyfs", "presets",
                    "scripts", "src", "tests", "txtcmds")


def _check_runtime_dir(runtime_dir: Path, repo_root: Path, decoys_dir: Path | None) -> None:
    """Refuse output locations whose rebuild would wipe the build's own inputs.

    ``<repo>/runtime`` is the documented default, so a fresh subdirectory of the repo is
    fine; the repo root, its parents, and its source directories are not.
    """
    if repo_root.is_relative_to(runtime_dir):
        raise ValueError(f"runtime directory {runtime_dir} would overwrite the repo root {repo_root}")
    for name in _REPO_INPUT_DIRS:
        if runtime_dir.is_relative_to(repo_root / name):
            raise ValueError(f"runtime directory {runtime_dir} overlaps repo source directory {name}/")
    if decoys_dir is not None and (
        runtime_dir.is_relative_to(decoys_dir) or decoys_dir.is_relative_to(runtime_dir)
    ):
        raise ValueError(f"runtime directory {runtime_dir} overlaps --decoys directory {decoys_dir}")


_DEFAULT_BASE_PICKLE = object()  # sentinel: use the repo-shipped base fs.pickle


def compile_persona(
    spec: PersonaSpec,
    repo_root: Path,
    runtime_dir: Path,
    data_dir: Path | None = None,
    decoys_dir: Path | None = None,
    now: float | None = None,
    base_pickle: Path | object | None = _DEFAULT_BASE_PICKLE,
) -> dict[str, Any]:
    """Compile PersonaSpec into runtime_dir and return the resolved profile.

    ``decoys_dir`` optionally overlays an operator's private decoy tree onto the
    generated honeyfs before ``fs.pickle`` is built.

    ``base_pickle`` defaults to the repo-shipped ``src/cowrie/data/fs.pickle``;
    it is an error if that file is missing (a tree built from an empty root is a
    glaring tell). Pass ``base_pickle=None`` to explicitly build from an empty
    root (unit tests only).
    """
    spec.validate()
    if decoys_dir is not None and not Path(decoys_dir).is_dir():
        raise ValueError(f"--decoys directory not found: {decoys_dir}")
    repo_root = Path(repo_root).resolve()
    runtime_dir = Path(runtime_dir).resolve()
    _check_runtime_dir(runtime_dir, repo_root, Path(decoys_dir).resolve() if decoys_dir else None)
    if base_pickle is _DEFAULT_BASE_PICKLE:
        base_pickle = repo_root / "src" / "cowrie" / "data" / "fs.pickle"
    if base_pickle is not None:
        base_pickle = Path(base_pickle)  # type: ignore[arg-type]
        if not base_pickle.is_file():
            raise ValueError(
                f"base virtual filesystem not found: {base_pickle} "
                "(is repo_root the Veneer checkout?)"
            )
    now = time.time() if now is None else float(now)
    profile = resolve_profile(spec, now=now)

    data_dir = (data_dir or (runtime_dir.parent / "data")).resolve()
    runtime_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("log", "downloads", "tty"):
        (data_dir / sub).mkdir(parents=True, exist_ok=True)

    # 1. Write profile.json (shared by shell & beacon) and local-only canaries.json
    (runtime_dir / "profile.json").write_text(
        json.dumps(profile, indent=2) + "\n", encoding="utf-8"
    )
    (runtime_dir / "canaries.json").write_text(
        json.dumps(
            {
                "hostname": profile["identity"]["hostname"],
                "seed": profile["seed"],
                "tokens": profile["canaries"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Build runtime/honeyfs: base skeleton minus every static repo-wide decoy,
    # then seed-varied procedural decoys on top.
    base_honeyfs = repo_root / "honeyfs"
    out_honeyfs = runtime_dir / "honeyfs"
    if out_honeyfs.exists():
        shutil.rmtree(out_honeyfs)
    if base_honeyfs.is_dir():
        shutil.copytree(base_honeyfs, out_honeyfs)
    else:
        out_honeyfs.mkdir(parents=True, exist_ok=True)
    purge_static_decoys(out_honeyfs)

    ident = profile["identity"]
    hw = profile["hardware"]
    admin = ident["admin_user"]
    admin_home = home_dir(admin).lstrip("/")

    # Rename default admin home dir
    old_home = out_honeyfs / "home" / "mladmin"
    new_home = out_honeyfs / admin_home
    if old_home.is_dir() and admin != "mladmin":
        if admin == "root":
            shutil.rmtree(old_home)
        else:
            if new_home.exists():
                shutil.rmtree(new_home)
            old_home.rename(new_home)

    # Substitute placeholders & legacy identifiers across the remaining base files
    tokens = template_tokens(profile)
    replacements: list[tuple[bytes, bytes]] = [
        (b"dgx-h100-01", ident["hostname"].encode()),
        (b"10.24.1.101", ident["internal_ip"].encode()),
        (b"10.24.0.50", ident["bastion_ip"].encode()),
        (b"10.24.0.12", ident["bastion_ip2"].encode()),
        (b"10.24.", (ident["subnet_prefix"] + ".").encode()),
    ]
    admin_home_pattern = re.compile(rb"\bhome/mladmin\b")
    admin_pattern = re.compile(rb"\bmladmin\b")

    for path in sorted(out_honeyfs.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        raw = path.read_bytes()
        if b"\x00" in raw:
            continue
        updated = _render_tokens(raw, tokens)
        for old_b, new_b in replacements:
            if old_b in updated:
                updated = updated.replace(old_b, new_b)
        updated = admin_home_pattern.sub(admin_home.encode(), updated)
        if admin != "mladmin" and admin_pattern.search(updated):
            updated = admin_pattern.sub(admin.encode(), updated)
        if updated != raw:
            path.write_bytes(updated)

    # Procedural decoys (accounts, histories, secrets, models, logs, /proc, ...)
    skel_dir = out_honeyfs / "etc" / "skel"
    skel = {
        p.name: p.read_bytes() for p in sorted(skel_dir.glob(".*")) if p.is_file()
    } if skel_dir.is_dir() else {}
    if admin != "root":
        new_home.mkdir(parents=True, exist_ok=True)
        for name, data in skel.items():
            if not (new_home / name).exists():
                (new_home / name).write_bytes(data)
    cmdoutput = render_cmdoutput(profile, now)
    write_tree(out_honeyfs, generate_decoys(profile, cmdoutput["command"]["ps"], now, skel))
    for mountpoint in data_mountpoints(profile):
        (out_honeyfs / mountpoint.lstrip("/")).mkdir(parents=True, exist_ok=True)

    # Write synthesized OS & hardware files into runtime/honeyfs
    (out_honeyfs / "etc").mkdir(parents=True, exist_ok=True)
    (out_honeyfs / "proc").mkdir(parents=True, exist_ok=True)
    (out_honeyfs / "etc" / "hostname").write_text(ident["hostname"] + "\n", encoding="utf-8")
    (out_honeyfs / "etc" / "os-release").write_text(
        _render_os_release(profile["os"]), encoding="utf-8"
    )
    (out_honeyfs / "etc" / "machine-id").write_text(ident["machine_id"] + "\n", encoding="utf-8")
    peers = ""
    if hw["gpu"]["enabled"]:
        head, _, last = ident["internal_ip"].rpartition(".")
        base = int(last) if last.isdigit() else 10
        peers = "".join(
            f"{head}.{(base + i - 1) % 250 + 2}\t{name}.{ident['domain']} {name}\n"
            for i, name in enumerate(peer_hostnames(ident["hostname"]), start=1)
        )
    (out_honeyfs / "etc" / "hosts").write_text(
        f"127.0.0.1\tlocalhost\n"
        f"127.0.1.1\t{ident['fqdn']} {ident['hostname']}\n"
        f"{ident['internal_ip']}\t{ident['hostname']}\n"
        f"{ident['bastion_ip']}\tbastion-01.{ident['domain']} bastion-01\n"
        f"{peers}"
        f"::1\t\tlocalhost ip6-localhost ip6-loopback\n",
        encoding="utf-8",
    )
    (out_honeyfs / "proc" / "cpuinfo").write_text(_render_cpuinfo(hw), encoding="utf-8")
    (out_honeyfs / "proc" / "meminfo").write_text(render_meminfo(profile), encoding="utf-8")

    # Handle NVIDIA /proc files consistently with GPU presence
    nvidia_proc = out_honeyfs / "proc" / "driver" / "nvidia"
    if nvidia_proc.exists():
        shutil.rmtree(nvidia_proc)
    if hw["gpu"]["enabled"]:
        nvidia_proc.mkdir(parents=True, exist_ok=True)
        (nvidia_proc / "version").write_text(
            gpu_driver_version(hw["gpu"], profile["os"]["profile"]), encoding="utf-8"
        )
        if COLON_PATHS_ON_DISK:
            gpus_dir = nvidia_proc / "gpus"
            for dev in hw["gpu"]["devices"]:
                d = gpus_dir / dev["pci_bus"]
                d.mkdir(parents=True, exist_ok=True)
                (d / "information").write_text(gpu_information(dev), encoding="utf-8")
    else:
        # Remove GPU/AI-specific decoy dirs on non-GPU personas so they never leak tells
        gpu_only_paths = [
            new_home / ".cache" / "huggingface",
            out_honeyfs / "usr" / "local" / "cuda-12.4",
            out_honeyfs / "etc" / "dgx-release",
        ]
        if int(hw["raid_tb"]) == 0:
            gpu_only_paths.append(out_honeyfs / "raid")
        for gpu_only in gpu_only_paths:
            if gpu_only.is_dir():
                shutil.rmtree(gpu_only)
            elif gpu_only.exists():
                gpu_only.unlink()
        # Loaded kernel modules must not list the NVIDIA driver
        modules_file = out_honeyfs / "proc" / "modules"
        if modules_file.is_file():
            kept = [
                _strip_nvidia_module_refs(line)
                for line in modules_file.read_text(encoding="utf-8").splitlines()
                if not line.startswith("nvidia")
            ]
            modules_file.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")

    # 3. Build runtime/txtcmds
    base_txtcmds = repo_root / "txtcmds"
    out_txtcmds = runtime_dir / "txtcmds"
    if out_txtcmds.exists():
        shutil.rmtree(out_txtcmds)
    if base_txtcmds.is_dir():
        shutil.copytree(base_txtcmds, out_txtcmds)
    else:
        out_txtcmds.mkdir(parents=True, exist_ok=True)

    (out_txtcmds / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    (out_txtcmds / "usr" / "sbin").mkdir(parents=True, exist_ok=True)
    (out_txtcmds / "bin").mkdir(parents=True, exist_ok=True)
    (out_txtcmds / "usr" / "bin" / "lscpu").write_text(_render_lscpu(hw), encoding="utf-8")
    (out_txtcmds / "usr" / "bin" / "nproc").write_text(
        f"{hw['cpu']['total_vcpus']}\n", encoding="utf-8"
    )
    (out_txtcmds / "usr" / "sbin" / "dmidecode").write_text(
        _render_dmidecode(hw), encoding="utf-8"
    )
    (out_txtcmds / "usr" / "bin" / "ss").write_text(render_ss(profile), encoding="utf-8")
    (out_txtcmds / "usr" / "bin" / "lsblk").write_text(render_lsblk(profile), encoding="utf-8")
    (out_txtcmds / "bin" / "df").write_text(render_df(profile), encoding="utf-8")

    # 4. Procedural cmdoutput.json (ps table); ssh.cfg + docker-compose.override.yml
    (runtime_dir / "cmdoutput.json").write_text(
        json.dumps(cmdoutput, indent=2) + "\n", encoding="utf-8"
    )
    base_userdb = repo_root / "etc" / "userdb.txt"
    if base_userdb.is_file():
        shutil.copy2(base_userdb, runtime_dir / "userdb.txt")

    # 4b. Operator's private decoy overlay wins over everything generated above
    if decoys_dir is not None:
        overlay_decoys(Path(decoys_dir), out_honeyfs, profile)

    # 5. GPU manifest (colon-safe source of truth for GPU topology on any host OS)
    write_gpu_manifest(profile, runtime_dir)

    # 6. Virtual filesystem: runtime/fs.pickle (Cowrie) and the same tree as the read-only
    # runtime/persona.sqlite every other surface reads lazily (no unpickling).
    build_fs_pickle(
        profile,
        runtime_dir,
        base_pickle=base_pickle,  # type: ignore[arg-type]
    )
    write_vfs_sqlite(load_fs_pickle(runtime_dir / "fs.pickle"), runtime_dir / SQLITE_NAME)

    # 7. Per-deployment SSH host keys (kept across rebuilds; never shared)
    ensure_host_keys(runtime_dir, comment=f"root@{ident['hostname']}")

    # 8. Keyed identity facts (full + role-scoped views) and declarative listener ports
    write_facts(runtime_dir, build_facts(profile, _public_host_keys(runtime_dir)))
    (runtime_dir / "ports.env").write_text(_render_ports_env(profile), encoding="utf-8")

    (runtime_dir / "ssh.cfg").write_text(
        _render_cowrie_cfg(profile, runtime_dir, data_dir), encoding="utf-8"
    )
    (runtime_dir / "docker-compose.override.yml").write_text(
        _render_compose_override(profile), encoding="utf-8"
    )

    return profile
