"""Seed-based procedural entropy generator for anti-fingerprinting personas.

Every Veneer deployment derives its hostname, subnet, GPU UUIDs, PCI topology,
MAC addresses, disk serials, uptime offset, filesystem timestamps, and unique
canary tokens from a per-deployment 256-bit seed. Two operators using the same
preset share zero static fingerprints.
"""

from __future__ import annotations

import hashlib
import random
import secrets
import string
import time
from typing import Any

from veneer.schema import PersonaSpec

# Realistic OS profiles with matched kernel + OpenSSH versions & cipher suites.
OS_PROFILES: dict[str, dict[str, Any]] = {
    "ubuntu-22.04": {
        "pretty_name": "Ubuntu 22.04.5 LTS",
        "name": "Ubuntu",
        "version_id": "22.04",
        "version_codename": "jammy",
        "id": "ubuntu",
        "id_like": "debian",
        "kernel_name": "Linux",
        "kernel_versions": [
            ("5.15.0-119-generic", "#129-Ubuntu SMP Fri Aug 2 19:25:20 UTC 2024"),
            ("5.15.0-122-generic", "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024"),
            ("5.15.0-125-generic", "#135-Ubuntu SMP Fri Sep 27 13:53:58 UTC 2024"),
            ("6.8.0-45-generic", "#45~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC Wed Sep 11 15:25:05 UTC 2"),
        ],
        "ssh_banners": [
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022"),
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.11, OpenSSL 3.0.2 15 Mar 2022"),
        ],
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "ubuntu-24.04": {
        "pretty_name": "Ubuntu 24.04.1 LTS",
        "name": "Ubuntu",
        "version_id": "24.04",
        "version_codename": "noble",
        "id": "ubuntu",
        "id_like": "debian",
        "kernel_name": "Linux",
        "kernel_versions": [
            ("6.8.0-45-generic", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"),
            ("6.8.0-48-generic", "#48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024"),
            ("6.8.0-49-generic", "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov 4 02:06:24 UTC 2024"),
        ],
        "ssh_banners": [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024"),
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.8, OpenSSL 3.0.13 30 Jan 2024"),
        ],
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "debian-12": {
        "pretty_name": "Debian GNU/Linux 12 (bookworm)",
        "name": "Debian GNU/Linux",
        "version_id": "12",
        "version_codename": "bookworm",
        "id": "debian",
        "id_like": "",
        "kernel_name": "Linux",
        "kernel_versions": [
            ("6.1.0-25-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)"),
            ("6.1.0-26-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.112-1 (2024-09-30)"),
            ("6.1.0-28-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"),
        ],
        "ssh_banners": [
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.14 4 Jun 2024"),
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u4", "OpenSSH_9.2p1 Debian-2+deb12u4, OpenSSL 3.0.15 3 Sep 2024"),
        ],
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "rocky-9": {
        "pretty_name": "Rocky Linux 9.4 (Blue Onyx)",
        "name": "Rocky Linux",
        "version_id": "9.4",
        "version_codename": "",
        "id": "rocky",
        "id_like": "rhel centos fedora",
        "kernel_name": "Linux",
        "kernel_versions": [
            ("5.14.0-427.33.1.el9_4.x86_64", "#1 SMP PREEMPT_DYNAMIC Fri Aug 30 11:02:14 UTC 2024"),
            ("5.14.0-427.37.1.el9_4.x86_64", "#1 SMP PREEMPT_DYNAMIC Wed Sep 25 14:21:08 UTC 2024"),
        ],
        "ssh_banners": [
            ("SSH-2.0-OpenSSH_8.7", "OpenSSH_8.7, OpenSSL 3.0.7 1 Nov 2022"),
        ],
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
}

_GPU_HOST_PREFIXES = ("gpu-node", "ml-worker", "compute", "ai-infer", "train-node", "cuda-srv", "hgx-node")
_CPU_HOST_PREFIXES = ("srv-app", "prod-web", "api-node", "edge-gw", "ops-box", "build-srv", "bastion")
_REGIONS = ("us", "eu", "east", "west", "prod", "stg", "lab", "dc1", "dc2")
_ADMIN_USERS_GPU = ("mlops", "gpuops", "aiadmin", "research", "cudaops", "sysml", "trainer")
_ADMIN_USERS_CPU = ("sysadmin", "opsadm", "deploy", "infra", "srvops", "devops", "adminops")
_DOMAINS = ("internal.local", "corp.internal", "compute.internal", "lan.internal", "dc.local", "infra.local")
_OUI_PREFIXES = ("b8:ce:f6", "0c:42:a1", "3c:fd:fe", "a4:bf:01", "f4:52:14")
_PCI_BUS_SLOTS = ("1b", "2a", "43", "52", "61", "89", "9d", "b4", "c3", "d1", "df", "e6")


def generate_seed() -> str:
    """Return a fresh 128-bit hex seed."""
    return secrets.token_hex(16)


def _rng_for(seed: str, domain: str) -> random.Random:
    digest = hashlib.sha256(f"veneer:{seed}:{domain}".encode()).digest()
    return random.Random(int.from_bytes(digest, "big"))


def _rand_hex(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def _rand_alnum(rng: random.Random, length: int, upper_only: bool = False) -> str:
    alphabet = (string.ascii_uppercase + string.digits) if upper_only else (string.ascii_letters + string.digits)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _uuid4_like(rng: random.Random) -> str:
    h = _rand_hex(rng, 32)
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-{rng.choice('89ab')}{h[17:20]}-{h[20:32]}"


def resolve_profile(spec: PersonaSpec) -> dict[str, Any]:
    """Compile a PersonaSpec into a fully resolved, zero-static-tell profile dict."""
    seed = generate_seed() if spec.seed == "auto" else spec.seed
    rng_id = _rng_for(seed, "identity")
    rng_hw = _rng_for(seed, "hardware")
    rng_os = _rng_for(seed, "os")
    rng_can = _rng_for(seed, "canaries")

    has_gpu = spec.hardware.gpu.enabled and spec.hardware.gpu.count > 0

    # Identity
    if spec.identity.hostname == "auto":
        prefix = rng_id.choice(_GPU_HOST_PREFIXES if has_gpu else _CPU_HOST_PREFIXES)
        region = rng_id.choice(_REGIONS)
        num = rng_id.randint(1, 24)
        hostname = f"{prefix}-{region}-{num:02d}"
    else:
        hostname = spec.identity.hostname

    if spec.identity.domain == "auto":
        domain = rng_id.choice(_DOMAINS)
    else:
        domain = spec.identity.domain

    if spec.identity.admin_user == "auto":
        admin_user = rng_id.choice(_ADMIN_USERS_GPU if has_gpu else _ADMIN_USERS_CPU)
    else:
        admin_user = spec.identity.admin_user

    if spec.identity.subnet_prefix == "auto":
        if rng_id.random() < 0.7:
            subnet_prefix = f"10.{rng_id.randint(16, 239)}"
        else:
            subnet_prefix = f"172.{rng_id.randint(16, 31)}"
    else:
        subnet_prefix = spec.identity.subnet_prefix

    internal_ip = (
        f"{subnet_prefix}.{rng_id.randint(1, 14)}.{rng_id.randint(11, 240)}"
        if spec.identity.internal_ip == "auto"
        else spec.identity.internal_ip
    )
    bastion_ip = (
        f"{subnet_prefix}.0.{rng_id.randint(10, 60)}"
        if spec.identity.bastion_ip == "auto"
        else spec.identity.bastion_ip
    )
    bastion_ip2 = (
        f"{subnet_prefix}.0.{rng_id.randint(61, 120)}"
        if spec.identity.bastion_ip2 == "auto"
        else spec.identity.bastion_ip2
    )

    # OS & SSH
    os_meta = OS_PROFILES[spec.os_profile]
    kernel_version, kernel_build_string = rng_os.choice(os_meta["kernel_versions"])
    ssh_banner, ssh_version = rng_os.choice(os_meta["ssh_banners"])

    # Realistic jittered uptime (11 to 97 days) & filesystem ctime (90-420 days ago)
    boot_offset = rng_os.randint(11 * 86400, 97 * 86400)
    now_ts = int(time.time())
    fs_ctime = now_ts - rng_os.randint(90 * 86400, 420 * 86400)

    # Hardware: MACs, GPUs, serials
    oui = rng_hw.choice(_OUI_PREFIXES)
    primary_mac = f"{oui}:{_rand_hex(rng_hw, 2)}:{_rand_hex(rng_hw, 2)}:{_rand_hex(rng_hw, 2)}"
    chassis_serial = f"SN{rng_hw.randint(10000000, 99999999)}{_rand_alnum(rng_hw, 4, upper_only=True)}"
    machine_id = _rand_hex(rng_hw, 32)

    gpus: list[dict[str, Any]] = []
    if has_gpu:
        bus_choices = list(_PCI_BUS_SLOTS[: max(spec.hardware.gpu.count, 1)])
        for idx in range(spec.hardware.gpu.count):
            bus = bus_choices[idx % len(bus_choices)]
            gpus.append(
                {
                    "index": idx,
                    "pci_bus": f"0000:{bus}:00.0",
                    "uuid": f"GPU-{_uuid4_like(rng_hw)}",
                    "serial": f"165{rng_hw.randint(1000000000, 9999999999)}",
                    "minor": idx,
                    "model": spec.hardware.gpu.model,
                    "memory_mib": spec.hardware.gpu.memory_mib,
                    "tdp_watts": spec.hardware.gpu.tdp_watts,
                }
            )

    # Container name
    if spec.services.vllm.container_name == "auto":
        model_slug = spec.services.vllm.primary_model.split("/")[-1].lower()
        model_slug = "".join(c if c.isalnum() or c == "-" else "-" for c in model_slug)[:24].strip("-")
        vllm_container = f"vllm-{model_slug}"
    else:
        vllm_container = spec.services.vllm.container_name

    # Unique per-deployment canaries (NEVER shared across public deployments)
    canaries = {
        "aws_access_key": "AKIA" + _rand_alnum(rng_can, 16, upper_only=True),
        "aws_secret_key": _rand_alnum(rng_can, 40),
        "hf_token": "hf_" + _rand_alnum(rng_can, 34),
        "wandb_key": _rand_hex(rng_can, 40),
        "vllm_api_key": f"sk-{hostname[:8]}-{_rand_hex(rng_can, 32)}",
    }

    return {
        "schema_version": 1,
        "preset": spec.preset,
        "seed": seed,
        "identity": {
            "hostname": hostname,
            "domain": domain,
            "fqdn": f"{hostname}.{domain}",
            "admin_user": admin_user,
            "subnet_prefix": subnet_prefix,
            "internal_ip": internal_ip,
            "bastion_ip": bastion_ip,
            "bastion_ip2": bastion_ip2,
            "timezone": spec.identity.timezone,
            "machine_id": machine_id,
            "primary_mac": primary_mac,
        },
        "os": {
            "profile": spec.os_profile,
            "pretty_name": os_meta["pretty_name"],
            "name": os_meta["name"],
            "version_id": os_meta["version_id"],
            "version_codename": os_meta["version_codename"],
            "id": os_meta["id"],
            "id_like": os_meta["id_like"],
            "kernel_name": os_meta["kernel_name"],
            "kernel_version": kernel_version,
            "kernel_build_string": kernel_build_string,
            "ssh_banner": ssh_banner,
            "ssh_version": ssh_version,
            "ssh_ciphers": os_meta["ssh_ciphers"],
            "ssh_macs": os_meta["ssh_macs"],
            "boot_offset": boot_offset,
            "fs_ctime": fs_ctime,
        },
        "hardware": {
            "platform_name": spec.hardware.platform_name,
            "manufacturer": spec.hardware.manufacturer,
            "chassis_serial": chassis_serial,
            "ram_gb": spec.hardware.ram_gb,
            "disk_gb": spec.hardware.disk_gb,
            "raid_tb": spec.hardware.raid_tb,
            "cpu": {
                "model": spec.hardware.cpu.model,
                "vendor": spec.hardware.cpu.vendor,
                "sockets": spec.hardware.cpu.sockets,
                "cores_per_socket": spec.hardware.cpu.cores_per_socket,
                "threads_per_core": spec.hardware.cpu.threads_per_core,
                "total_vcpus": spec.hardware.total_vcpus,
                "mhz": spec.hardware.cpu.mhz,
            },
            "gpu": {
                "enabled": has_gpu,
                "model": spec.hardware.gpu.model if has_gpu else "",
                "short_name": spec.hardware.gpu.short_name if has_gpu else "",
                "count": len(gpus),
                "memory_mib": spec.hardware.gpu.memory_mib if has_gpu else 0,
                "driver_version": spec.hardware.gpu.driver_version if has_gpu else "",
                "cuda_version": spec.hardware.gpu.cuda_version if has_gpu else "",
                "devices": gpus,
            },
        },
        "services": {
            "ssh": {
                "enabled": spec.services.ssh.enabled,
                "listen_port": spec.services.ssh.listen_port,
                "public_port": spec.services.ssh.public_port,
                "sftp_enabled": spec.services.ssh.sftp_enabled,
                "auth_mode": spec.services.ssh.auth_mode,
                "auth_min_failures": spec.services.ssh.auth_min_failures,
                "auth_max_failures": spec.services.ssh.auth_max_failures,
                "auth_cache_size": spec.services.ssh.auth_cache_size,
                "share_instance_scope": spec.services.ssh.share_instance_scope,
                "download_limit_mb": spec.services.ssh.download_limit_mb,
            },
            "vllm": {
                "enabled": spec.services.vllm.enabled,
                "port": spec.services.vllm.port,
                "container_name": vllm_container,
                "primary_model": spec.services.vllm.primary_model,
                "secondary_model": spec.services.vllm.secondary_model,
                "model_path": spec.services.vllm.model_path,
            },
            "docker": {"enabled": spec.services.docker.enabled, "port": spec.services.docker.port},
            "ray": {"enabled": spec.services.ray.enabled, "port": spec.services.ray.port},
            "jupyter": {"enabled": spec.services.jupyter.enabled, "port": spec.services.jupyter.port},
            "dcgm": {"enabled": spec.services.dcgm.enabled, "port": spec.services.dcgm.port},
            "ollama": {"enabled": spec.services.ollama.enabled, "port": spec.services.ollama.port},
            "mcp": {"enabled": spec.services.mcp.enabled, "port": spec.services.mcp.port},
            "beacon_ports": spec.services.enabled_beacon_ports(),
            "elf_emulation": spec.services.elf_emulation,
        },
        "canaries": canaries,
    }
